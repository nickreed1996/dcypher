#include "sealer.h"

#include <unistd.h>

#include <cstdlib>

namespace dcy {

PwParams PwParams::desktop() { return {crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE}; }
PwParams PwParams::companion() { return {crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_INTERACTIVE}; }
PwParams PwParams::test() { return {crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN}; }

SecureBuf derive_passphrase_key(const std::string& dir, const std::string& passphrase, PwParams p) {
    std::string salt_path = dir + "/salt";
    uint8_t salt[crypto_pwhash_SALTBYTES];
    if (file_exists(salt_path)) {
        Bytes s = read_file(salt_path);
        if (s.size() != sizeof salt) throw Error("salt file is damaged");
        memcpy(salt, s.data(), sizeof salt);
    } else {
        randombytes_buf(salt, sizeof salt);
        write_file_atomic(salt_path, salt, sizeof salt);
    }
    SecureBuf key(32);
    if (crypto_pwhash(key.data(), key.size(), passphrase.data(), passphrase.size(), salt, p.ops, p.mem,
                      crypto_pwhash_ALG_ARGON2ID13) != 0)
        throw Error("Argon2id failed (not enough memory)");
    return key;
}

namespace {

class PassphraseSealer : public Sealer {
public:
    PassphraseSealer(std::string dir, SecureBuf key) : dir_(std::move(dir)), key_(std::move(key)) {
        if (key_.size() != 32) throw Error("passphrase sealer: bad key");
    }
    bool exists(int slot) override { return file_exists(path(slot)); }
    void store(int slot, const uint8_t* data, size_t n) override {
        if (exists(slot)) throw Error("sealer: slot is in use");
        const size_t NB = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
        Bytes out(NB + n + crypto_aead_xchacha20poly1305_ietf_ABYTES);
        randombytes_buf(out.data(), NB);
        uint8_t ad = uint8_t(slot);
        crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + NB, nullptr, data, n, &ad, 1, nullptr, out.data(),
                                                   key_.data());
        write_file_atomic(path(slot), out.data(), out.size());
    }
    SecureBuf load(int slot) override {
        const size_t NB = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
        const size_t AB = crypto_aead_xchacha20poly1305_ietf_ABYTES;
        if (!exists(slot)) throw Error("sealer: no such secret");
        Bytes in = read_file(path(slot));
        if (in.size() < NB + AB) throw Error("sealer: sealed file is damaged");
        SecureBuf out(in.size() - NB - AB);
        uint8_t ad = uint8_t(slot);
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(out.data(), nullptr, nullptr, in.data() + NB, in.size() - NB,
                                                       &ad, 1, in.data(), key_.data()) != 0)
            throw Error("wrong passphrase, or this profile belongs to a different computer");
        return out;
    }
    void destroy(int slot) override {
        if (exists(slot)) remove_file_zeroed(path(slot));
    }

private:
    std::string path(int slot) const { return dir_ + "/seal-" + std::to_string(slot); }
    std::string dir_;
    SecureBuf key_;
};

}  // namespace

std::unique_ptr<Sealer> make_passphrase_sealer(const std::string& dir, SecureBuf key) {
    return std::make_unique<PassphraseSealer>(dir, std::move(key));
}

}  // namespace dcy

// ---------------------------------------------------------------------------
// TPM 2.0 backend (tpm2-tss ESYS)
// ---------------------------------------------------------------------------
#ifdef DCYPHER_TPM
#include <tss2/tss2_esys.h>
#include <tss2/tss2_rc.h>
#include <tss2/tss2_tctildr.h>

namespace dcy {
namespace {

class TpmSealer : public Sealer {
public:
    TpmSealer(const std::string& tcti, SecureBuf auth, uint32_t nv_base) : auth_(std::move(auth)), base_(nv_base) {
        if (auth_.size() > sizeof(TPM2B_AUTH::buffer)) throw Error("TPM: auth value is too long");
        // tpm2-tss prints each TPM error to stderr. "No such index" is a normal
        // answer here, so keep the library quiet unless the user set a level.
        setenv("TSS2_LOG", "all+NONE", 0);
        TSS2_RC rc = Tss2_TctiLdr_Initialize(tcti.empty() ? nullptr : tcti.c_str(), &tcti_);
        if (rc != TSS2_RC_SUCCESS) throw Error("TPM: cannot connect to the TPM");
        rc = Esys_Initialize(&ctx_, tcti_, nullptr);
        if (rc != TSS2_RC_SUCCESS) {
            Tss2_TctiLdr_Finalize(&tcti_);
            throw Error("TPM: cannot initialize ESYS");
        }
        // A hardware TPM is started by the firmware. A simulator needs this.
        Esys_Startup(ctx_, TPM2_SU_CLEAR);
    }
    ~TpmSealer() override {
        Esys_Finalize(&ctx_);
        Tss2_TctiLdr_Finalize(&tcti_);
    }

    bool exists(int slot) override {
        ESYS_TR h;
        if (!open(slot, &h)) return false;
        Esys_TR_Close(ctx_, &h);
        return true;
    }

    void store(int slot, const uint8_t* data, size_t n) override {
        if (n > 512) throw Error("TPM: secret is too long");
        TPM2B_AUTH a = auth2b();
        TPM2B_NV_PUBLIC pub = {};
        pub.nvPublic.nvIndex = base_ + uint32_t(slot);
        pub.nvPublic.nameAlg = TPM2_ALG_SHA256;
        pub.nvPublic.attributes = TPMA_NV_AUTHREAD | TPMA_NV_AUTHWRITE;
        // With no passphrase there is nothing to guess, so do not let failed
        // reads from other software lock the index. With a passphrase, the
        // TPM dictionary-attack protection limits guesses.
        if (auth_.empty()) pub.nvPublic.attributes |= TPMA_NV_NO_DA;
        pub.nvPublic.dataSize = uint16_t(n);
        ESYS_TR h;
        check(Esys_NV_DefineSpace(ctx_, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &a, &pub, &h),
              "NV_DefineSpace");
        Esys_TR_SetAuth(ctx_, h, &a);
        TPM2B_MAX_NV_BUFFER buf = {};
        buf.size = uint16_t(n);
        memcpy(buf.buffer, data, n);
        TSS2_RC rc = Esys_NV_Write(ctx_, h, h, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &buf, 0);
        sodium_memzero(&buf, sizeof buf);
        sodium_memzero(&a, sizeof a);
        if (rc != TSS2_RC_SUCCESS) {
            Esys_NV_UndefineSpace(ctx_, ESYS_TR_RH_OWNER, h, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE);
            check(rc, "NV_Write");
        }
        Esys_TR_Close(ctx_, &h);
    }

    SecureBuf load(int slot) override {
        ESYS_TR h;
        if (!open(slot, &h)) throw Error("TPM: no such secret (this profile belongs to a different computer?)");
        TPM2B_NV_PUBLIC* pub = nullptr;
        TSS2_RC rc = Esys_NV_ReadPublic(ctx_, h, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &pub, nullptr);
        if (rc != TSS2_RC_SUCCESS) {
            Esys_TR_Close(ctx_, &h);
            check(rc, "NV_ReadPublic");
        }
        uint16_t size = pub->nvPublic.dataSize;
        Esys_Free(pub);
        TPM2B_AUTH a = auth2b();
        Esys_TR_SetAuth(ctx_, h, &a);
        sodium_memzero(&a, sizeof a);
        TPM2B_MAX_NV_BUFFER* data = nullptr;
        rc = Esys_NV_Read(ctx_, h, h, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, size, 0, &data);
        Esys_TR_Close(ctx_, &h);
        if (rc != TSS2_RC_SUCCESS) throw Error("TPM: cannot read the secret (wrong passphrase?)");
        SecureBuf out(data->buffer, data->size);
        sodium_memzero(data, sizeof *data);
        Esys_Free(data);
        return out;
    }

    void destroy(int slot) override {
        ESYS_TR h;
        if (!open(slot, &h)) return;
        check(Esys_NV_UndefineSpace(ctx_, ESYS_TR_RH_OWNER, h, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE),
              "NV_UndefineSpace");
    }

private:
    bool open(int slot, ESYS_TR* h) {
        return Esys_TR_FromTPMPublic(ctx_, base_ + uint32_t(slot), ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, h) ==
               TSS2_RC_SUCCESS;
    }
    TPM2B_AUTH auth2b() const {
        TPM2B_AUTH a = {};
        a.size = uint16_t(auth_.size());
        if (a.size) memcpy(a.buffer, auth_.data(), a.size);
        return a;
    }
    static void check(TSS2_RC rc, const char* what) {
        if (rc != TSS2_RC_SUCCESS) throw Error(std::string("TPM: ") + what + " failed: " + Tss2_RC_Decode(rc));
    }

    SecureBuf auth_;
    uint32_t base_;
    TSS2_TCTI_CONTEXT* tcti_ = nullptr;
    ESYS_CONTEXT* ctx_ = nullptr;
};

}  // namespace

std::unique_ptr<Sealer> make_tpm_sealer(const std::string& tcti, SecureBuf auth, uint32_t nv_base) {
    return std::make_unique<TpmSealer>(tcti, std::move(auth), nv_base);
}
bool tpm_supported() { return true; }

}  // namespace dcy
#else
namespace dcy {
std::unique_ptr<Sealer> make_tpm_sealer(const std::string&, SecureBuf, uint32_t) {
    throw Error("this build has no TPM 2.0 support (tpm2-tss was not found)");
}
bool tpm_supported() { return false; }
}  // namespace dcy
#endif
