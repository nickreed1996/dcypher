// Sealer: a small store for secrets that is bound to this computer
// (spec Section 8.1 step 3 and Section 3.2 "Binding").
//
//  - TpmSealer keeps each secret in a TPM 2.0 NV index. "destroy" removes the
//    index, so the TPM itself forgets the secret. An optional passphrase
//    (Argon2id) is the NV auth value: a second factor.
//  - PassphraseSealer is for computers with no TPM (the companion device). It
//    encrypts each secret with a key made from a passphrase with Argon2id.
#pragma once
#include "util.h"

#include <memory>

namespace dcy {

enum SealSlot : int { SLOT_MASTER_0 = 0, SLOT_MASTER_1 = 1, SLOT_DB_KEY = 2 };

class Sealer {
public:
    virtual ~Sealer() = default;
    virtual bool exists(int slot) = 0;
    virtual void store(int slot, const uint8_t* data, size_t n) = 0;  // slot must not exist
    virtual SecureBuf load(int slot) = 0;                              // throws if absent or wrong passphrase
    virtual void destroy(int slot) = 0;                                // ok if absent
};

struct PwParams {
    unsigned long long ops;
    size_t mem;
    static PwParams desktop();    // Argon2id, 256 MiB
    static PwParams companion();  // Argon2id, 64 MiB (Pi Zero 2 W has 512 MB RAM)
    static PwParams test();       // minimum cost; tests only
};

// Makes a 32-byte key from a passphrase with Argon2id. The salt is in
// `dir`/salt (made on first use).
SecureBuf derive_passphrase_key(const std::string& dir, const std::string& passphrase, PwParams p);

std::unique_ptr<Sealer> make_passphrase_sealer(const std::string& dir, SecureBuf key);

// `tcti` is a tpm2-tss TCTI configuration string ("" = system default, for
// example "device:/dev/tpmrm0"). `auth` is empty or a key from
// derive_passphrase_key. Throws Error if this build has no TPM support.
std::unique_ptr<Sealer> make_tpm_sealer(const std::string& tcti, SecureBuf auth, uint32_t nv_base = 0x0180DC00);
bool tpm_supported();

}  // namespace dcy
