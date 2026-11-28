#include "vault.h"

namespace dcy {

// Key table file:
//   0   4   magic "DKT1"
//   4   16  pad ID
//   20  4   master key generation
//   24  24  nonce
//   48  ..  XChaCha20-Poly1305(master key, body), AD = bytes [0, 24)
// Body: state (1) | n (4) | n * 32 key bytes
static constexpr size_t KT_HDR = 24;
static constexpr size_t KT_NONCE = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
static constexpr size_t KT_TAG = crypto_aead_xchacha20poly1305_ietf_ABYTES;

// Sealed master key record: generation (4) | created ms (8) | key (32)
static constexpr size_t MK_REC = 44;

Vault::Vault(Sealer& sealer, std::string dir) : sealer_(sealer), dir_(std::move(dir)) {
    make_dir(dir_);
    make_dir(dir_ + "/pads");
}

std::string Vault::table_path(const Id16& pad_id) const { return dir_ + "/pads/" + hex(pad_id) + ".keys"; }

void Vault::store_master(int slot, uint32_t gen, uint64_t created, const SecureBuf& key) {
    SecureBuf rec(MK_REC);
    put_le32(rec.data(), gen);
    put_le64(rec.data() + 4, created);
    memcpy(rec.data() + 12, key.data(), 32);
    sealer_.store(slot, rec.data(), rec.size());
}

void Vault::open() {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    struct Rec { bool ok = false; uint32_t gen = 0; uint64_t created = 0; SecureBuf key; } r[2];
    for (int s = 0; s < 2; s++) {
        if (!sealer_.exists(s)) continue;
        SecureBuf rec = sealer_.load(s);
        if (rec.size() != MK_REC) throw Error("vault: sealed master key is damaged");
        r[s].ok = true;
        r[s].gen = get_le32(rec.data());
        r[s].created = get_le64(rec.data() + 4);
        r[s].key = SecureBuf(rec.data() + 12, 32);
    }
    if (!r[0].ok && !r[1].ok) {
        // First use. If key tables exist with no master key, they are lost
        // (for example after a panic wipe); a new key cannot open them.
        mk_ = SecureBuf(32);
        randombytes_buf(mk_.data(), 32);
        gen_ = 1;
        created_ = now_ms();
        store_master(gen_ % 2, gen_, created_, mk_);
        return;
    }
    int cur = (r[0].ok && r[1].ok) ? (r[0].gen > r[1].gen ? 0 : 1) : (r[0].ok ? 0 : 1);
    mk_ = std::move(r[cur].key);
    gen_ = r[cur].gen;
    created_ = r[cur].created;
    if (r[0].ok && r[1].ok) {
        // A crash stopped a rotation. Complete it.
        int old = 1 - cur;
        reseal_tables(r[old].key, r[old].gen);
        sealer_.destroy(old);
    }
}

void Vault::reseal_tables(const SecureBuf& old_mk, uint32_t old_gen) {
    for (const std::string& name : list_dir(dir_ + "/pads")) {
        if (name.size() != 37 || name.substr(32) != ".keys") continue;
        std::string path = dir_ + "/pads/" + name;
        Bytes file = read_file(path);
        uint32_t g = table_gen(file);
        if (g == gen_) continue;
        if (g != old_gen) continue;  // not readable with a key that we have; leave it
        KeyTable t = open_table(file, old_mk, old_gen);
        Id16 id;
        memcpy(id.data(), file.data() + 4, 16);
        Bytes out = seal_table(id, t, mk_, gen_);
        write_file_atomic(path, out.data(), out.size());
    }
}

void Vault::rotate() {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    if (mk_.empty()) throw Error("vault is not open");
    SecureBuf old = std::move(mk_);
    uint32_t old_gen = gen_;
    int new_slot = int((old_gen + 1) % 2);
    sealer_.destroy(new_slot);  // must be empty; a stale record here is never the current key
    mk_ = SecureBuf(32);
    randombytes_buf(mk_.data(), 32);
    gen_ = old_gen + 1;
    created_ = now_ms();
    store_master(new_slot, gen_, created_, mk_);
    reseal_tables(old, old_gen);
    sealer_.destroy(int(old_gen % 2));
}

bool Vault::rotate_if_due(uint64_t now) {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    if (now < created_ + ROTATE_INTERVAL_MS) return false;
    rotate();
    return true;
}

SecureBuf Vault::db_key() {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    if (!sealer_.exists(SLOT_DB_KEY)) {
        SecureBuf k(32);
        randombytes_buf(k.data(), 32);
        sealer_.store(SLOT_DB_KEY, k.data(), 32);
        return k;
    }
    SecureBuf k = sealer_.load(SLOT_DB_KEY);
    if (k.size() != 32) throw Error("vault: sealed database key is damaged");
    return k;
}

Bytes Vault::seal_table(const Id16& pad_id, const KeyTable& t, const SecureBuf& mk, uint32_t gen) {
    size_t body_len = 5 + size_t(t.n) * 32;
    SecureBuf body(body_len);
    body.data()[0] = t.state;
    put_le32(body.data() + 1, t.n);
    memcpy(body.data() + 5, t.keys.data(), size_t(t.n) * 32);
    Bytes out(KT_HDR + KT_NONCE + body_len + KT_TAG);
    memcpy(out.data(), "DKT1", 4);
    memcpy(out.data() + 4, pad_id.data(), 16);
    put_le32(out.data() + 20, gen);
    randombytes_buf(out.data() + KT_HDR, KT_NONCE);
    crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + KT_HDR + KT_NONCE, nullptr, body.data(), body_len,
                                               out.data(), KT_HDR, nullptr, out.data() + KT_HDR, mk.data());
    return out;
}

uint32_t Vault::table_gen(const Bytes& file) {
    if (file.size() < KT_HDR + KT_NONCE + KT_TAG + 5 || memcmp(file.data(), "DKT1", 4) != 0)
        throw Error("key table is damaged");
    return get_le32(file.data() + 20);
}

KeyTable Vault::open_table(const Bytes& file, const SecureBuf& mk, uint32_t gen) {
    if (table_gen(file) != gen) throw Error("key table was sealed with a different master key");
    size_t body_len = file.size() - KT_HDR - KT_NONCE - KT_TAG;
    SecureBuf body(body_len);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(body.data(), nullptr, nullptr, file.data() + KT_HDR + KT_NONCE,
                                                   body_len + KT_TAG, file.data(), KT_HDR, file.data() + KT_HDR,
                                                   mk.data()) != 0)
        throw Error("key table cannot be decrypted on this computer");
    KeyTable t;
    t.state = body.data()[0];
    t.n = get_le32(body.data() + 1);
    if (body_len != 5 + size_t(t.n) * 32) throw Error("key table is damaged");
    t.keys = SecureBuf(body.data() + 5, size_t(t.n) * 32);
    return t;
}

bool Vault::has_table(const Id16& pad_id) const { return file_exists(table_path(pad_id)); }

KeyTable Vault::load_table(const Id16& pad_id) const {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    Bytes file = read_file(table_path(pad_id));
    if (memcmp(file.data() + 4, pad_id.data(), 16) != 0) throw Error("key table is for a different pad");
    return open_table(file, mk_, gen_);
}

void Vault::save_table(const Id16& pad_id, const KeyTable& t) const {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    Bytes out = seal_table(pad_id, t, mk_, gen_);
    write_file_atomic(table_path(pad_id), out.data(), out.size());
}

void Vault::delete_table(const Id16& pad_id) const { remove_file_zeroed(table_path(pad_id)); }

void Vault::wipe() {
    std::lock_guard<std::recursive_mutex> lock(mu_);
    // Destroy the sealed keys first. After this step nothing can be decrypted,
    // even if the process stops before the files are removed.
    sealer_.destroy(SLOT_MASTER_0);
    sealer_.destroy(SLOT_MASTER_1);
    sealer_.destroy(SLOT_DB_KEY);
    if (!mk_.empty()) sodium_memzero(mk_.data(), mk_.size());
    for (const std::string& name : list_dir(dir_ + "/pads")) remove_file_zeroed(dir_ + "/pads/" + name);
}

}  // namespace dcy
