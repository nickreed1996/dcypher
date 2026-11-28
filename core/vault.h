// Vault: the master key and the chunk key tables (spec Section 8.1).
//
// Each pad has a key table file `<dir>/pads/<pad id>.keys` that holds one
// 256-bit key per 1 MiB pad chunk. The table is encrypted with the master key.
// The master key is in the Sealer (TPM). Rotation makes a new master key,
// rewrites all tables, and destroys the old master key, so old copies of a
// table that stay on the SSD cannot be decrypted.
#pragma once
#include "sealer.h"

#include <mutex>

namespace dcy {

enum : uint8_t { TABLE_IMPORTING = 0, TABLE_READY = 1 };

struct KeyTable {
    uint8_t state = TABLE_IMPORTING;
    uint32_t n = 0;
    SecureBuf keys;  // n * 32 bytes; an all-zero key is a deleted key

    uint8_t* key(uint64_t c) { return keys.data() + 32 * c; }
    bool has_key(uint64_t c) const { return !sodium_is_zero(keys.data() + 32 * c, 32); }
    void erase_key(uint64_t c) { sodium_memzero(keys.data() + 32 * c, 32); }
};

class Vault {
public:
    static constexpr uint64_t ROTATE_INTERVAL_MS = 24ull * 3600 * 1000;

    Vault(Sealer& sealer, std::string dir);

    // Loads the master key (makes one on first use) and completes a rotation
    // that a crash stopped.
    void open();
    void rotate();
    bool rotate_if_due(uint64_t now);
    uint32_t generation() const { return gen_; }

    SecureBuf db_key();  // 32 bytes; made on first use

    bool has_table(const Id16& pad_id) const;
    KeyTable load_table(const Id16& pad_id) const;
    void save_table(const Id16& pad_id, const KeyTable& t) const;
    void delete_table(const Id16& pad_id) const;

    // Panic wipe: destroys the sealed keys first, then all key tables.
    void wipe();

private:
    std::string table_path(const Id16& pad_id) const;
    static Bytes seal_table(const Id16& pad_id, const KeyTable& t, const SecureBuf& mk, uint32_t gen);
    static KeyTable open_table(const Bytes& file, const SecureBuf& mk, uint32_t gen);
    static uint32_t table_gen(const Bytes& file);
    void store_master(int slot, uint32_t gen, uint64_t created, const SecureBuf& key);
    void reseal_tables(const SecureBuf& old_mk, uint32_t old_gen);

    // The import step runs on a different thread from rotation.
    mutable std::recursive_mutex mu_;
    Sealer& sealer_;
    std::string dir_;
    SecureBuf mk_;
    uint32_t gen_ = 0;
    uint64_t created_ = 0;
};

}  // namespace dcy
