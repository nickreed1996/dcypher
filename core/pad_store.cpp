#include "pad_store.h"

namespace dcy {

// XChaCha20 with the chunk key. Each chunk key encrypts one chunk only, so the
// nonce is the chunk index. `off` selects the position in the key stream.
static void chunk_xor(const uint8_t* key, uint64_t chunk, uint64_t off, const uint8_t* in, uint8_t* out, size_t n) {
    uint8_t nonce[crypto_stream_xchacha20_NONCEBYTES] = {0};
    put_le64(nonce, chunk);
    size_t pre = size_t(off % 64);
    if (pre == 0) {
        crypto_stream_xchacha20_xor_ic(out, in, n, nonce, off / 64, key);
        return;
    }
    SecureBuf tmp(pre + n);
    memcpy(tmp.data() + pre, in, n);
    crypto_stream_xchacha20_xor_ic(tmp.data(), tmp.data(), pre + n, nonce, off / 64, key);
    memcpy(out, tmp.data() + pre, n);
}

PadHeader PadStore::read_header(Media& m) {
    if (m.size() < HEADER_SIZE) throw Error("pad header: media is too small");
    uint8_t h[HEADER_SIZE];
    m.read(0, h, HEADER_SIZE);
    return PadHeader::parse(h, m.size());
}

void PadStore::import(Media& m, Vault& vault, const std::function<bool(uint64_t, uint64_t)>& progress) {
    PadHeader hdr = read_header(m);
    const uint64_t n = hdr.n_chunks();

    KeyTable table;
    if (vault.has_table(hdr.pad_id)) {
        table = vault.load_table(hdr.pad_id);
        if (table.n != n) throw Error("import: key table does not match the pad");
    } else {
        if (hdr.state != PAD_RAW) throw Error("import: this pad is bound to a different computer");
        table.state = TABLE_IMPORTING;
        table.n = uint32_t(n);
        table.keys = SecureBuf(size_t(n) * 32);
        randombytes_buf(table.keys.data(), table.keys.size());
        // The keys must be on disk before the first chunk is encrypted.
        vault.save_table(hdr.pad_id, table);
    }
    if (hdr.state == PAD_BOUND) {
        if (table.state == TABLE_READY) return;  // a previous run completed the binding
        throw Error("import: pad state is not consistent");
    }

    if (table.state == TABLE_IMPORTING) {
        SecureBuf raw(CHUNK_SIZE), alt(CHUNK_SIZE);
        crypto_hash_sha256_state full;
        crypto_hash_sha256_init(&full);
        uint8_t want[32], got[32];
        for (uint64_t c = 0; c < n; c++) {
            if (progress && !progress(c * CHUNK_SIZE, hdr.pad_len)) throw Error("import cancelled");
            const size_t len = hdr.chunk_len(c);
            const uint64_t pos = hdr.data_off() + c * CHUNK_SIZE;
            m.read(hdr.table_off() + 32 * c, want, 32);
            m.read(pos, raw.data(), len);
            crypto_hash_sha256(got, raw.data(), len);
            bool need_write = true;
            if (sodium_memcmp(got, want, 32) != 0) {
                // Not raw. A previous import run could have bound this chunk.
                chunk_xor(table.key(c), c, 0, raw.data(), alt.data(), len);
                crypto_hash_sha256(got, alt.data(), len);
                if (sodium_memcmp(got, want, 32) == 0) {
                    memcpy(raw.data(), alt.data(), len);
                    need_write = false;
                } else {
                    // A write that a crash stopped: a bound prefix, then raw
                    // bytes. Search for the border on 512-byte sector limits.
                    bool found = false;
                    size_t prev = 0;
                    for (size_t b = 512 - size_t(pos % 512); b < len && !found; b += 512) {
                        memcpy(raw.data() + prev, alt.data() + prev, b - prev);
                        prev = b;
                        crypto_hash_sha256(got, raw.data(), len);
                        found = sodium_memcmp(got, want, 32) == 0;
                    }
                    if (!found) {
                        vault.delete_table(hdr.pad_id);
                        throw Error("import: pad chunk " + std::to_string(c) + " is corrupt. Do not use this pad.");
                    }
                }
            }
            crypto_hash_sha256_update(&full, raw.data(), len);
            if (need_write) {
                chunk_xor(table.key(c), c, 0, raw.data(), alt.data(), len);
                m.write(pos, alt.data(), len);
            }
            m.drop_cache(pos, len);
        }
        m.sync();
        crypto_hash_sha256_final(&full, got);
        if (sodium_memcmp(got, hdr.pad_hash.data(), 32) != 0) {
            vault.delete_table(hdr.pad_id);
            throw Error("import: pad hash does not match the header. Do not use this pad.");
        }
        table.state = TABLE_READY;
        vault.save_table(hdr.pad_id, table);
    }

    // Remove the check table and the pad hash: both are hashes of the pad.
    Bytes zeros(65536, 0);
    for (uint64_t off = hdr.table_off(); off < hdr.data_off();) {
        size_t k = size_t(std::min<uint64_t>(zeros.size(), hdr.data_off() - off));
        m.write(off, zeros.data(), k);
        off += k;
    }
    m.sync();
    hdr.state = PAD_BOUND;
    hdr.pad_hash.fill(0);
    uint8_t h[HEADER_SIZE];
    hdr.serialize(h);
    m.write(0, h, HEADER_SIZE);
    m.sync();
    if (progress) progress(hdr.pad_len, hdr.pad_len);
}

PadStore::PadStore(std::shared_ptr<Media> m, const PadHeader& h, Vault& vault)
    : media_(std::move(m)), hdr_(h), vault_(vault) {
    if (hdr_.state != PAD_BOUND) throw Error("pad is not bound");
    table_ = vault_.load_table(hdr_.pad_id);
    if (table_.state != TABLE_READY || table_.n != hdr_.n_chunks()) throw Error("pad import is not complete");
}

void PadStore::crypt(uint64_t chunk, uint64_t off, const uint8_t* in, uint8_t* out, size_t n) {
    if (!table_.has_key(chunk)) throw Shredded("pad bytes are shredded");
    chunk_xor(table_.key(chunk), chunk, off, in, out, n);
}

void PadStore::read(int half, uint64_t slot, size_t off, size_t n, uint8_t* out) {
    if (slot >= hdr_.slots() || off + n > SLOT_SIZE) throw Error("pad read is out of range");
    uint64_t pos = uint64_t(half) * hdr_.half_len() + slot * SLOT_SIZE + off;  // offset in pad data
    SecureBuf ct(n);
    media_->read(hdr_.data_off() + pos, ct.data(), n);
    // A shredded slot is zero on the media. Never give out key stream for it:
    // this stops pad use after the database went back to an old state (for
    // example a restored backup or a file system snapshot).
    if (sodium_is_zero(ct.data(), n)) throw Shredded("pad bytes are shredded");
    size_t done = 0;
    while (done < n) {
        uint64_t c = (pos + done) / CHUNK_SIZE;
        uint64_t in_chunk = (pos + done) % CHUNK_SIZE;
        size_t k = size_t(std::min<uint64_t>(n - done, CHUNK_SIZE - in_chunk));
        crypt(c, in_chunk, ct.data() + done, out + done, k);
        done += k;
    }
}

void PadStore::shred(int half, uint64_t slot) {
    if (slot >= hdr_.slots()) return;
    static const uint8_t zeros[SLOT_SIZE] = {0};
    media_->write(hdr_.data_off() + uint64_t(half) * hdr_.half_len() + slot * SLOT_SIZE, zeros, SLOT_SIZE);
    media_->sync();
}

void PadStore::release(uint64_t low_a, uint64_t low_b) {
    const uint64_t half = hdr_.half_len(), slots = hdr_.slots();
    // The used area of each half is a prefix. When all slots of a half are
    // used, the bytes after the last slot count as used too.
    uint64_t used_end[2] = {
        low_a >= slots ? half : low_a * SLOT_SIZE,
        half + (low_b >= slots ? half : low_b * SLOT_SIZE),
    };
    bool changed = false;
    for (uint64_t c = 0; c < table_.n; c++) {
        if (!table_.has_key(c)) continue;
        uint64_t s = c * CHUNK_SIZE, e = s + hdr_.chunk_len(c);
        bool free = true;
        for (int h = 0; h < 2 && free; h++) {
            uint64_t hs = uint64_t(h) * half, he = hs + half;
            uint64_t is = std::max(s, hs), ie = std::min(e, he);
            if (is < ie && ie > used_end[h]) free = false;
        }
        if (free) {
            table_.erase_key(c);
            changed = true;
        } else if (s >= used_end[1]) {
            break;  // all later chunks are in the unused part of half B
        }
    }
    if (changed) vault_.save_table(hdr_.pad_id, table_);
}

void PadStore::destroy() {
    sodium_memzero(table_.keys.data(), table_.keys.size());
    vault_.delete_table(hdr_.pad_id);
    try {
        uint8_t z[HEADER_SIZE] = {0};
        media_->write(0, z, HEADER_SIZE);
        media_->sync();
    } catch (const MediaAbsent&) {
    }
}

}  // namespace dcy
