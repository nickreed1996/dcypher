// Pad media format (spec Section 4.2) and slot layout (Section 4.3).
//
// Media layout:
//   [0, 4096)                      header
//   [4096, 4096 + 32 * n_chunks)   chunk check table (SHA-256 per 1 MiB chunk)
//   [data_off, data_off + pad_len) pad data: half A, then half B
//
// Header layout (little-endian; all bytes after offset 100 must be zero):
//   0   4   magic "OTP1"
//   4   2   format version (1)
//   6   1   state: 0 = raw (as written by the generator), 1 = bound
//   7   1   reserved (0)
//   8   16  pad ID
//   24  8   pad data length in bytes
//   32  16  account ID of user A (the lower ID)
//   48  16  account ID of user B
//   64  4   chunk size (1,048,576)
//   68  32  SHA-256 of the full pad data (set to zero after binding)
#pragma once
#include "util.h"

namespace dcy {

constexpr size_t HEADER_SIZE = 4096;
constexpr size_t CHUNK_SIZE = 1u << 20;
constexpr size_t MSG_SIZE = 4096;       // fixed plaintext / ciphertext size
constexpr size_t SLOT_SIZE = 4144;      // 16 address tag + 32 MAC key + 4096 XOR key
constexpr size_t SLOT_TAG_OFF = 0;
constexpr size_t SLOT_MAC_OFF = 16;
constexpr size_t SLOT_ENC_OFF = 48;
constexpr size_t ADDR_TAG_SIZE = 16;
constexpr size_t MAC_SIZE = 16;
constexpr uint64_t MAX_PAD_LEN = 1ull << 40;  // 1 TiB sanity limit

enum : uint8_t { PAD_RAW = 0, PAD_BOUND = 1 };

struct PadHeader {
    uint8_t state = PAD_RAW;
    Id16 pad_id{};
    uint64_t pad_len = 0;
    Id16 user_a{};
    Id16 user_b{};
    std::array<uint8_t, 32> pad_hash{};

    // Throws Error if the header is not valid. `media_size` is the size of the
    // device; 0 skips the size check.
    static PadHeader parse(const uint8_t* h, uint64_t media_size);
    void serialize(uint8_t* h) const;

    uint64_t n_chunks() const { return (pad_len + CHUNK_SIZE - 1) / CHUNK_SIZE; }
    uint64_t table_off() const { return HEADER_SIZE; }
    uint64_t data_off() const { return HEADER_SIZE + 32 * n_chunks(); }
    uint64_t half_len() const { return pad_len / 2; }
    uint64_t slots() const { return half_len() / SLOT_SIZE; }  // per direction
    uint64_t media_size() const { return data_off() + pad_len; }
    size_t chunk_len(uint64_t c) const {
        uint64_t start = c * CHUNK_SIZE;
        return size_t(pad_len - start < CHUNK_SIZE ? pad_len - start : CHUNK_SIZE);
    }
};

// The 6-word check code: the first 66 bits of the pad hash, 11 bits per word,
// from the BIP-0039 English word list.
std::string check_words(const std::array<uint8_t, 32>& pad_hash);

}  // namespace dcy
