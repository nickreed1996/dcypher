// Common types and helpers for the DCypher core.
#pragma once
#include <sodium.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace dcy {

using Bytes = std::vector<uint8_t>;
using Id16 = std::array<uint8_t, 16>;

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};
// The pad bytes were used before: they are zero on the media, or their chunk
// key is deleted.
struct Shredded : Error {
    using Error::Error;
};
// The pad media is not inserted, or an I/O error occurred on it.
struct MediaAbsent : Error {
    using Error::Error;
};

// A buffer for pad bytes, keys and plaintext. The memory is locked in RAM
// (mlock), has guard pages, and is set to zero before it is released.
class SecureBuf {
public:
    SecureBuf() = default;
    explicit SecureBuf(size_t n);
    SecureBuf(const uint8_t* src, size_t n);
    ~SecureBuf();
    SecureBuf(SecureBuf&& o) noexcept : p_(o.p_), n_(o.n_) { o.p_ = nullptr; o.n_ = 0; }
    SecureBuf& operator=(SecureBuf&& o) noexcept;
    SecureBuf(const SecureBuf&) = delete;
    SecureBuf& operator=(const SecureBuf&) = delete;

    uint8_t* data() { return p_; }
    const uint8_t* data() const { return p_; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    SecureBuf clone() const { return SecureBuf(p_, n_); }

private:
    uint8_t* p_ = nullptr;
    size_t n_ = 0;
};

// Tests only: when true, the flush-to-disk calls (fsync) are skipped, so that
// the test suite does not depend on the speed of the disk. No program sets it.
extern bool g_test_no_fsync;

// Call once at program start. Initializes libsodium, disables core dumps,
// makes the process non-dumpable, and locks all memory when the limit allows.
void harden_process();

std::string hex(const uint8_t* p, size_t n);
inline std::string hex(const Id16& id) { return hex(id.data(), id.size()); }
bool unhex(const std::string& s, uint8_t* out, size_t n);  // exact length
Id16 random_id();
uint64_t now_ms();

inline void put_le16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); }
inline void put_le32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = uint8_t(v >> (8 * i)); }
inline void put_le64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = uint8_t(v >> (8 * i)); }
inline uint16_t get_le16(const uint8_t* p) { return uint16_t(p[0] | (p[1] << 8)); }
inline uint32_t get_le32(const uint8_t* p) { uint32_t v = 0; for (int i = 3; i >= 0; i--) v = (v << 8) | p[i]; return v; }
inline uint64_t get_le64(const uint8_t* p) { uint64_t v = 0; for (int i = 7; i >= 0; i--) v = (v << 8) | p[i]; return v; }

void flush_fd(int fd, const std::string& what);  // fsync; throws Error

// File helpers. write_file_atomic writes a temporary file, flushes it, and
// renames it over the target, then flushes the directory.
bool file_exists(const std::string& path);
Bytes read_file(const std::string& path);
void write_file_atomic(const std::string& path, const uint8_t* data, size_t n);
void make_dir(const std::string& path);              // mode 0700; ok if it exists
void remove_file_zeroed(const std::string& path);    // best-effort overwrite, then unlink
std::vector<std::string> list_dir(const std::string& path);

// Removes control characters (C0, DEL, C1) so that text from a contact cannot
// send escape sequences to a terminal. Keeps '\n' when keep_newline is true.
std::string sanitize_text(const std::string& s, bool keep_newline);
bool valid_utf8(const uint8_t* s, size_t n);

}  // namespace dcy
