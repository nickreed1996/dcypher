#include "util.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace dcy {

bool g_test_no_fsync = false;

void flush_fd(int fd, const std::string& what) {
    if (g_test_no_fsync) return;
    if (fsync(fd) != 0) throw Error("cannot flush " + what);
}

SecureBuf::SecureBuf(size_t n) : n_(n) {
    if (n == 0) return;
    p_ = static_cast<uint8_t*>(sodium_malloc(n));
    if (!p_) throw Error("secure memory: allocation failed");
    // sodium_malloc does not report an mlock failure. Check it here: pad bytes
    // must never go to swap (Section 8.2).
    if (sodium_mlock(p_, n) != 0) {
        sodium_free(p_);
        p_ = nullptr;
        throw Error("secure memory: mlock failed (increase RLIMIT_MEMLOCK)");
    }
    sodium_memzero(p_, n);
}

SecureBuf::SecureBuf(const uint8_t* src, size_t n) : SecureBuf(n) {
    if (n) memcpy(p_, src, n);
}

SecureBuf::~SecureBuf() {
    if (p_) sodium_free(p_);  // sodium_free sets the memory to zero first
}

SecureBuf& SecureBuf::operator=(SecureBuf&& o) noexcept {
    if (this != &o) {
        if (p_) sodium_free(p_);
        p_ = o.p_;
        n_ = o.n_;
        o.p_ = nullptr;
        o.n_ = 0;
    }
    return *this;
}

void harden_process() {
    if (sodium_init() < 0) throw Error("libsodium init failed");
    umask(077);  // all files that the program makes are for the user only
    struct rlimit zero = {0, 0};
    setrlimit(RLIMIT_CORE, &zero);
    prctl(PR_SET_DUMPABLE, 0);
    // Lock all memory only when the limit cannot make later allocations fail.
    // If not, SecureBuf locks each sensitive buffer.
    struct rlimit ml;
    if (getrlimit(RLIMIT_MEMLOCK, &ml) == 0 && ml.rlim_cur == RLIM_INFINITY)
        mlockall(MCL_CURRENT | MCL_FUTURE);
}

std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s(n * 2, '0');
    for (size_t i = 0; i < n; i++) {
        s[2 * i] = d[p[i] >> 4];
        s[2 * i + 1] = d[p[i] & 15];
    }
    return s;
}

bool unhex(const std::string& s, uint8_t* out, size_t n) {
    if (s.size() != n * 2) return false;
    auto v = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < n; i++) {
        int a = v(s[2 * i]), b = v(s[2 * i + 1]);
        if (a < 0 || b < 0) return false;
        out[i] = uint8_t(a << 4 | b);
    }
    return true;
}

Id16 random_id() {
    Id16 id;
    randombytes_buf(id.data(), id.size());
    return id;
}

uint64_t now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return uint64_t(ts.tv_sec) * 1000 + uint64_t(ts.tv_nsec) / 1000000;
}

bool file_exists(const std::string& path) {
    struct stat st;
    return stat(path.c_str(), &st) == 0;
}

Bytes read_file(const std::string& path) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) throw Error("cannot open " + path);
    Bytes out;
    uint8_t buf[65536];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            throw Error("cannot read " + path);
        }
        if (r == 0) break;
        out.insert(out.end(), buf, buf + r);
    }
    close(fd);
    return out;
}

static void write_all(int fd, const uint8_t* p, size_t n, const std::string& path) {
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            throw Error("cannot write " + path);
        }
        p += w;
        n -= size_t(w);
    }
}

static void fsync_parent(const std::string& path) {
    auto slash = path.rfind('/');
    std::string dir = slash == std::string::npos ? "." : path.substr(0, slash ? slash : 1);
    int fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) {
        if (!g_test_no_fsync) fsync(fd);
        close(fd);
    }
}

void write_file_atomic(const std::string& path, const uint8_t* data, size_t n) {
    std::string tmp = path + ".tmp";
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) throw Error("cannot create " + tmp);
    try {
        write_all(fd, data, n, tmp);
        flush_fd(fd, tmp);
    } catch (...) {
        close(fd);
        unlink(tmp.c_str());
        throw;
    }
    close(fd);
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        throw Error("cannot replace " + path);
    }
    fsync_parent(path);
}

void make_dir(const std::string& path) {
    if (mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) throw Error("cannot create directory " + path);
}

void remove_file_zeroed(const std::string& path) {
    int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0) {
            uint8_t z[4096] = {0};
            off_t left = st.st_size;
            while (left > 0) {
                ssize_t w = write(fd, z, size_t(left < off_t(sizeof z) ? left : off_t(sizeof z)));
                if (w <= 0) break;
                left -= w;
            }
            if (!g_test_no_fsync) fsync(fd);
        }
        close(fd);
    }
    unlink(path.c_str());
    fsync_parent(path);
}

std::vector<std::string> list_dir(const std::string& path) {
    std::vector<std::string> out;
    DIR* d = opendir(path.c_str());
    if (!d) return out;
    while (struct dirent* e = readdir(d)) {
        std::string n = e->d_name;
        if (n != "." && n != "..") out.push_back(n);
    }
    closedir(d);
    return out;
}

bool valid_utf8(const uint8_t* s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c < 0x80) { i++; continue; }
        size_t len;
        uint32_t cp, min;
        if ((c & 0xE0) == 0xC0) { len = 2; cp = c & 0x1F; min = 0x80; }
        else if ((c & 0xF0) == 0xE0) { len = 3; cp = c & 0x0F; min = 0x800; }
        else if ((c & 0xF8) == 0xF0) { len = 4; cp = c & 0x07; min = 0x10000; }
        else return false;
        if (i + len > n) return false;
        for (size_t k = 1; k < len; k++) {
            if ((s[i + k] & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (s[i + k] & 0x3F);
        }
        if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += len;
    }
    return true;
}

std::string sanitize_text(const std::string& s, bool keep_newline) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '\n' && keep_newline) { out += '\n'; continue; }
        if (c < 0x20 || c == 0x7F) { out += ' '; continue; }
        // C1 controls U+0080..U+009F are encoded as C2 80..C2 9F.
        if (c == 0xC2 && i + 1 < s.size()) {
            unsigned char d = static_cast<unsigned char>(s[i + 1]);
            if (d >= 0x80 && d <= 0x9F) { out += ' '; i++; continue; }
        }
        out += char(c);
    }
    return out;
}

}  // namespace dcy
