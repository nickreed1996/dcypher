#include "media.h"

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace dcy {

Media::Media(const std::string& path) : path_(path) {
    fd_ = open(path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd_ < 0) throw MediaAbsent("cannot open pad media " + path);
    struct stat st;
    if (fstat(fd_, &st) != 0) {
        close(fd_);
        throw MediaAbsent("cannot stat pad media " + path);
    }
    if (S_ISBLK(st.st_mode)) {
        uint64_t sz = 0;
        if (ioctl(fd_, BLKGETSIZE64, &sz) != 0) {
            close(fd_);
            throw MediaAbsent("cannot read size of pad media " + path);
        }
        size_ = sz;
    } else if (S_ISREG(st.st_mode)) {
        size_ = uint64_t(st.st_size);
    } else {
        close(fd_);
        throw MediaAbsent("pad media is not a block device or file: " + path);
    }
}

Media::~Media() {
    if (fd_ >= 0) close(fd_);
}

void Media::read(uint64_t off, uint8_t* buf, size_t n) {
    while (n) {
        ssize_t r = pread(fd_, buf, n, off_t(off));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) throw MediaAbsent("pad media read failed");
        buf += r;
        off += uint64_t(r);
        n -= size_t(r);
    }
}

void Media::write(uint64_t off, const uint8_t* buf, size_t n) {
    while (n) {
        ssize_t w = pwrite(fd_, buf, n, off_t(off));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) throw MediaAbsent("pad media write failed");
        buf += w;
        off += uint64_t(w);
        n -= size_t(w);
    }
}

void Media::sync() {
    if (g_test_no_fsync) return;
    if (fdatasync(fd_) != 0) throw MediaAbsent("pad media flush failed");
}

void Media::drop_cache(uint64_t off, uint64_t n) {
    posix_fadvise(fd_, off_t(off), off_t(n), POSIX_FADV_DONTNEED);
}

}  // namespace dcy
