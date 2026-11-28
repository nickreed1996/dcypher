// Raw access to pad media: a block device (USB drive, microSD) or, for tests,
// a regular file. All I/O errors become MediaAbsent.
#pragma once
#include "util.h"

namespace dcy {

class Media {
public:
    explicit Media(const std::string& path);  // throws MediaAbsent
    ~Media();
    Media(const Media&) = delete;
    Media& operator=(const Media&) = delete;

    const std::string& path() const { return path_; }
    uint64_t size() const { return size_; }
    void read(uint64_t off, uint8_t* buf, size_t n);
    void write(uint64_t off, const uint8_t* buf, size_t n);
    void sync();
    void drop_cache(uint64_t off, uint64_t n);  // keep raw pad bytes out of the page cache

private:
    std::string path_;
    int fd_ = -1;
    uint64_t size_ = 0;
};

}  // namespace dcy
