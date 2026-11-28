// PadStore: import and binding of pad media, slot reads, and shredding
// (spec Sections 4.3 and 8.1).
#pragma once
#include "media.h"
#include "pad_format.h"
#include "vault.h"

#include <functional>
#include <memory>

namespace dcy {

class PadStore {
public:
    // Reads and checks the header of a medium.
    static PadHeader read_header(Media& m);

    // Binds the pad to this computer. Reads every chunk once, checks it
    // against the chunk check table, encrypts it in place with a new chunk
    // key, then removes the check table and the pad hash from the media.
    // The operation can be run again after a crash, a cancel or a media
    // removal: each chunk is examined to find out if it is raw or bound.
    // `progress(done, total)` returns false to cancel.
    // Throws Error if the pad is corrupt (the pad is then unusable) and
    // MediaAbsent on I/O errors (run import again to continue).
    static void import(Media& m, Vault& vault, const std::function<bool(uint64_t, uint64_t)>& progress);

    // Opens a bound pad. Throws if the key table is absent, not complete, or
    // sealed to a different computer.
    PadStore(std::shared_ptr<Media> m, const PadHeader& h, Vault& vault);

    const PadHeader& header() const { return hdr_; }

    // Reads `n` plaintext pad bytes at offset `off` of slot `slot` in half
    // `half` (0 = A, 1 = B). Throws Shredded if the bytes were used before.
    void read(int half, uint64_t slot, size_t off, size_t n, uint8_t* out);

    // Overwrites the slot on the media with zeros (best effort on flash).
    void shred(int half, uint64_t slot);

    // Tells the store that the first `low_a` slots of half A and the first
    // `low_b` slots of half B are used. Deletes the key of each chunk that has
    // no unused bytes, and saves the table if a key was deleted.
    void release(uint64_t low_a, uint64_t low_b);

    // Deletes all chunk keys and the key table, and overwrites the header.
    void destroy();

private:
    void crypt(uint64_t chunk, uint64_t off_in_chunk, const uint8_t* in, uint8_t* out, size_t n);

    std::shared_ptr<Media> media_;
    PadHeader hdr_;
    Vault& vault_;
    KeyTable table_;
};

}  // namespace dcy
