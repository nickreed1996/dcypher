#include "pad_format.h"

namespace dcy {

static const char* const WORDS[2048] = {
#include "wordlist.inc"
};

PadHeader PadHeader::parse(const uint8_t* h, uint64_t media_size) {
    if (memcmp(h, "OTP1", 4) != 0) throw Error("pad header: bad magic");
    if (get_le16(h + 4) != 1) throw Error("pad header: unknown format version");
    PadHeader p;
    p.state = h[6];
    if (p.state != PAD_RAW && p.state != PAD_BOUND) throw Error("pad header: bad state");
    if (h[7] != 0) throw Error("pad header: reserved byte is not zero");
    memcpy(p.pad_id.data(), h + 8, 16);
    p.pad_len = get_le64(h + 24);
    memcpy(p.user_a.data(), h + 32, 16);
    memcpy(p.user_b.data(), h + 48, 16);
    if (get_le32(h + 64) != CHUNK_SIZE) throw Error("pad header: chunk size is not 1 MiB");
    memcpy(p.pad_hash.data(), h + 68, 32);
    for (size_t i = 100; i < HEADER_SIZE; i++)
        if (h[i] != 0) throw Error("pad header: reserved bytes are not zero");
    if (p.pad_len < 2 * SLOT_SIZE || p.pad_len > MAX_PAD_LEN) throw Error("pad header: bad pad length");
    // User A is the user with the lower account ID (Section 4.3).
    if (memcmp(p.user_a.data(), p.user_b.data(), 16) >= 0)
        throw Error("pad header: account IDs are not in order");
    if (media_size != 0 && p.media_size() > media_size) throw Error("pad header: pad is larger than the media");
    return p;
}

void PadHeader::serialize(uint8_t* h) const {
    memset(h, 0, HEADER_SIZE);
    memcpy(h, "OTP1", 4);
    put_le16(h + 4, 1);
    h[6] = state;
    memcpy(h + 8, pad_id.data(), 16);
    put_le64(h + 24, pad_len);
    memcpy(h + 32, user_a.data(), 16);
    memcpy(h + 48, user_b.data(), 16);
    put_le32(h + 64, CHUNK_SIZE);
    memcpy(h + 68, pad_hash.data(), 32);
}

std::string check_words(const std::array<uint8_t, 32>& hash) {
    std::string out;
    for (int w = 0; w < 6; w++) {
        unsigned idx = 0;
        for (int b = 0; b < 11; b++) {
            int bit = w * 11 + b;
            idx = (idx << 1) | ((hash[bit / 8] >> (7 - bit % 8)) & 1);
        }
        if (w) out += ' ';
        out += WORDS[idx];
    }
    return out;
}

}  // namespace dcy
