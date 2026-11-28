// A basic pseudo-random generator for TEST pads.
//
// It is the ChaCha20 stream cipher (Bernstein's original layout: 64-bit block
// counter, 64-bit nonce) run as a keystream generator from a 32-byte seed.
// The output is the ChaCha20 keystream for that seed with nonce 0, so a unit
// test can compare it with libsodium crypto_stream_chacha20.
//
// NOT FOR REAL PADS. The output is deterministic: anyone with the 32-byte
// seed can make the whole pad again. Its strength is computational, not
// information-theoretic, so condition 1 of spec Section 4.1 is not met.
// Real pads come from hardware with a physical entropy source.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace dcy {

class ChaChaPrng {
public:
    explicit ChaChaPrng(const uint8_t seed[32]) {
        state_[0] = 0x61707865;  // "expand 32-byte k"
        state_[1] = 0x3320646e;
        state_[2] = 0x79622d32;
        state_[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) state_[4 + i] = load32(seed + 4 * i);
        state_[12] = state_[13] = 0;  // block counter
        state_[14] = state_[15] = 0;  // nonce
    }
    ~ChaChaPrng() { wipe(); }
    ChaChaPrng(const ChaChaPrng&) = delete;
    ChaChaPrng& operator=(const ChaChaPrng&) = delete;

    void fill(uint8_t* out, size_t n) {
        while (n) {
            if (used_ == 64) {
                block();
                used_ = 0;
            }
            size_t take = 64 - used_ < n ? 64 - used_ : n;
            memcpy(out, buf_ + used_, take);
            used_ += take;
            out += take;
            n -= take;
        }
    }

    void wipe() {
        volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(this);
        for (size_t i = 0; i < sizeof(*this); i++) p[i] = 0;
    }

private:
    static uint32_t load32(const uint8_t* p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
    static uint32_t rotl(uint32_t v, int c) { return (v << c) | (v >> (32 - c)); }
    static void quarter(uint32_t* x, int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
    }

    // One 64-byte block: 20 rounds (10 column + diagonal double rounds), add
    // the input words, write little-endian, then step the 64-bit counter.
    void block() {
        uint32_t x[16];
        memcpy(x, state_, sizeof(x));
        for (int i = 0; i < 10; i++) {
            quarter(x, 0, 4, 8, 12);
            quarter(x, 1, 5, 9, 13);
            quarter(x, 2, 6, 10, 14);
            quarter(x, 3, 7, 11, 15);
            quarter(x, 0, 5, 10, 15);
            quarter(x, 1, 6, 11, 12);
            quarter(x, 2, 7, 8, 13);
            quarter(x, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            uint32_t v = x[i] + state_[i];
            buf_[4 * i] = uint8_t(v);
            buf_[4 * i + 1] = uint8_t(v >> 8);
            buf_[4 * i + 2] = uint8_t(v >> 16);
            buf_[4 * i + 3] = uint8_t(v >> 24);
        }
        if (++state_[12] == 0) ++state_[13];
        volatile uint32_t* vx = x;
        for (int i = 0; i < 16; i++) vx[i] = 0;
    }

    uint32_t state_[16];
    uint8_t buf_[64];
    size_t used_ = 64;
};

}  // namespace dcy
