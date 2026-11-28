// dcypher-mkpad: writes a pad image in the media format of spec Section 4.2.
//
// TEST TOOL ONLY. Pad generation is not in the scope of this project: real
// pads must come from dedicated hardware with a physical entropy source. This
// tool uses the operating system random generator, which does not meet
// condition 1 of Section 4.1. Use it for tests and development.
//
// --prng uses the basic ChaCha20 generator in prng.h with a random 32-byte
// seed instead; --seed HEX gives the seed, so that the same pad can be made
// again. Both are for tests only.
#include "pad_format.h"
#include "prng.h"

#include <fcntl.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>

using namespace dcy;

static void write_at(int fd, uint64_t off, const uint8_t* p, size_t n) {
    while (n) {
        ssize_t w = pwrite(fd, p, n, off_t(off));
        if (w <= 0) throw Error("write failed");
        p += w;
        off += uint64_t(w);
        n -= size_t(w);
    }
}

int main(int argc, char** argv) {
    bool prng = false;
    std::string seed_hex;
    while (argc > 1 && argv[1][0] == '-' && argv[1][1] == '-') {
        std::string a = argv[1];
        if (a == "--prng") prng = true;
        else if (a == "--seed" && argc > 2) {
            prng = true;
            seed_hex = argv[2];
            argv++, argc--;
        } else {
            argc = 0;
            break;
        }
        argv++, argc--;
    }
    if (argc != 6) {
        fprintf(stderr,
                "Usage: dcypher-mkpad [--prng | --seed HEX64] ACCOUNT_ID_1 ACCOUNT_ID_2 SIZE_MIB OUT_1 OUT_2\n"
                "  default    pad bytes from the OS random generator (libsodium randombytes)\n"
                "  --prng     pad bytes from the basic ChaCha20 generator, random seed\n"
                "  --seed X   the same generator with seed X (64 hex characters): the pad is reproducible\n"
                "TEST TOOL ONLY: the bytes are not from a physical entropy source.\n");
        return 2;
    }
    try {
        if (sodium_init() < 0) throw Error("libsodium init failed");
        uint8_t seed[32];
        if (!seed_hex.empty()) {
            if (!unhex(seed_hex, seed, 32)) throw Error("the seed is 64 hex characters");
        } else {
            randombytes_buf(seed, 32);
        }
        ChaChaPrng gen(seed);
        sodium_memzero(seed, 32);
        PadHeader h;
        if (!unhex(argv[1], h.user_a.data(), 16) || !unhex(argv[2], h.user_b.data(), 16))
            throw Error("an account ID is 32 hex characters");
        if (h.user_a == h.user_b) throw Error("the account IDs are the same");
        if (memcmp(h.user_a.data(), h.user_b.data(), 16) > 0) std::swap(h.user_a, h.user_b);
        h.pad_len = strtoull(argv[3], nullptr, 10) * CHUNK_SIZE;
        if (h.pad_len < CHUNK_SIZE || h.pad_len > MAX_PAD_LEN) throw Error("bad size");
        h.pad_id = random_id();

        int fd[2];
        for (int i = 0; i < 2; i++) {
            fd[i] = open(argv[4 + i], O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
            if (fd[i] < 0) throw Error(std::string("cannot open ") + argv[4 + i]);
        }
        SecureBuf chunk(CHUNK_SIZE);
        crypto_hash_sha256_state full;
        crypto_hash_sha256_init(&full);
        for (uint64_t c = 0; c < h.n_chunks(); c++) {
            size_t len = h.chunk_len(c);
            if (prng) gen.fill(chunk.data(), len);
            else randombytes_buf(chunk.data(), len);
            uint8_t sum[32];
            crypto_hash_sha256(sum, chunk.data(), len);
            crypto_hash_sha256_update(&full, chunk.data(), len);
            for (int i = 0; i < 2; i++) {
                write_at(fd[i], h.table_off() + 32 * c, sum, 32);
                write_at(fd[i], h.data_off() + c * CHUNK_SIZE, chunk.data(), len);
            }
        }
        crypto_hash_sha256_final(&full, h.pad_hash.data());
        uint8_t hdr[HEADER_SIZE];
        h.serialize(hdr);
        for (int i = 0; i < 2; i++) {
            write_at(fd[i], 0, hdr, HEADER_SIZE);
            if (fsync(fd[i]) != 0) throw Error("flush failed");
            close(fd[i]);
        }
        gen.wipe();
        printf("Generator:  %s\n", prng ? (seed_hex.empty() ? "ChaCha20 PRNG, random seed" : "ChaCha20 PRNG, given seed")
                                          : "OS random generator");
        printf("Pad ID:     %s\nMessages:   %llu for each direction\nCheck code: %s\n", hex(h.pad_id).c_str(),
               static_cast<unsigned long long>(h.slots()), check_words(h.pad_hash).c_str());
    } catch (const Error& e) {
        fprintf(stderr, "Error: %s\n", e.what());
        return 1;
    }
    return 0;
}
