// dcypher-mkpad: writes a pad image in the media format of spec Section 4.2.
//
// TEST TOOL ONLY. Pad generation is not in the scope of this project: real
// pads must come from dedicated hardware with a physical entropy source. This
// tool uses the operating system random generator, which does not meet
// condition 1 of Section 4.1. Use it for tests and development.
#include "pad_format.h"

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
    if (argc != 6) {
        fprintf(stderr,
                "Usage: dcypher-mkpad ACCOUNT_ID_1 ACCOUNT_ID_2 SIZE_MIB OUT_1 OUT_2\n"
                "TEST TOOL ONLY: the bytes are not from a physical entropy source.\n");
        return 2;
    }
    try {
        if (sodium_init() < 0) throw Error("libsodium init failed");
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
            randombytes_buf(chunk.data(), len);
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
        printf("Pad ID:     %s\nMessages:   %llu for each direction\nCheck code: %s\n", hex(h.pad_id).c_str(),
               static_cast<unsigned long long>(h.slots()), check_words(h.pad_hash).c_str());
    } catch (const Error& e) {
        fprintf(stderr, "Error: %s\n", e.what());
        return 1;
    }
    return 0;
}
