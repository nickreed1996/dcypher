// dcypher-padcheck: checks pad media files against spec Sections 4.2 and 4.3
// and runs statistical tests on the pad bytes.
//
//   dcypher-padcheck PAD_FILE...   format, hashes, copies, layout and statistics
//   dcypher-padcheck --raw FILE    statistics only, for any file of random bytes
//
// Statistical tests can find a broken or biased generator. They cannot prove
// that bytes are truly random: the output of a good pseudo-random generator
// passes them too. Condition 1 of Section 4.1 is a property of the source.
#include "pad_format.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <set>
#include <vector>

using namespace dcy;

namespace {

int g_fail = 0;

void result(bool ok, const char* name, const std::string& detail) {
    printf("  %-4s %-34s %s\n", ok ? "ok" : "FAIL", name, detail.c_str());
    if (!ok) g_fail++;
}

std::string fmt(const char* f, double a, double b = 0, double c = 0) {
    char buf[200];
    snprintf(buf, sizeof buf, f, a, b, c);
    return buf;
}

void read_exact(int fd, uint64_t off, uint8_t* p, size_t n) {
    while (n) {
        ssize_t r = pread(fd, p, n, off_t(off));
        if (r <= 0) throw Error("read failed");
        p += r;
        off += uint64_t(r);
        n -= size_t(r);
    }
}

// Upper-tail p-value of a chi-square statistic (Wilson-Hilferty; accurate to
// about 1e-3 for 255 degrees of freedom, which is enough for pass/fail).
double chi2_p(double x, double k) {
    double z = (std::cbrt(x / k) - (1 - 2 / (9 * k))) / std::sqrt(2 / (9 * k));
    return 0.5 * std::erfc(z / std::sqrt(2.0));
}
double two_sided_p(double z) { return std::erfc(std::fabs(z) / std::sqrt(2.0)); }

// Byte statistics over one stream, in the style of the `ent` program and
// NIST SP 800-22 (frequency and runs tests).
struct Stats {
    uint64_t count[256] = {};
    uint64_t n = 0, transitions = 0;
    int last_bit = -1;
    long double sxy = 0, sx = 0, sxx = 0;
    int first = -1, prev = -1;
    uint64_t mc_in = 0, mc_total = 0;
    uint8_t mc_buf[6];
    int mc_fill = 0;
    std::vector<double> chunk_p;
    uint64_t chunk_count[256] = {};
    uint64_t chunk_n = 0;

    static int inner_transitions(int b) {
        int t = 0;
        for (int i = 7; i > 0; i--) t += ((b >> i) & 1) != ((b >> (i - 1)) & 1);
        return t;
    }

    void add(const uint8_t* p, size_t len) {
        static int inner[256];
        static bool init = false;
        if (!init) {
            for (int b = 0; b < 256; b++) inner[b] = inner_transitions(b);
            init = true;
        }
        for (size_t i = 0; i < len; i++) {
            int b = p[i];
            count[b]++;
            chunk_count[b]++;
            transitions += unsigned(inner[b]);
            if (last_bit >= 0) transitions += unsigned(last_bit != (b >> 7));
            last_bit = b & 1;
            if (prev >= 0) sxy += (long double)prev * b;
            else first = b;
            sx += b;
            sxx += (long double)b * b;
            prev = b;
            mc_buf[mc_fill++] = uint8_t(b);
            if (mc_fill == 6) {
                double x = (mc_buf[0] << 16 | mc_buf[1] << 8 | mc_buf[2]) / 16777216.0;
                double y = (mc_buf[3] << 16 | mc_buf[4] << 8 | mc_buf[5]) / 16777216.0;
                mc_in += (x * x + y * y) <= 1.0;
                mc_total++;
                mc_fill = 0;
            }
        }
        n += len;
        chunk_n += len;
    }
    void end_chunk() {
        if (chunk_n < 256 * 50) return;  // too small for a chi-square test
        double e = double(chunk_n) / 256, x = 0;
        for (int b = 0; b < 256; b++) x += (double(chunk_count[b]) - e) * (double(chunk_count[b]) - e) / e;
        chunk_p.push_back(chi2_p(x, 255));
        std::fill(std::begin(chunk_count), std::end(chunk_count), 0);
        chunk_n = 0;
    }

    void report() {
        end_chunk();
        double N = double(n);
        double e = N / 256, chi = 0, ent = 0;
        uint64_t ones = 0;
        for (int b = 0; b < 256; b++) {
            double c = double(count[b]);
            chi += (c - e) * (c - e) / e;
            if (c > 0) ent -= c / N * std::log2(c / N);
            ones += count[b] * uint64_t(__builtin_popcount(unsigned(b)));
        }
        double pchi = chi2_p(chi, 255);
        result(pchi > 1e-4 && pchi < 1 - 1e-4, "byte frequencies (chi-square)",
               fmt("chi2 = %.1f (255 dof, expect about 255), p = %.4f", chi, pchi));
        result(ent > 7.9999, "entropy", fmt("%.6f bits per byte (max 8)", ent));
        double bits = N * 8;
        double z1 = (double(ones) - bits / 2) / std::sqrt(bits / 4);
        double p1 = two_sided_p(z1);
        result(p1 > 1e-4, "monobit (NIST 2.1)", fmt("ones = %.6f of all bits, p = %.4f", double(ones) / bits, p1));
        double pi = double(ones) / bits;
        double runs = double(transitions) + 1;
        double zr = (runs - 2 * bits * pi * (1 - pi)) / (2 * std::sqrt(2 * bits) * pi * (1 - pi));
        double pr = two_sided_p(zr);
        result(pr > 1e-4, "runs (NIST 2.3)", fmt("runs = %.0f, expected %.0f, p = %.4f", runs, 2 * bits * pi * (1 - pi), pr));
        long double sxy2 = sxy + (long double)prev * first;  // wrap around, as ent does
        long double scc = (N * sxy2 - sx * sx) / (N * sxx - sx * sx);
        double zs = double(scc) * std::sqrt(N);
        result(two_sided_p(zs) > 1e-4, "serial correlation", fmt("%.6f (0 is ideal), p = %.4f", double(scc), two_sided_p(zs)));
        double mpi = 4.0 * double(mc_in) / double(mc_total);
        double sd = 4.0 * std::sqrt(M_PI / 4 * (1 - M_PI / 4) / double(mc_total));
        result(std::fabs(mpi - M_PI) < 5 * sd, "Monte Carlo pi", fmt("%.6f (error %.4f%%)", mpi, 100 * std::fabs(mpi - M_PI) / M_PI));
        if (!chunk_p.empty()) {
            size_t lo = 0;
            for (double p : chunk_p) lo += p < 0.01;
            double m = double(chunk_p.size()) * 0.01;
            // Binomial tail: flag only a count far above the expected 1%.
            bool ok = double(lo) <= m + 4 * std::sqrt(m * 0.99) + 2;
            result(ok, "per-MiB chi-square", fmt("%.0f of %.0f chunks with p < 0.01 (expect about %.1f)", double(lo),
                                                 double(chunk_p.size()), m));
        }
    }
};

struct PadFile {
    std::string path;
    PadHeader h;
    std::array<uint8_t, 32> file_hash{};
    std::vector<std::array<uint8_t, 32>> chunk_hashes;
};

bool check_pad(const std::string& path, PadFile& out, bool stats) {
    printf("\n%s\n", path.c_str());
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        result(false, "open", "cannot open the file");
        return false;
    }
    struct stat st;
    fstat(fd, &st);
    uint64_t size = uint64_t(st.st_size);
    uint8_t hdr[HEADER_SIZE];
    PadHeader h;
    try {
        read_exact(fd, 0, hdr, HEADER_SIZE);
        h = PadHeader::parse(hdr, size);
    } catch (const Error& e) {
        result(false, "header (4.2)", e.what());
        close(fd);
        return false;
    }
    result(true, "header (4.2)", "magic OTP1, version 1, chunk size 1 MiB, reserved bytes zero");
    result(h.state == PAD_RAW, "state", h.state == PAD_RAW ? "raw, as written by the generator" : "bound (already imported)");
    result(memcmp(h.user_a.data(), h.user_b.data(), 16) < 0, "user A has the lower ID (4.3)",
           "A " + hex(h.user_a).substr(0, 8) + "...  B " + hex(h.user_b).substr(0, 8) + "...");
    result(size == h.media_size(), "media size",
           fmt("%.0f bytes = header + %.0f-entry table + pad data", double(size), double(h.n_chunks())));
    out.path = path;
    out.h = h;

    uint64_t half = h.half_len(), slots = h.slots();
    bool layout = slots > 0 && slots * SLOT_SIZE <= half && half * 2 <= h.pad_len;
    result(layout, "slot layout (4.3)",
           fmt("%.0f bytes per half, %.0f slots of 4,144 bytes, %.0f bytes unused per half", double(half), double(slots),
               double(half - slots * SLOT_SIZE)));

    crypto_hash_sha256_state full, whole;
    crypto_hash_sha256_init(&full);
    crypto_hash_sha256_init(&whole);
    crypto_hash_sha256_update(&whole, hdr, HEADER_SIZE);
    std::vector<uint8_t> table(32 * h.n_chunks());
    read_exact(fd, h.table_off(), table.data(), table.size());
    crypto_hash_sha256_update(&whole, table.data(), table.size());

    // Address tags and MAC keys, to check that none repeats (a repeat would
    // mean repeated pad bytes, and two equal tags would confuse the receive
    // table of Section 7.4).
    std::vector<std::array<uint8_t, 16>> tags;
    std::vector<std::array<uint8_t, 32>> macs;
    tags.reserve(2 * slots);
    macs.reserve(2 * slots);
    std::vector<uint8_t> data(h.pad_len);  // test pads are small; read all of it
    SecureBuf chunk(CHUNK_SIZE);
    Stats s;
    uint64_t bad_chunks = 0;
    for (uint64_t c = 0; c < h.n_chunks(); c++) {
        size_t len = h.chunk_len(c);
        read_exact(fd, h.data_off() + c * CHUNK_SIZE, chunk.data(), len);
        std::array<uint8_t, 32> sum;
        crypto_hash_sha256(sum.data(), chunk.data(), len);
        if (memcmp(sum.data(), &table[32 * c], 32) != 0) bad_chunks++;
        out.chunk_hashes.push_back(sum);
        crypto_hash_sha256_update(&full, chunk.data(), len);
        crypto_hash_sha256_update(&whole, chunk.data(), len);
        memcpy(&data[c * CHUNK_SIZE], chunk.data(), len);
        if (stats) {
            s.add(chunk.data(), len);
            s.end_chunk();
        }
    }
    close(fd);
    std::array<uint8_t, 32> pad_hash;
    crypto_hash_sha256_final(&full, pad_hash.data());
    crypto_hash_sha256_final(&whole, out.file_hash.data());
    result(bad_chunks == 0, "chunk check table (4.2)",
           fmt("%.0f of %.0f chunk hashes match", double(h.n_chunks() - bad_chunks), double(h.n_chunks())));
    result(pad_hash == h.pad_hash, "full pad SHA-256 (4.2)", pad_hash == h.pad_hash ? "matches the header" : "DIFFERENT");
    printf("       check code: %s\n", check_words(h.pad_hash).c_str());

    for (int half_i = 0; half_i < 2; half_i++)
        for (uint64_t i = 0; i < slots; i++) {
            const uint8_t* slot = &data[uint64_t(half_i) * half + i * SLOT_SIZE];
            std::array<uint8_t, 16> t;
            std::array<uint8_t, 32> k;
            memcpy(t.data(), slot + SLOT_TAG_OFF, 16);
            memcpy(k.data(), slot + SLOT_MAC_OFF, 32);
            tags.push_back(t);
            macs.push_back(k);
        }
    std::sort(tags.begin(), tags.end());
    std::sort(macs.begin(), macs.end());
    bool tag_ok = std::adjacent_find(tags.begin(), tags.end()) == tags.end();
    bool mac_ok = std::adjacent_find(macs.begin(), macs.end()) == macs.end();
    result(tag_ok && mac_ok, "no repeated tags or MAC keys",
           fmt("%.0f address tags and %.0f Poly1305 keys over both halves, all different", double(tags.size()),
               double(macs.size())));
    auto ch = out.chunk_hashes;
    std::sort(ch.begin(), ch.end());
    result(std::adjacent_find(ch.begin(), ch.end()) == ch.end(), "no repeated 1 MiB chunks", "");
    bool halves_differ = memcmp(&data[0], &data[half], std::min<uint64_t>(half, 4096)) != 0;
    result(halves_differ, "half A differs from half B", "");
    sodium_memzero(data.data(), data.size());
    if (stats) s.report();
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (sodium_init() < 0) return 1;
    if (argc < 2) {
        fprintf(stderr, "Usage: dcypher-padcheck PAD_FILE...\n       dcypher-padcheck --raw FILE\n");
        return 2;
    }
    try {
        if (std::string(argv[1]) == "--raw") {
            if (argc != 3) return 2;
            int fd = open(argv[2], O_RDONLY | O_CLOEXEC);
            if (fd < 0) throw Error("cannot open the file");
            printf("\n%s (raw bytes)\n", argv[2]);
            Stats s;
            std::vector<uint8_t> buf(CHUNK_SIZE);
            ssize_t r;
            while ((r = read(fd, buf.data(), buf.size())) > 0) {
                s.add(buf.data(), size_t(r));
                s.end_chunk();
            }
            close(fd);
            s.report();
        } else {
            std::vector<PadFile> pads;
            std::set<Id16> seen;
            for (int i = 1; i < argc; i++) {
                PadFile p;
                // Statistics once per pad: the copies of a pad are the same bytes.
                bool fresh = true;
                {
                    int fd = open(argv[i], O_RDONLY | O_CLOEXEC);
                    uint8_t hdr[HEADER_SIZE];
                    if (fd >= 0 && pread(fd, hdr, HEADER_SIZE, 0) == HEADER_SIZE) {
                        Id16 id;
                        memcpy(id.data(), hdr + 8, 16);
                        fresh = seen.insert(id).second;
                    }
                    if (fd >= 0) close(fd);
                }
                if (check_pad(argv[i], p, fresh)) pads.push_back(p);
            }
            if (pads.size() > 1) {
                printf("\nAcross files\n");
                std::map<Id16, std::vector<const PadFile*>> by_id;
                for (auto& p : pads) by_id[p.h.pad_id].push_back(&p);
                for (auto& [id, list] : by_id) {
                    bool same = true;
                    for (auto* p : list) same = same && p->file_hash == list[0]->file_hash;
                    result(same, "copies are identical",
                           "pad " + hex(id).substr(0, 8) + ": " + std::to_string(list.size()) + " file(s)");
                }
                // Different pads must share no bytes (condition 3 across pads,
                // and a test for a generator that repeats its output).
                std::map<std::array<uint8_t, 32>, Id16> owner;
                size_t shared = 0;
                for (auto& [id, list] : by_id)
                    for (auto& c : list[0]->chunk_hashes) {
                        auto [it, ins] = owner.emplace(c, id);
                        if (!ins && it->second != id) shared++;
                    }
                result(shared == 0, "different pads share no chunk",
                       std::to_string(by_id.size()) + " different pads, " + std::to_string(shared) + " shared chunks");
            }
        }
    } catch (const Error& e) {
        fprintf(stderr, "Error: %s\n", e.what());
        return 1;
    }
    printf("\n%s\n", g_fail ? "SOME CHECKS FAILED" : "All checks passed.");
    return g_fail ? 1 : 0;
}
