#include "helpers.h"

#include <fcntl.h>
#include <ftw.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <set>

namespace t {

static std::vector<std::string> g_dirs;
static pid_t g_main_pid = 0;

static int rm_cb(const char* path, const struct stat*, int, struct FTW*) { return remove(path); }
static void cleanup() {
    if (getpid() != g_main_pid) return;  // a forked child must not remove the files
    for (auto& d : g_dirs) nftw(d.c_str(), rm_cb, 16, FTW_DEPTH | FTW_PHYS);
}

std::string temp_dir() {
    const char* base = getenv("TMPDIR");
    std::string tmpl = std::string(base && *base ? base : "/tmp") + "/dcypher-test-XXXXXX";
    if (!mkdtemp(tmpl.data())) throw Failure("mkdtemp failed");
    g_dirs.push_back(tmpl);
    return tmpl;
}

Bytes read_at(const std::string& path, uint64_t off, size_t n) {
    Bytes b(n);
    int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0 || pread(fd, b.data(), n, off_t(off)) != ssize_t(n)) throw Failure("read_at failed: " + path);
    close(fd);
    return b;
}

void write_at(const std::string& path, uint64_t off, const uint8_t* p, size_t n) {
    int fd = open(path.c_str(), O_WRONLY | O_CREAT, 0600);
    if (fd < 0 || pwrite(fd, p, n, off_t(off)) != ssize_t(n)) throw Failure("write_at failed: " + path);
    close(fd);
}

void copy_file(const std::string& from, const std::string& to) {
    Bytes b = read_file(from);
    write_at(to, 0, b.data(), b.size());
}

PadHeader make_pad(Id16 a, Id16 b, unsigned mib, const std::string& out1, const std::string& out2) {
    PadHeader h;
    if (memcmp(a.data(), b.data(), 16) > 0) std::swap(a, b);
    h.user_a = a;
    h.user_b = b;
    h.pad_len = uint64_t(mib) * CHUNK_SIZE;
    h.pad_id = random_id();
    Bytes img(h.media_size());
    randombytes_buf(img.data() + h.data_off(), h.pad_len);
    for (uint64_t c = 0; c < h.n_chunks(); c++)
        crypto_hash_sha256(img.data() + h.table_off() + 32 * c, img.data() + h.data_off() + c * CHUNK_SIZE,
                           h.chunk_len(c));
    crypto_hash_sha256(h.pad_hash.data(), img.data() + h.data_off(), h.pad_len);
    h.serialize(img.data());
    write_at(out1, 0, img.data(), img.size());
    if (!out2.empty()) write_at(out2, 0, img.data(), img.size());
    return h;
}

std::unique_ptr<Sealer> test_sealer(const std::string& dir, const std::string& passphrase) {
    make_dir(dir);
    return make_passphrase_sealer(dir, derive_passphrase_key(dir, passphrase, PwParams::test()));
}

int Hub::accept(const uint8_t* env) {
    Id16 rcpt, tag;
    memcpy(rcpt.data(), env, 16);
    memcpy(tag.data(), env + 16, 16);
    auto it = tags.find(rcpt);
    if (it == tags.end() || !it->second.erase(tag)) return 1;
    queue[rcpt].push_back({Bytes(env + 16, env + ENVELOPE_SIZE), false});
    return 0;
}

void Hub::run() {
    for (bool progress = true; progress;) {
        progress = false;
        for (FakeTx* tx : txs) {
            if (!tx->m) continue;
            while (!tx->results.empty()) {
                auto r = tx->results.front();
                tx->results.pop_front();
                tx->m->on_send_result(r.first, r.second);
                progress = true;
            }
            if (hold || !tx->online) continue;
            for (;;) {
                auto& q = queue[tx->me];
                auto e = std::find_if(q.begin(), q.end(), [](const Entry& x) { return !x.delivered; });
                if (e == q.end()) break;
                e->delivered = true;
                Bytes d = e->delivery;
                tx->m->on_delivery(d.data());
                progress = true;
            }
        }
    }
}

Peer::Peer(Hub& hub, bool companion_role) : dir(temp_dir()), companion(companion_role), tx(hub) { open(); }

void Peer::open() {
    sealer = test_sealer(dir);
    m = std::make_unique<Messenger>(dir, *sealer, &tx, companion);
    m->on_event = [this](const Event& e) { events.push_back(e); };
    tx.m = m.get();
    tx.me = m->account_id();
    m->rescan_media();
    connect();
}

void Peer::close() {
    disconnect();
    tx.m = nullptr;
    tx.results.clear();
    m.reset();
    sealer.reset();
}

void Peer::connect() {
    tx.online = true;
    for (auto& e : tx.hub.queue[tx.me]) e.delivered = false;  // a new login gets the queue again
    m->on_connected();
}

void Peer::disconnect() {
    tx.online = false;
    if (m) m->on_disconnected();
}

Id16 Peer::import(const std::string& media, const std::string& name, bool link) {
    m->check_import(media, link);
    {
        Media md(media);
        PadStore::import(md, m->vault(), nullptr);
    }
    m->add_media_path(media);
    return m->finish_import(media, name, link);
}

int Peer::count(Event::Type type) const {
    return int(std::count_if(events.begin(), events.end(), [&](const Event& e) { return e.type == type; }));
}

Pair::Pair(unsigned mib) {
    media_a = a.dir + "/media.img";
    media_b = b.dir + "/media.img";
    header = make_pad(a.id(), b.id(), mib, media_a, media_b);
    ca = a.import(media_a, "Bob");
    cb = b.import(media_b, "Alice");
    hub.run();
}

}  // namespace t

int main(int argc, char** argv) {
    t::g_main_pid = getpid();
    atexit(t::cleanup);
    signal(SIGPIPE, SIG_IGN);
    dcy::harden_process();
    // The tests stop processes, not the power: skip the flush-to-disk calls
    // so that the run time does not depend on the disk. DCYPHER_TEST_FSYNC=1
    // keeps them.
    dcy::g_test_no_fsync = !getenv("DCYPHER_TEST_FSYNC");
    // Usage: dcypher-tests [NAME_PART] [SHARD/COUNT]   (for example: dcypher-tests "" 2/4)
    std::string filter = argc > 1 ? argv[1] : "";
    int shard = 0, shards = 1, index = 0;
    if (argc > 2) sscanf(argv[2], "%d/%d", &shard, &shards);
    int failed = 0, ran = 0;
    for (auto& e : t::Registry::all()) {
        if (!filter.empty() && std::string(e.name).find(filter) == std::string::npos) continue;
        if (index++ % shards != shard % shards) continue;
        ran++;
        uint64_t t0 = dcy::now_ms();
        try {
            e.fn();
            std::cout << "ok    " << e.name << " (" << dcy::now_ms() - t0 << " ms)" << std::endl;
        } catch (const std::exception& ex) {
            failed++;
            std::cout << "FAIL  " << e.name << ": " << ex.what() << std::endl;
        }
    }
    std::cout << ran - failed << " of " << ran << " tests passed" << std::endl;
    return failed ? 1 : 0;
}
