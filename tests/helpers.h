// Test harness: a small test registry, a pad writer, and an in-memory relay
// ("Hub") that can act as a hostile server.
#pragma once
#include "messenger.h"

#include <algorithm>
#include <deque>
#include <iostream>
#include <map>
#include <set>
#include <sstream>

namespace t {
using namespace dcy;

struct Failure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Registry {
    struct Entry {
        const char* name;
        void (*fn)();
    };
    static std::vector<Entry>& all() {
        static std::vector<Entry> v;
        return v;
    }
    Registry(const char* name, void (*fn)()) { all().push_back({name, fn}); }
};

#define TEST(name)                                   \
    static void name();                              \
    static ::t::Registry reg_##name(#name, name);    \
    static void name()

#define CHECK(cond)                                                                          \
    do {                                                                                     \
        if (!(cond)) {                                                                       \
            std::ostringstream os_;                                                          \
            os_ << __FILE__ << ":" << __LINE__ << ": CHECK(" #cond ") failed";               \
            throw ::t::Failure(os_.str());                                                   \
        }                                                                                    \
    } while (0)

#define CHECK_THROWS(expr)                                                                   \
    do {                                                                                     \
        bool threw_ = false;                                                                 \
        try {                                                                                \
            expr;                                                                            \
        } catch (const ::dcy::Error&) {                                                      \
            threw_ = true;                                                                   \
        }                                                                                    \
        if (!threw_) {                                                                       \
            std::ostringstream os_;                                                          \
            os_ << __FILE__ << ":" << __LINE__ << ": expected an Error from " #expr;         \
            throw ::t::Failure(os_.str());                                                   \
        }                                                                                    \
    } while (0)

std::string temp_dir();  // a new empty directory, removed at exit
Bytes read_at(const std::string& path, uint64_t off, size_t n);
void write_at(const std::string& path, uint64_t off, const uint8_t* p, size_t n);
void copy_file(const std::string& from, const std::string& to);

// Writes the same raw pad to two files. Returns the header.
PadHeader make_pad(Id16 a, Id16 b, unsigned mib, const std::string& out1, const std::string& out2);

std::unique_ptr<Sealer> test_sealer(const std::string& dir, const std::string& passphrase = "test passphrase");

struct FakeTx;

// In-memory relay with the server rules of Section 7: an envelope is accepted
// only if its address tag is in the recipient's pending set; the tag is then
// deleted. The test can hold, drop, change, reorder and replay messages.
struct Hub {
    struct Entry {
        Bytes delivery;  // tag | ciphertext | mac
        bool delivered = false;
    };
    std::map<Id16, std::set<Id16>> tags;
    std::map<Id16, std::deque<Entry>> queue;
    std::vector<FakeTx*> txs;
    std::vector<Bytes> log;  // every envelope that a client sent
    bool hold = false;       // queue messages but do not deliver them

    int accept(const uint8_t* env);
    void run();  // process until nothing more happens
};

struct FakeTx : Transport {
    Hub& hub;
    Id16 me{};
    Messenger* m = nullptr;
    bool online = false;
    std::deque<std::pair<uint64_t, int>> results;

    explicit FakeTx(Hub& h) : hub(h) { hub.txs.push_back(this); }
    ~FakeTx() override { hub.txs.erase(std::find(hub.txs.begin(), hub.txs.end(), this)); }
    bool connected() override { return online; }
    void send_envelope(uint64_t req, const uint8_t* env) override {
        hub.log.emplace_back(env, env + ENVELOPE_SIZE);
        results.emplace_back(req, hub.accept(env));
    }
    void sync_tags(const std::vector<Id16>& v) override {
        auto& set = hub.tags[me];
        set.clear();
        for (auto& tag : v) add_one(tag);
    }
    void add_tags(const std::vector<Id16>& v) override {
        for (auto& tag : v) add_one(tag);
    }
    void del_tags(const std::vector<Id16>& v) override {
        for (auto& tag : v) hub.tags[me].erase(tag);
    }
    void ack(const Id16& tag) override {
        auto& q = hub.queue[me];
        for (auto it = q.begin(); it != q.end(); ++it)
            if (memcmp(it->delivery.data(), tag.data(), 16) == 0) {
                q.erase(it);
                return;
            }
    }
    void defer(const Id16&) override {}

private:
    void add_one(const Id16& tag) {
        for (auto& e : hub.queue[me])
            if (memcmp(e.delivery.data(), tag.data(), 16) == 0) return;  // queued: the tag is used
        hub.tags[me].insert(tag);
    }
};

// One client: a profile directory, a sealer, a transport and a Messenger.
struct Peer {
    std::string dir;
    bool companion;
    std::unique_ptr<Sealer> sealer;
    FakeTx tx;
    std::unique_ptr<Messenger> m;
    std::vector<Event> events;

    explicit Peer(Hub& hub, bool companion_role = false);
    void open();     // makes the Messenger and connects
    void close();    // like a program stop
    void connect();
    void disconnect();
    Id16 id() { return m->account_id(); }
    Id16 import(const std::string& media, const std::string& name, bool link = false);
    int count(Event::Type type) const;
    std::vector<MessageInfo> msgs(const Id16& contact) { return m->messages(contact); }
};

// Two peers with a shared pad of `mib` MiB. `ca` is the contact ID of b at a.
struct Pair {
    Hub hub;
    Peer a{hub}, b{hub};
    std::string media_a, media_b;
    PadHeader header;
    Id16 ca{}, cb{};
    explicit Pair(unsigned mib = 2);
    // Bytes on the medium for one slot (bound form, as stored).
    Bytes raw_slot(const std::string& media, int half, uint64_t slot) const {
        return read_at(media, header.data_off() + uint64_t(half) * header.half_len() + slot * SLOT_SIZE, SLOT_SIZE);
    }
};

}  // namespace t
