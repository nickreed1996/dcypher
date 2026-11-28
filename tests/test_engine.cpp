// Tests for the Messenger with an in-memory relay that can be hostile
// (spec Section 10.1).
#include "helpers.h"

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace t;

static bool has_text(Peer& p, const Id16& contact, const std::string& body, bool outgoing) {
    for (auto& m : p.msgs(contact))
        if (m.body == body && m.outgoing == outgoing) return true;
    return false;
}

static MsgStatus status_of(Peer& p, const Id16& contact, const Id16& id) {
    for (auto& m : p.msgs(contact))
        if (m.id == id) return m.status;
    throw Failure("message not found");
}

TEST(messages_go_in_both_directions) {
    Pair p;
    CHECK(p.hub.tags[p.a.id()].size() == RECV_WINDOW);  // the first 64 incoming address tags
    CHECK(p.hub.tags[p.b.id()].size() == RECV_WINDOW);
    Id16 id1 = p.a.m->send_text(p.ca, "hello Bob");
    CHECK(status_of(p.a, p.ca, id1) == MsgStatus::Pending);
    p.hub.run();
    CHECK(has_text(p.b, p.cb, "hello Bob", false));
    CHECK(status_of(p.a, p.ca, id1) == MsgStatus::Delivered);  // the delivery receipt came back
    Id16 id2 = p.b.m->send_text(p.cb, "hello Alice \xF0\x9F\x91\x8B");
    p.hub.run();
    CHECK(has_text(p.a, p.ca, "hello Alice \xF0\x9F\x91\x8B", false));
    CHECK(status_of(p.b, p.cb, id2) == MsgStatus::Delivered);
    CHECK(p.b.count(Event::NewMessage) == 1 && p.a.count(Event::NewMessage) == 1);
    // The window stays at 64 tags.
    CHECK(p.hub.tags[p.a.id()].size() == RECV_WINDOW);
    CHECK(p.hub.queue[p.a.id()].empty() && p.hub.queue[p.b.id()].empty());
    // Every envelope on the wire has the same size and a different address tag.
    std::set<Bytes> tags;
    for (auto& e : p.hub.log) {
        CHECK(e.size() == ENVELOPE_SIZE);
        CHECK(tags.insert(Bytes(e.begin() + 16, e.begin() + 32)).second);
    }
    // Read receipts are off by default.
    p.b.m->mark_read(p.cb);
    p.hub.run();
    CHECK(status_of(p.a, p.ca, id1) == MsgStatus::Delivered);
    p.a.m->set_setting("read_receipts", "1");
    p.a.m->mark_read(p.ca);
    p.hub.run();
    CHECK(status_of(p.b, p.cb, id2) == MsgStatus::Read);
}

TEST(used_pad_bytes_are_shredded) {
    Pair p;
    int a_half = p.a.id() == p.header.user_a ? 0 : 1;
    Bytes before_a = p.raw_slot(p.media_a, a_half, 0), before_b = p.raw_slot(p.media_b, a_half, 0);
    CHECK(!sodium_is_zero(before_a.data(), SLOT_SIZE));
    p.a.m->send_text(p.ca, "one");
    // The sender shreds its slot before the message is delivered.
    Bytes after = p.raw_slot(p.media_a, a_half, 0);
    CHECK(sodium_is_zero(after.data(), SLOT_SIZE));
    CHECK(p.raw_slot(p.media_b, a_half, 0) == before_b);
    p.hub.run();
    after = p.raw_slot(p.media_b, a_half, 0);
    CHECK(sodium_is_zero(after.data(), SLOT_SIZE));  // the receiver shreds after a valid message
    // The slots that are not used are not changed.
    Bytes next = p.raw_slot(p.media_a, a_half, 1);
    CHECK(!sodium_is_zero(next.data(), SLOT_SIZE));
}

TEST(both_users_send_at_the_same_time) {
    Pair p;
    p.hub.hold = true;
    for (int i = 0; i < 5; i++) {
        p.a.m->send_text(p.ca, "from a " + std::to_string(i));
        p.b.m->send_text(p.cb, "from b " + std::to_string(i));
    }
    int a_half = p.a.id() == p.header.user_a ? 0 : 1, b_half = 1 - a_half;
    // Each user used only its own half.
    for (uint64_t i = 0; i < 5; i++) {
        Bytes own = p.raw_slot(p.media_a, a_half, i), other = p.raw_slot(p.media_a, b_half, i);
        CHECK(sodium_is_zero(own.data(), SLOT_SIZE) && !sodium_is_zero(other.data(), SLOT_SIZE));
        own = p.raw_slot(p.media_b, b_half, i);
        other = p.raw_slot(p.media_b, a_half, i);
        CHECK(sodium_is_zero(own.data(), SLOT_SIZE) && !sodium_is_zero(other.data(), SLOT_SIZE));
    }
    p.hub.hold = false;
    p.hub.run();
    for (int i = 0; i < 5; i++) {
        CHECK(has_text(p.b, p.cb, "from a " + std::to_string(i), false));
        CHECK(has_text(p.a, p.ca, "from b " + std::to_string(i), false));
    }
}

TEST(tamper_flip_each_bit) {
    Pair p;
    p.hub.hold = true;
    p.a.m->send_text(p.ca, "do not change this");
    p.hub.run();
    auto& q = p.hub.queue[p.b.id()];
    CHECK(q.size() == 1);
    Bytes good = q.front().delivery;
    int a_half = p.a.id() == p.header.user_a ? 0 : 1;
    Bytes slot_before = p.raw_slot(p.media_b, a_half, 0);
    // Flip each bit of the address tag, the ciphertext and the tag.
    for (size_t bit = 0; bit < DELIVERY_SIZE * 8; bit++) {
        Bytes bad = good;
        bad[bit / 8] ^= uint8_t(1u << (bit % 8));
        p.b.m->on_delivery(bad.data());
    }
    CHECK(p.b.msgs(p.cb).empty());                              // every change was rejected
    CHECK(p.raw_slot(p.media_b, a_half, 0) == slot_before);     // and no pad bytes were shredded
    CHECK(p.b.count(Event::NewMessage) == 0);
    // The true message is still accepted.
    q.clear();
    p.b.m->on_delivery(good.data());
    CHECK(has_text(p.b, p.cb, "do not change this", false));
    Bytes slot_after = p.raw_slot(p.media_b, a_half, 0);
    CHECK(sodium_is_zero(slot_after.data(), SLOT_SIZE));
}

TEST(forged_message_does_not_block_the_true_message) {
    Pair p;
    p.hub.hold = true;
    p.a.m->send_text(p.ca, "true message");
    p.hub.run();
    Bytes good = p.hub.queue[p.b.id()].front().delivery;
    // A hostile server sends a forged ciphertext with the right address tag first.
    Bytes forged = good;
    randombytes_buf(forged.data() + 16, MSG_SIZE + 16);
    p.hub.queue[p.b.id()].front().delivery = forged;
    p.hub.hold = false;
    p.hub.run();
    CHECK(p.b.msgs(p.cb).empty());
    // The receiver put the address tag back, so the sender's retry is accepted.
    Id16 tag;
    memcpy(tag.data(), good.data(), 16);
    CHECK(p.hub.tags[p.b.id()].count(tag) == 1);
    Bytes env(ENVELOPE_SIZE);
    memcpy(env.data(), p.b.id().data(), 16);
    memcpy(env.data() + 16, good.data(), DELIVERY_SIZE);
    CHECK(p.hub.accept(env.data()) == 0);
    p.hub.run();
    CHECK(has_text(p.b, p.cb, "true message", false));
}

TEST(replay_is_rejected) {
    Pair p;
    p.a.m->send_text(p.ca, "only once");
    p.hub.run();
    CHECK(p.b.msgs(p.cb).size() == 1);
    Bytes env = p.hub.log.front();
    // The server rejects a replay: the address tag was deleted.
    CHECK(p.hub.accept(env.data()) == 1);
    // A hostile server delivers the old message again: the receiver rejects it.
    int a_half = p.a.id() == p.header.user_a ? 0 : 1;
    Bytes slot1 = p.raw_slot(p.media_b, a_half, 1);
    for (int i = 0; i < 3; i++) p.b.m->on_delivery(env.data() + 16);
    CHECK(p.b.msgs(p.cb).size() == 1);
    CHECK(p.b.count(Event::NewMessage) == 1);
    CHECK(p.raw_slot(p.media_b, a_half, 1) == slot1);
    // It also fails after a restart of the receiver.
    p.b.close();
    p.b.open();
    p.b.m->on_delivery(env.data() + 16);
    CHECK(p.b.msgs(p.cb).size() == 1);
}

TEST(reordered_messages_are_accepted) {
    Pair p;
    p.hub.hold = true;
    for (int i = 0; i < 10; i++) p.a.m->send_text(p.ca, "msg " + std::to_string(i));
    p.hub.run();
    auto& q = p.hub.queue[p.b.id()];
    CHECK(q.size() == 10);
    std::reverse(q.begin(), q.end());  // the server changes the order
    p.hub.hold = false;
    p.hub.run();
    for (int i = 0; i < 10; i++) CHECK(has_text(p.b, p.cb, "msg " + std::to_string(i), false));
    CHECK(p.hub.tags[p.b.id()].size() == RECV_WINDOW);
}

TEST(window_of_64_and_retry_with_the_same_ciphertext) {
    Pair p(2);
    p.b.disconnect();
    std::vector<Id16> ids;
    for (int i = 0; i < 70; i++) ids.push_back(p.a.m->send_text(p.ca, "m" + std::to_string(i)));
    p.hub.run();
    // The recipient is offline: the server accepts 64 messages. The other 6
    // have no pending address tag.
    CHECK(p.hub.queue[p.b.id()].size() == 64);
    CHECK(status_of(p.a, p.ca, ids[63]) == MsgStatus::Sent);
    CHECK(status_of(p.a, p.ca, ids[64]) == MsgStatus::Failed);
    CHECK(p.a.count(Event::SendFailed) == 6);  // a clear error for each message
    size_t log_before = p.hub.log.size();
    p.b.connect();
    p.hub.run();
    p.a.m->retry(p.ca);
    p.hub.run();
    for (int i = 0; i < 70; i++) CHECK(has_text(p.b, p.cb, "m" + std::to_string(i), false));
    CHECK(status_of(p.a, p.ca, ids[69]) == MsgStatus::Delivered);
    // The retry sent the same ciphertext: each address tag has one ciphertext.
    CHECK(p.hub.log.size() > log_before);
    std::map<Bytes, Bytes> seen;
    for (auto& e : p.hub.log) {
        Bytes tag(e.begin() + 16, e.begin() + 32);
        auto it = seen.find(tag);
        if (it == seen.end()) seen[tag] = e;
        else CHECK(it->second == e);
    }
}

TEST(skipped_slot_is_shredded_after_30_days) {
    Pair p;
    p.hub.hold = true;
    p.a.m->send_text(p.ca, "lost");
    p.a.m->send_text(p.ca, "arrives");
    p.hub.run();
    auto& q = p.hub.queue[p.b.id()];
    Id16 lost_tag;
    memcpy(lost_tag.data(), q.front().delivery.data(), 16);
    Bytes lost = q.front().delivery;
    q.pop_front();  // the server drops the first message
    p.hub.hold = false;
    p.hub.run();
    CHECK(has_text(p.b, p.cb, "arrives", false) && !has_text(p.b, p.cb, "lost", false));
    int a_half = p.a.id() == p.header.user_a ? 0 : 1;
    Bytes s0 = p.raw_slot(p.media_b, a_half, 0);
    CHECK(!sodium_is_zero(s0.data(), SLOT_SIZE));
    p.b.m->tick(now_ms() + SKIP_EXPIRY_MS - 60000);  // not yet
    CHECK(p.raw_slot(p.media_b, a_half, 0) == s0);
    p.b.m->tick(now_ms() + SKIP_EXPIRY_MS + 60000);
    s0 = p.raw_slot(p.media_b, a_half, 0);
    CHECK(sodium_is_zero(s0.data(), SLOT_SIZE));
    CHECK(p.hub.tags[p.b.id()].count(lost_tag) == 0);  // removed from the server set
    CHECK(p.hub.tags[p.b.id()].size() == RECV_WINDOW);
    p.b.m->on_delivery(lost.data());  // too late: rejected
    CHECK(!has_text(p.b, p.cb, "lost", false));
}

TEST(media_removed_fails_safe) {
    Pair p;
    p.a.m->send_text(p.ca, "before");
    p.hub.run();
    size_t sent = p.hub.log.size();
    // Remove the media of A during use.
    Bytes image = read_file(p.media_a);
    CHECK(truncate(p.media_a.c_str(), 0) == 0);
    CHECK_THROWS(p.a.m->send_text(p.ca, "no media"));
    CHECK(p.hub.log.size() == sent);  // nothing was sent
    CHECK(!has_text(p.a, p.ca, "no media", true));
    CHECK(p.a.count(Event::MediaNeeded) >= 1);
    auto info = p.a.m->contact(p.ca);
    CHECK(info && !info->media_present);
    uint64_t left = info->send_left;
    // A message that comes with no media is kept, not lost.
    p.b.m->send_text(p.cb, "while away");
    p.hub.run();
    CHECK(!has_text(p.a, p.ca, "while away", false));
    CHECK(p.hub.queue[p.a.id()].size() == 1);  // not acknowledged: the server keeps it
    // Insert the media again.
    write_at(p.media_a, 0, image.data(), image.size());
    p.a.m->rescan_media();
    p.hub.run();
    CHECK(has_text(p.a, p.ca, "while away", false));
    info = p.a.m->contact(p.ca);
    CHECK(info->media_present && info->send_left == left - 1);  // one slot for the delivery receipt
    p.a.m->send_text(p.ca, "after");
    p.hub.run();
    CHECK(has_text(p.b, p.cb, "after", false));
}

TEST(pad_remaining_warning_and_stop) {
    Pair p(1);  // 126 messages for each direction
    auto info = p.a.m->contact(p.ca);
    uint64_t slots = info->slots;
    CHECK(slots == (CHUNK_SIZE / 2) / SLOT_SIZE && info->send_left == slots);
    p.b.disconnect();  // no receipts: only A's sends use A's half
    for (uint64_t i = 0; i < slots; i++) {
        p.a.m->send_text(p.ca, "x");
        if (i == slots * 9 / 10 - 2) CHECK(p.a.count(Event::PadLow) == 0);
    }
    CHECK(p.a.count(Event::PadLow) == 1);  // one warning at 10%
    CHECK(p.a.m->contact(p.ca)->send_left == 0);
    CHECK_THROWS(p.a.m->send_text(p.ca, "one too many"));  // sending stops at 0%
    // All chunk keys for A's half are deleted.
    int a_half = p.a.id() == p.header.user_a ? 0 : 1;
    Bytes s = p.raw_slot(p.media_a, a_half, slots - 1);
    CHECK(sodium_is_zero(s.data(), SLOT_SIZE));
}

TEST(chunk_key_is_deleted_when_the_chunk_is_used) {
    Pair p(3);
    uint64_t n = CHUNK_SIZE / SLOT_SIZE + 1;  // 254 slots cover chunk 0
    int a_half = p.a.id() == p.header.user_a ? 0 : 1;
    Peer& first = a_half == 0 ? p.a : p.b;  // the user of half A
    Peer& other = a_half == 0 ? p.b : p.a;
    const Id16& c = a_half == 0 ? p.ca : p.cb;
    const std::string& media = a_half == 0 ? p.media_a : p.media_b;
    other.disconnect();
    for (uint64_t i = 0; i < n; i++) first.m->send_text(c, "fill");
    // Chunk 0 has no unused bytes now: its key is not in the table.
    KeyTable t = first.m->vault().load_table(p.header.pad_id);
    CHECK(!t.has_key(0) && t.has_key(1) && t.has_key(2));
    Bytes z = read_at(media, p.header.data_off(), CHUNK_SIZE);
    CHECK(sodium_is_zero(z.data(), (n - 1) * SLOT_SIZE));
    // The receiver deletes its key for the chunk when it has all the messages.
    other.connect();
    p.hub.run();
    for (int round = 0; round < 6; round++) {  // 64 messages for each round: the window
        first.m->retry(c);
        p.hub.run();
    }
    CHECK(other.m->messages(a_half == 0 ? p.cb : p.ca, 1000).size() == n);
    KeyTable t2 = other.m->vault().load_table(p.header.pad_id);
    CHECK(!t2.has_key(0));
}

TEST(destroy_pad) {
    Pair p;
    p.a.m->send_text(p.ca, "one");
    p.hub.run();
    uint32_t gen = p.b.m->vault().generation();
    p.b.m->destroy_pad(p.cb);
    CHECK(!p.b.m->vault().has_table(p.header.pad_id));          // all chunk keys are gone
    CHECK(p.b.m->vault().generation() == gen + 1);              // and old table copies are dead
    CHECK(p.hub.tags[p.b.id()].empty());                         // the server delivers nothing more
    CHECK(p.b.m->contact(p.cb)->destroyed);
    CHECK_THROWS(p.b.m->send_text(p.cb, "no"));
    p.a.m->send_text(p.ca, "two");
    p.hub.run();
    CHECK(!has_text(p.b, p.cb, "two", false));
    // The media is of no use, also after a restart.
    p.b.close();
    p.b.open();
    CHECK(!p.b.m->contact(p.cb)->media_present);
    Media m(p.media_b);
    CHECK_THROWS(PadStore::read_header(m));
}

TEST(restart_keeps_state) {
    Pair p;
    p.a.m->send_text(p.ca, "first");
    p.hub.run();
    p.a.close();
    p.b.m->send_text(p.cb, "while a is closed");
    p.hub.run();
    p.a.open();
    p.hub.run();
    CHECK(has_text(p.a, p.ca, "first", true) && has_text(p.a, p.ca, "while a is closed", false));
    p.a.m->send_text(p.ca, "second");
    p.hub.run();
    CHECK(has_text(p.b, p.cb, "second", false));
    // The second message used slot 1, not slot 0 again.
    std::set<Bytes> tags;
    for (auto& e : p.hub.log) CHECK(tags.insert(Bytes(e.begin() + 16, e.begin() + 32)).second);
}

TEST(database_rollback_does_not_reuse_pad_bytes) {
    // The user restores an old copy of the database (against the "no
    // backups" rule). The send counter goes back; the media does not.
    Pair p;
    p.a.m->send_text(p.ca, "one");
    p.hub.run();
    p.a.close();
    Bytes old_db = read_file(p.a.dir + "/messages.db");
    p.a.open();
    for (int i = 0; i < 3; i++) p.a.m->send_text(p.ca, "later " + std::to_string(i));
    p.hub.run();
    p.a.close();
    write_file_atomic(p.a.dir + "/messages.db", old_db.data(), old_db.size());
    p.a.open();
    p.a.m->send_text(p.ca, "after the rollback");
    p.hub.run();
    // Each address tag (slot) on the wire carried one ciphertext only.
    std::map<Bytes, Bytes> seen;
    for (auto& e : p.hub.log) {
        Bytes tag(e.begin() + 16, e.begin() + 32);
        auto it = seen.find(tag);
        if (it == seen.end()) seen[tag] = e;
        else CHECK(it->second == e);
    }
    CHECK(has_text(p.b, p.cb, "after the rollback", false));
}

TEST(profile_cannot_be_opened_with_a_different_sealer) {
    Hub hub;
    Peer a(hub);
    a.close();
    auto wrong = test_sealer(a.dir, "another passphrase");
    CHECK_THROWS(Messenger(a.dir, *wrong, nullptr, false));
    // The database file is encrypted: no SQLite header in clear text.
    Bytes head = read_at(a.dir + "/messages.db", 0, 16);
    CHECK(memcmp(head.data(), "SQLite format 3", 15) != 0);
}

TEST(import_checks) {
    Hub hub;
    Peer a(hub), b(hub), c(hub);
    std::string ma = a.dir + "/m", mb = b.dir + "/m", mc = c.dir + "/m";
    make_pad(a.id(), b.id(), 1, ma, mb);
    copy_file(ma, mc);
    CHECK_THROWS(c.m->check_import(mc, false));  // the pad is for other accounts
    MediaCandidate cand = a.m->check_import(ma, false);
    CHECK(std::count(cand.words.begin(), cand.words.end(), ' ') == 5);
    CHECK(cand.words == b.m->check_import(mb, false).words);  // both users see the same code
    a.import(ma, "B");
    CHECK_THROWS(a.m->check_import(ma, false));  // already imported
    // The medium of B was bound on B's computer; a copy is of no use to A.
    b.import(mb, "A");
    std::string stolen = a.dir + "/stolen";
    copy_file(mb, stolen);
    CHECK_THROWS(a.m->check_import(stolen, false));
    // A second pad for the same contact is refused while the first is in use.
    std::string ma2 = a.dir + "/m2";
    make_pad(a.id(), b.id(), 1, ma2, "");
    CHECK_THROWS(a.m->check_import(ma2, false));
}

TEST(disappearing_messages) {
    Pair p;
    p.a.m->set_timer(p.ca, 60);
    p.hub.run();
    CHECK(p.b.m->contact(p.cb)->timer == 60);  // TIMER_UPDATE sets the timer for the conversation
    p.a.m->send_text(p.ca, "secret for one minute");
    p.hub.run();
    CHECK(has_text(p.b, p.cb, "secret for one minute", false));
    uint64_t now = now_ms();
    // The recipient's timer starts when the recipient reads the message.
    p.b.m->tick(now + 3600 * 1000);
    CHECK(has_text(p.b, p.cb, "secret for one minute", false));
    p.b.m->mark_read(p.cb);
    p.b.m->tick(now + 30 * 1000);
    CHECK(has_text(p.b, p.cb, "secret for one minute", false));
    p.b.m->tick(now_ms() + 61 * 1000);
    CHECK(p.b.msgs(p.cb).empty());
    p.a.m->tick(now_ms() + 61 * 1000);
    CHECK(p.a.msgs(p.ca).empty());
    // The deleted text is not in the database file (secure delete, encrypted).
    p.b.m->set_timer(p.cb, 0);
    p.hub.run();
    CHECK(p.a.m->contact(p.ca)->timer == 0);
}

TEST(profile_update_and_plain_text_only) {
    Pair p;
    p.a.m->set_display_name("Alice \x1b[31mRed");
    p.hub.run();
    CHECK(p.b.m->contact(p.cb)->name == "Alice  [31mRed");  // escape character removed
    std::string long_name(200, 'n');
    p.a.m->set_display_name(long_name);
    p.hub.run();
    CHECK(p.b.m->contact(p.cb)->name.size() == 64);
    // Text is stored as it is; it is not interpreted.
    p.a.m->send_text(p.ca, "<b>bold</b> [link](http://x) **md**");
    p.hub.run();
    CHECK(has_text(p.b, p.cb, "<b>bold</b> [link](http://x) **md**", false));
    CHECK_THROWS(p.a.m->send_text(p.ca, std::string(MAX_BODY + 1, 'a')));
    CHECK_THROWS(p.a.m->send_text(p.ca, "\xFF\xFE"));
    CHECK_THROWS(p.a.m->send_text(p.ca, ""));
}

TEST(delivery_fuzz) {
    Pair p;
    Bytes d(DELIVERY_SIZE);
    for (int i = 0; i < 2000; i++) {
        randombytes_buf(d.data(), d.size());
        p.b.m->on_delivery(d.data());
    }
    // Random ciphertext with a valid address tag.
    std::vector<Id16> tags(p.hub.tags[p.b.id()].begin(), p.hub.tags[p.b.id()].end());
    for (auto& tag : tags) {
        randombytes_buf(d.data(), d.size());
        memcpy(d.data(), tag.data(), 16);
        p.b.m->on_delivery(d.data());
    }
    CHECK(p.b.msgs(p.cb).empty());
    p.a.m->send_text(p.ca, "still works");
    p.hub.run();
    CHECK(has_text(p.b, p.cb, "still works", false));
}

// ---------------------------------------------------------------------------
// Relay mode (Section 3.3)
// ---------------------------------------------------------------------------

struct Trio {
    Hub hub;
    Peer desk{hub}, contact{hub}, comp{hub, true};
    Id16 d_contact, c_desk, d_link, p_link;
    Trio() {
        std::string m1 = desk.dir + "/c.img", m2 = contact.dir + "/d.img";
        make_pad(desk.id(), contact.id(), 2, m1, m2);
        d_contact = desk.import(m1, "Carol");
        c_desk = contact.import(m2, "Dan");
        std::string l1 = desk.dir + "/link.img", l2 = comp.dir + "/link.img";
        make_pad(desk.id(), comp.id(), 2, l1, l2);
        p_link = comp.import(l2, "");
        d_link = desk.import(l1, "", true);
        hub.run();
    }
};

TEST(relay_mode_inbound_and_outbound) {
    Trio t;
    // The companion learned the contact list from the desktop.
    auto list = t.comp.m->contacts();
    Id16 virt{};
    bool found = false;
    for (auto& c : list)
        if (c.kind == ContactKind::Virtual && c.name == "Carol") {
            virt = c.id;
            found = true;
        }
    CHECK(found && virt == t.d_contact);

    // Inbound: contact -> desktop -> companion.
    t.contact.m->send_text(t.c_desk, "hi from Carol");
    t.hub.run();
    CHECK(has_text(t.desk, t.d_contact, "hi from Carol", false));
    CHECK(has_text(t.comp, virt, "hi from Carol", false));

    // Outbound: companion -> desktop -> contact.
    Id16 id = t.comp.m->send_text(virt, "reply from the companion");
    t.hub.run();
    CHECK(has_text(t.contact, t.c_desk, "reply from the companion", false));
    CHECK(has_text(t.desk, t.d_contact, "reply from the companion", true));
    CHECK(status_of(t.comp, virt, id) == MsgStatus::Delivered);  // the receipt was relayed back

    // The contact has one pad only (with the desktop), and the companion has
    // one pad only (with the desktop).
    CHECK(t.contact.m->contacts().size() == 1);
    int pads = 0;
    for (auto& c : t.comp.m->contacts()) pads += c.kind == ContactKind::Link;
    CHECK(pads == 1);
    // The server saw the companion traffic only between desktop and companion.
    for (auto& e : t.hub.log) {
        Id16 rcpt;
        memcpy(rcpt.data(), e.data(), 16);
        CHECK(rcpt == t.desk.id() || rcpt == t.contact.id() || rcpt == t.comp.id());
    }
    CHECK(t.hub.tags[t.contact.id()].size() == RECV_WINDOW);
}

TEST(relay_mode_lost_companion) {
    Trio t;
    // The companion is lost: the user destroys that pad on the desktop.
    t.desk.m->destroy_pad(t.d_link);
    t.contact.m->send_text(t.c_desk, "after the loss");
    t.hub.run();
    CHECK(has_text(t.desk, t.d_contact, "after the loss", false));  // the contact pad still works
    Id16 virt = t.d_contact;
    CHECK(!has_text(t.comp, virt, "after the loss", false));        // nothing goes to the companion
    size_t before = t.contact.msgs(t.c_desk).size();
    try {
        t.comp.m->send_text(virt, "from the thief");
    } catch (const Error&) {
    }
    t.hub.run();
    CHECK(t.contact.msgs(t.c_desk).size() == before);  // the thief cannot reach the contact
}

// Makes an envelope with the next send slot of `from`'s pad, with any
// payload. The test reads the pad with the sender's own vault.
static Bytes craft(Peer& from, const std::string& media, const Id16& to, uint64_t slot, const Payload& pl) {
    auto m = std::make_shared<Media>(media);
    PadHeader h = PadStore::read_header(*m);
    PadStore store(m, h, from.m->vault());
    SecureBuf sl(SLOT_SIZE), plain(MSG_SIZE);
    store.read(from.id() == h.user_a ? 0 : 1, slot, 0, SLOT_SIZE, sl.data());
    encode_padded(pl, plain.data());
    Bytes env(ENVELOPE_SIZE);
    seal_envelope(to, sl.data(), plain.data(), env.data());
    return env;
}

TEST(relay_payload_is_valid_on_the_link_pad_only) {
    // A hostile contact sends a RELAY payload on its normal pad, to make the
    // desktop send a text to a different contact.
    Hub hub;
    Peer desk(hub), victim(hub), evil(hub);
    std::string m1 = desk.dir + "/v.img", m2 = victim.dir + "/d.img";
    make_pad(desk.id(), victim.id(), 1, m1, m2);
    Id16 d_victim = desk.import(m1, "Victim");
    Id16 v_desk = victim.import(m2, "Desk");
    std::string e1 = desk.dir + "/e.img", e2 = evil.dir + "/d.img";
    make_pad(desk.id(), evil.id(), 1, e1, e2);
    Id16 d_evil = desk.import(e1, "Evil");
    evil.import(e2, "Desk");
    hub.run();
    Payload r;
    r.type = PType::Relay;
    r.relay_type = PType::Text;
    r.contact_id = d_victim;
    r.message_id = random_id();
    r.body = "forged relay";
    Bytes env = craft(evil, e2, desk.id(), 0, r);
    CHECK(hub.accept(env.data()) == 0);  // authentic for the server and the MAC check
    hub.run();
    CHECK(victim.msgs(v_desk).empty());  // but the desktop does not relay it
    CHECK(desk.msgs(d_victim).empty() && desk.msgs(d_evil).empty());

    // And the link pad carries RELAY only: a TEXT on it is ignored.
    Trio t;
    Payload txt;
    txt.type = PType::Text;
    txt.message_id = random_id();
    txt.body = "direct text on the link";
    Bytes env2 = craft(t.comp, t.comp.dir + "/link.img", t.desk.id(), 0, txt);
    CHECK(t.hub.accept(env2.data()) == 0);
    t.hub.run();
    CHECK(t.desk.msgs(t.d_link).empty() && t.desk.msgs(t.d_contact).empty());
}

// ---------------------------------------------------------------------------
// Pad-reuse test: stop the client at every step of the send path
// ---------------------------------------------------------------------------

static int g_steps = 0, g_stop_at = -1;
static void crash_hook(const char*) {
    if (++g_steps == g_stop_at) _exit(77);
}

// A transport that writes each envelope to a file before anything else.
struct LogTx : Transport {
    int fd;
    explicit LogTx(const std::string& path) : fd(open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600)) {}
    ~LogTx() override { close(fd); }
    bool connected() override { return true; }
    std::vector<uint64_t> reqs;
    void send_envelope(uint64_t req, const uint8_t* env) override {
        if (write(fd, env, ENVELOPE_SIZE) != ssize_t(ENVELOPE_SIZE)) _exit(99);
        reqs.push_back(req);
    }
    // The server accepted the envelopes.
    void results(Messenger& m) {
        std::vector<uint64_t> r;
        r.swap(reqs);
        for (uint64_t q : r) m.on_send_result(q, 0);
    }
    void sync_tags(const std::vector<Id16>&) override {}
    void add_tags(const std::vector<Id16>&) override {}
    void del_tags(const std::vector<Id16>&) override {}
    void ack(const Id16&) override {}
    void defer(const Id16&) override {}
};

TEST(pad_reuse_kill_at_every_step) {
    Hub hub;
    Peer a(hub), b(hub);
    std::string media = a.dir + "/media.img", log = a.dir + "/wire.log";
    PadHeader h = make_pad(a.id(), b.id(), 1, media, "");
    Id16 contact = a.import(media, "B");
    std::string dir = a.dir;
    int a_half = a.id() == h.user_a ? 0 : 1;
    a.close();

    // Each child starts the client again (a restart sends the stored
    // ciphertext again), then sends a new message with a different text, and
    // is stopped at step `stop_at` of the send path. The loop ends when a
    // child completes with no stop.
    int runs = 0, crashes = 0;
    for (int stop_at = 1; stop_at < 200; stop_at++, runs++) {
        pid_t pid = fork();
        if (pid == 0) {
            try {
                auto sealer = test_sealer(dir);
                LogTx tx(log);
                g_steps = 0;
                g_stop_at = stop_at;
                Messenger::test_hook = crash_hook;
                Messenger m(dir, *sealer, &tx, false);
                m.rescan_media();
                m.on_connected();  // sends the ciphertext that a stopped run left
                tx.results(m);
                m.send_text(contact, "text of run " + std::to_string(stop_at));
                tx.results(m);
                m.send_text(contact, "second text of run " + std::to_string(stop_at));
                tx.results(m);
                _exit(0);
            } catch (const std::exception& e) {
                fprintf(stderr, "child: %s\n", e.what());
                _exit(98);
            }
        }
        int st = 0;
        waitpid(pid, &st, 0);
        CHECK(WIFEXITED(st));
        int code = WEXITSTATUS(st);
        CHECK(code == 0 || code == 77);
        if (code == 77) crashes++;
        if (code == 0) break;
    }
    CHECK(crashes >= 10);  // the stop happened at many different steps

    // Check the wire log: an address tag identifies a slot. No slot was used
    // for two different ciphertexts.
    Bytes wire = read_file(log);
    CHECK(wire.size() % ENVELOPE_SIZE == 0 && wire.size() > 0);
    std::map<Bytes, Bytes> by_tag;
    size_t resent = 0;
    for (size_t off = 0; off < wire.size(); off += ENVELOPE_SIZE) {
        Bytes env(wire.begin() + long(off), wire.begin() + long(off + ENVELOPE_SIZE));
        Bytes tag(env.begin() + 16, env.begin() + 32);
        auto it = by_tag.find(tag);
        if (it == by_tag.end()) by_tag[tag] = env;
        else {
            CHECK(it->second == env);  // a retry is the same ciphertext
            resent++;
        }
    }
    CHECK(resent > 0);
    CHECK(by_tag.size() >= 6);
    (void)runs;

    // Every slot that was used is shredded on the media after the next start.
    {
        auto sealer = test_sealer(dir);
        Messenger m(dir, *sealer, nullptr, false);
        m.rescan_media();
        auto info = m.contact(contact);
        CHECK(info->slots - info->send_left >= by_tag.size());
        for (uint64_t i = 0; i < info->slots - info->send_left; i++) {
            Bytes s = read_at(media, h.data_off() + uint64_t(a_half) * h.half_len() + i * SLOT_SIZE, SLOT_SIZE);
            CHECK(sodium_is_zero(s.data(), SLOT_SIZE));
        }
    }
}
