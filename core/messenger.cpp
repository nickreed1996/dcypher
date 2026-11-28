#include "messenger.h"

#include <glob.h>
#include <sqlcipher/sqlite3.h>
#include <sys/stat.h>

#include <algorithm>

namespace dcy {

void (*Messenger::test_hook)(const char*) = nullptr;
static inline void hook(const char* step) {
    if (Messenger::test_hook) Messenger::test_hook(step);
}

static constexpr uint64_t OUTBOX_LIFETIME_MS = SKIP_EXPIRY_MS;

// Makes a name safe to show: no control characters, 64 bytes maximum, cut on
// a character border.
static std::string clean_name(const std::string& in) {
    std::string s = sanitize_text(in, false);
    if (s.size() > 64) {
        s.resize(64);
        while (!s.empty() && (static_cast<unsigned char>(s.back()) & 0xC0) == 0x80) s.pop_back();
        if (!s.empty() && static_cast<unsigned char>(s.back()) >= 0xC0) s.pop_back();
    }
    return s;
}

Messenger::Messenger(const std::string& dir, Sealer& sealer, Transport* tx, bool companion)
    : dir_(dir), tx_(tx), companion_(companion), vault_(sealer, dir) {
    vault_.open();
    SecureBuf key = vault_.db_key();
    db_ = std::make_unique<Db>(dir_ + "/messages.db", &key);
    schema();
    // Backup tools that follow the cache directory convention skip this
    // directory (Section 8.2: no backups of the key table and database).
    if (!file_exists(dir_ + "/CACHEDIR.TAG")) {
        static const char tag[] = "Signature: 8a477f597d28d172789f06886806bc55\n# DCypher profile. Do not back up.\n";
        write_file_atomic(dir_ + "/CACHEDIR.TAG", reinterpret_cast<const uint8_t*>(tag), sizeof tag - 1);
    }
    if (setting("account_id").empty()) {
        Txn t(*db_);
        Id16 id = random_id();
        uint8_t token[32];
        randombytes_buf(token, sizeof token);
        db_->q("INSERT INTO settings VALUES('account_id', ?)").bind(id).run();
        db_->q("INSERT INTO settings VALUES('auth_token', ?)").bind(token, sizeof token).run();
        t.commit();
    }
}

Messenger::~Messenger() = default;

void Messenger::schema() {
    db_->exec(
        "CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value BLOB) WITHOUT ROWID;"
        "CREATE TABLE IF NOT EXISTS contacts(id BLOB PRIMARY KEY, name TEXT NOT NULL, kind INTEGER NOT NULL,"
        "  timer INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL) WITHOUT ROWID;"
        "CREATE TABLE IF NOT EXISTS pads(pad_id BLOB PRIMARY KEY, contact_id BLOB NOT NULL, peer BLOB NOT NULL,"
        "  we_are_a INTEGER NOT NULL, slots INTEGER NOT NULL, next_send INTEGER NOT NULL DEFAULT 0,"
        "  recv_hi INTEGER NOT NULL DEFAULT 0, destroyed INTEGER NOT NULL DEFAULT 0,"
        "  warned INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;"
        "CREATE TABLE IF NOT EXISTS recv_window(tag BLOB PRIMARY KEY, pad_id BLOB NOT NULL, slot INTEGER NOT NULL,"
        "  skipped_at INTEGER) WITHOUT ROWID;"
        "CREATE INDEX IF NOT EXISTS recv_window_pad ON recv_window(pad_id, slot);"
        "CREATE TABLE IF NOT EXISTS shred_queue(pad_id BLOB NOT NULL, half INTEGER NOT NULL, slot INTEGER NOT NULL,"
        "  PRIMARY KEY(pad_id, half, slot)) WITHOUT ROWID;"
        "CREATE TABLE IF NOT EXISTS messages(seq INTEGER PRIMARY KEY AUTOINCREMENT, id BLOB NOT NULL,"
        "  contact_id BLOB NOT NULL, outgoing INTEGER NOT NULL, body TEXT NOT NULL, time INTEGER NOT NULL,"
        "  status INTEGER NOT NULL, expire INTEGER NOT NULL DEFAULT 0, read_at INTEGER, expires_at INTEGER,"
        "  relayed INTEGER NOT NULL DEFAULT 0, UNIQUE(contact_id, outgoing, id));"
        "CREATE TABLE IF NOT EXISTS outbox(seq INTEGER PRIMARY KEY AUTOINCREMENT, pad_id BLOB NOT NULL,"
        "  envelope BLOB NOT NULL, contact_id BLOB, msg_id BLOB, created_at INTEGER NOT NULL,"
        "  attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL DEFAULT 0);");
}

// ---------------------------------------------------------------------------
// Settings and account
// ---------------------------------------------------------------------------

std::string Messenger::setting(const std::string& key) {
    auto st = db_->q("SELECT value FROM settings WHERE key = ?");
    st.bind(key);
    if (!st.step()) return "";
    Bytes b = st.blob(0);
    return std::string(b.begin(), b.end());
}

void Messenger::set_setting(const std::string& key, const std::string& value) {
    db_->q("INSERT INTO settings VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(reinterpret_cast<const uint8_t*>(value.data()), value.size())
        .run();
}

uint64_t Messenger::setting_int(const std::string& key, uint64_t def) {
    std::string v = setting(key);
    if (v.empty()) return def;
    try {
        return std::stoull(v);
    } catch (...) {
        return def;
    }
}

Id16 Messenger::account_id() {
    std::string v = setting("account_id");
    Id16 id{};
    if (v.size() == 16) memcpy(id.data(), v.data(), 16);
    return id;
}

Bytes Messenger::auth_token() {
    std::string v = setting("auth_token");
    return Bytes(v.begin(), v.end());
}

bool Messenger::registered() { return setting_int("registered") == 1; }
void Messenger::set_registered() { set_setting("registered", "1"); }

void Messenger::set_display_name(const std::string& name) {
    std::string clean = clean_name(name);
    if (!valid_utf8(reinterpret_cast<const uint8_t*>(clean.data()), clean.size())) throw Error("name is not valid UTF-8");
    std::vector<PadRow> targets;
    {
        auto st = db_->q("SELECT p.pad_id FROM pads p JOIN contacts c ON c.id = p.contact_id "
                         "WHERE p.destroyed = 0 AND c.kind = 0");
        std::vector<Id16> ids;
        while (st.step()) ids.push_back(st.id(0));
        for (auto& id : ids)
            if (auto p = pad_by_id(id)) targets.push_back(*p);
    }
    try {
        Txn t(*db_);
        set_setting("display_name", clean);
        for (auto& pad : targets) {
            Payload p;
            p.type = PType::ProfileUpdate;
            p.message_id = random_id();
            p.sent_at = now_ms();
            p.body = clean;
            try_enqueue(pad, p);  // contacts with no media inserted get the name later
        }
        t.commit();
    } catch (...) {
        discard_pending();
        throw;
    }
    after_commit();
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

std::optional<Messenger::PadRow> Messenger::pad_by_id(const Id16& pad_id) {
    auto st = db_->q("SELECT pad_id, contact_id, peer, we_are_a, slots, next_send, recv_hi, destroyed "
                     "FROM pads WHERE pad_id = ?");
    st.bind(pad_id);
    if (!st.step()) return std::nullopt;
    PadRow r;
    r.pad_id = st.id(0);
    r.contact_id = st.id(1);
    r.peer = st.id(2);
    r.we_are_a = st.i64(3) != 0;
    r.slots = st.u64(4);
    r.next_send = st.u64(5);
    r.recv_hi = st.u64(6);
    r.destroyed = st.i64(7) != 0;
    return r;
}

std::optional<Messenger::PadRow> Messenger::pad_for_contact(const Id16& contact) {
    Id16 pad_id;
    {
        auto st = db_->q("SELECT pad_id FROM pads WHERE contact_id = ?");
        st.bind(contact);
        if (!st.step()) return std::nullopt;
        pad_id = st.id(0);
    }
    return pad_by_id(pad_id);
}

std::optional<Messenger::PadRow> Messenger::link_pad() {
    Id16 pad_id;
    {
        auto st = db_->q("SELECT p.pad_id FROM pads p JOIN contacts c ON c.id = p.contact_id "
                         "WHERE c.kind = 1 AND p.destroyed = 0");
        if (!st.step()) return std::nullopt;
        pad_id = st.id(0);
    }
    return pad_by_id(pad_id);
}

// The pad that carries messages for a contact. A virtual contact (companion
// role) uses the desktop-companion pad.
std::optional<Messenger::PadRow> Messenger::route(const Id16& contact, ContactKind* kind) {
    auto st = db_->q("SELECT kind FROM contacts WHERE id = ?");
    st.bind(contact);
    if (!st.step()) throw Error("no such contact");
    ContactKind k = ContactKind(st.i64(0));
    if (kind) *kind = k;
    return k == ContactKind::Virtual ? link_pad() : pad_for_contact(contact);
}

Messenger::PadRt* Messenger::attached(const Id16& pad_id) {
    auto it = pads_.find(pad_id);
    return it == pads_.end() ? nullptr : &it->second;
}

void Messenger::detach(const Id16& pad_id) {
    if (pads_.erase(pad_id)) {
        auto pad = pad_by_id(pad_id);
        emit(Event::MediaNeeded, pad ? pad->contact_id : Id16{}, "Insert pad media");
    }
}

void Messenger::emit(Event::Type t, const Id16& contact, const std::string& text) {
    if (on_event) on_event(Event{t, contact, text});
}

// ---------------------------------------------------------------------------
// Media
// ---------------------------------------------------------------------------

void Messenger::add_media_path(const std::string& path) {
    std::string cur = setting("media_paths");
    for (size_t pos = 0; pos <= cur.size();) {
        size_t e = cur.find('\n', pos);
        if (e == std::string::npos) e = cur.size();
        if (cur.substr(pos, e - pos) == path) return;
        pos = e + 1;
    }
    set_setting("media_paths", cur.empty() ? path : cur + "\n" + path);
}

bool Messenger::attach(const std::string& path, std::shared_ptr<Media> m, const PadHeader& h) {
    try {
        PadRt rt;
        rt.path = path;
        rt.media = m;
        rt.store = std::make_unique<PadStore>(m, h, vault_);
        pads_[h.pad_id] = std::move(rt);
        return true;
    } catch (const Error& e) {
        emit(Event::Notice, Id16{}, std::string("Pad media ") + path + ": " + e.what());
        return false;
    }
}

std::vector<MediaCandidate> Messenger::rescan_media() {
    std::vector<std::string> paths;
    std::string cur = setting("media_paths");
    for (size_t pos = 0; pos < cur.size();) {
        size_t e = cur.find('\n', pos);
        if (e == std::string::npos) e = cur.size();
        if (e > pos) paths.push_back(cur.substr(pos, e - pos));
        pos = e + 1;
    }
    for (const char* pat : {"/dev/disk/by-id/usb-*", "/dev/disk/by-id/mmc-*"}) {
        glob_t g;
        if (glob(pat, 0, nullptr, &g) == 0)
            for (size_t i = 0; i < g.gl_pathc; i++) paths.push_back(g.gl_pathv[i]);
        globfree(&g);
    }

    // Detach pads whose media is gone.
    std::vector<Id16> gone;
    for (auto& [id, rt] : pads_) {
        struct stat st;
        uint8_t h[HEADER_SIZE];
        try {
            if (stat(rt.path.c_str(), &st) != 0) throw MediaAbsent("removed");
            rt.media->read(0, h, HEADER_SIZE);
            if (memcmp(h, "OTP1", 4) != 0 || memcmp(h + 8, id.data(), 16) != 0) throw MediaAbsent("changed");
        } catch (const MediaAbsent&) {
            gone.push_back(id);
        }
    }
    for (auto& id : gone) detach(id);

    std::vector<MediaCandidate> out;
    std::vector<Id16> fresh;
    for (const std::string& path : paths) {
        bool have = false;
        for (auto& [id, rt] : pads_) have = have || rt.path == path;
        if (have) continue;
        try {
            auto m = std::make_shared<Media>(path);
            PadHeader h = PadStore::read_header(*m);
            Id16 me = account_id();
            MediaCandidate c;
            c.path = path;
            c.header = h;
            c.for_us = h.user_a == me || h.user_b == me;
            auto row = pad_by_id(h.pad_id);
            c.imported = row.has_value();
            if (h.state == PAD_RAW) c.words = check_words(h.pad_hash);
            if (row && !row->destroyed && h.state == PAD_BOUND && !attached(h.pad_id)) {
                if (attach(path, m, h)) fresh.push_back(h.pad_id);
            }
            out.push_back(c);
        } catch (const Error&) {
            // not a pad, or not readable: ignore
        }
    }
    for (auto& id : fresh) {
        process_shreds(id);
        if (auto pad = pad_by_id(id)) emit(Event::ContactsChanged, pad->contact_id);
    }
    if (!fresh.empty()) {
        // Messages that came while the media was not inserted.
        std::vector<Bytes> again;
        again.swap(deferred_);
        for (auto& d : again) on_delivery(d.data());
        flush_outbox();
    }
    return out;
}

MediaCandidate Messenger::check_import(const std::string& path, bool link) {
    Media m(path);
    PadHeader h = PadStore::read_header(m);
    Id16 me = account_id();
    MediaCandidate c;
    c.path = path;
    c.header = h;
    c.for_us = h.user_a == me || h.user_b == me;
    if (!c.for_us) throw Error("This pad is for different accounts.");
    if (pad_by_id(h.pad_id)) throw Error("This pad is already imported.");
    if (h.state != PAD_RAW && !vault_.has_table(h.pad_id)) throw Error("This pad is bound to a different computer.");
    Id16 peer = h.user_a == me ? h.user_b : h.user_a;
    {
        auto st = db_->q("SELECT 1 FROM pads WHERE peer = ? AND destroyed = 0");
        st.bind(peer);
        if (st.step()) throw Error("A pad for this account is in use. Destroy it before you import a new pad.");
    }
    if (companion_ || link) {
        if (link_pad()) throw Error("A desktop-companion pad is in use. Destroy it before you import a new pad.");
    }
    if (h.state == PAD_RAW) c.words = check_words(h.pad_hash);
    return c;
}

Id16 Messenger::finish_import(const std::string& path, const std::string& contact_name, bool link) {
    auto m = std::make_shared<Media>(path);
    PadHeader h = PadStore::read_header(*m);
    if (h.state != PAD_BOUND) throw Error("pad import is not complete");
    if (pad_by_id(h.pad_id)) throw Error("This pad is already imported.");
    Id16 me = account_id();
    bool we_are_a = h.user_a == me;
    if (!we_are_a && !(h.user_b == me)) throw Error("This pad is for different accounts.");
    ContactKind kind = (companion_ || link) ? ContactKind::Link : ContactKind::Normal;
    if (kind == ContactKind::Link && link_pad()) throw Error("A desktop-companion pad is in use.");

    if (!attach(path, m, h)) throw Error("cannot open the imported pad");
    Id16 contact = random_id();
    try {
        Txn t(*db_);
        std::string name = clean_name(contact_name);
        if (name.empty()) name = kind == ContactKind::Link ? (companion_ ? "Desktop" : "Companion") : "Contact";
        db_->q("INSERT INTO contacts(id, name, kind, timer, created_at) VALUES(?, ?, ?, ?, ?)")
            .bind(contact)
            .bind(name)
            .bind(int(kind))
            .bind(kind == ContactKind::Normal ? setting_int("default_timer") : 0)
            .bind(now_ms())
            .run();
        db_->q("INSERT INTO pads(pad_id, contact_id, peer, we_are_a, slots) VALUES(?, ?, ?, ?, ?)")
            .bind(h.pad_id)
            .bind(contact)
            .bind(we_are_a ? h.user_b : h.user_a)
            .bind(we_are_a ? 1 : 0)
            .bind(h.slots())
            .run();
        PadRow pad = *pad_by_id(h.pad_id);
        // The first 64 incoming address tags (Section 5.2 step 4).
        for (unsigned i = 0; i < RECV_WINDOW; i++)
            if (!extend_window(pad, *attached(h.pad_id))) break;
        pad = *pad_by_id(h.pad_id);

        std::string my_name = setting("display_name");
        if (kind == ContactKind::Normal) {
            if (!my_name.empty()) {
                Payload p;
                p.type = PType::ProfileUpdate;
                p.message_id = random_id();
                p.sent_at = now_ms();
                p.body = my_name;
                try_enqueue(pad, p);
            }
            relay(contact, PType::ProfileUpdate, random_id(), name, 0);
        } else if (!companion_) {
            // A new companion: send it the contact list.
            std::vector<std::pair<Id16, std::string>> list;
            {
                auto st = db_->q("SELECT id, name FROM contacts WHERE kind = 0");
                while (st.step()) list.emplace_back(st.id(0), st.text(1));
            }
            for (auto& [id, n] : list) relay(id, PType::ProfileUpdate, random_id(), n, 0);
        }
        t.commit();
    } catch (...) {
        discard_pending();
        pads_.erase(h.pad_id);
        throw;
    }
    emit(Event::ContactsChanged, contact);
    after_commit();
    return contact;
}

void Messenger::destroy_pad(const Id16& contact) {
    auto pad = pad_for_contact(contact);
    if (!pad || pad->destroyed) throw Error("this contact has no pad");
    {
        Txn t(*db_);
        {
            auto st = db_->q("SELECT tag FROM recv_window WHERE pad_id = ?");
            st.bind(pad->pad_id);
            while (st.step()) pend_.del_tags.push_back(st.id(0));
        }
        db_->q("DELETE FROM recv_window WHERE pad_id = ?").bind(pad->pad_id).run();
        db_->q("DELETE FROM outbox WHERE pad_id = ?").bind(pad->pad_id).run();
        db_->q("DELETE FROM shred_queue WHERE pad_id = ?").bind(pad->pad_id).run();
        db_->q("UPDATE pads SET destroyed = 1 WHERE pad_id = ?").bind(pad->pad_id).run();
        t.commit();
    }
    if (PadRt* rt = attached(pad->pad_id)) {
        rt->store->destroy();
        pads_.erase(pad->pad_id);
    } else if (vault_.has_table(pad->pad_id)) {
        vault_.delete_table(pad->pad_id);
    }
    // A new master key makes all old copies of the key table unreadable now.
    vault_.rotate();
    emit(Event::ContactsChanged, contact);
    after_commit();
}

void Messenger::panic_wipe() {
    vault_.wipe();
    pads_.clear();
    db_.reset();
    remove_file_zeroed(dir_ + "/messages.db");
    remove_file_zeroed(dir_ + "/messages.db-journal");
    remove_file_zeroed(dir_ + "/salt");
}

// ---------------------------------------------------------------------------
// Send path (Section 4.4)
// ---------------------------------------------------------------------------

// Uses the next send slot of `pad` for `p`. The caller holds a transaction.
// All reads that can fail happen before the first database write, so a failure
// leaves the transaction unchanged.
void Messenger::enqueue(const PadRow& pad, const Payload& p, const Id16* contact, const Id16* msg_id) {
    if (pad.destroyed) throw Error("The pad for this contact is destroyed.");
    PadRt* rt = attached(pad.pad_id);
    if (!rt) throw MediaAbsent("Insert pad media");

    SecureBuf plain(MSG_SIZE), slot(SLOT_SIZE);
    encode_padded(p, plain.data());  // step 1

    uint64_t i;  // step 2: the next send slot
    {
        auto st = db_->q("SELECT next_send FROM pads WHERE pad_id = ?");
        st.bind(pad.pad_id);
        st.step();
        i = st.u64(0);
    }
    hook("read");
    // If the database is older than the media (a restored backup), the slot at
    // the counter is shredded. Skip such slots; never use one again.
    for (;; i++) {
        if (i >= pad.slots) throw Error("The pad is used up. Exchange a new pad in person.");
        try {
            rt->store->read(pad.my_half(), i, 0, SLOT_SIZE, slot.data());
            break;
        } catch (const Shredded&) {
        }
    }

    uint8_t env[ENVELOPE_SIZE];
    seal_envelope(pad.peer, slot.data(), plain.data(), env);  // steps 4 and 5
    hook("sealed");

    // Step 3: the counter, the ciphertext for retries, and the shred order go
    // to storage in one transaction. Nothing is sent before the commit.
    db_->q("UPDATE pads SET next_send = ? WHERE pad_id = ?").bind(i + 1).bind(pad.pad_id).run();
    db_->q("INSERT OR IGNORE INTO shred_queue VALUES(?, ?, ?)").bind(pad.pad_id).bind(pad.my_half()).bind(i).run();
    auto ins = db_->q("INSERT INTO outbox(pad_id, envelope, contact_id, msg_id, created_at) VALUES(?, ?, ?, ?, ?)");
    ins.bind(pad.pad_id).bind(env, sizeof env);
    if (contact) ins.bind(*contact); else ins.bind_null();
    if (msg_id) ins.bind(*msg_id); else ins.bind_null();
    ins.bind(now_ms()).run();
    hook("stored");

    uint64_t left = pad.slots - (i + 1);
    if (left * 10 <= pad.slots) {
        auto st = db_->q("UPDATE pads SET warned = 1 WHERE pad_id = ? AND warned = 0");
        st.bind(pad.pad_id).run();
        if (db_->changes() > 0)
            pend_.events.push_back({Event::PadLow, pad.contact_id, "Less than 10% of the pad remains."});
    }
}

bool Messenger::try_enqueue(const PadRow& pad, const Payload& p) {
    try {
        enqueue(pad, p, nullptr, nullptr);
        return true;
    } catch (const Error&) {
        return false;
    }
}

// Desktop role: sends a RELAY payload to the companion, if there is one.
void Messenger::relay(const Id16& contact, PType type, const Id16& msg_id, const std::string& body, uint32_t expire) {
    if (companion_) return;
    auto link = link_pad();
    if (!link) return;
    Payload r;
    r.type = PType::Relay;
    r.relay_type = type;
    r.contact_id = contact;
    r.message_id = msg_id;
    r.sent_at = now_ms();
    r.body = body;
    r.expire_seconds = expire;
    try_enqueue(*link, r);
}

Id16 Messenger::send_text(const Id16& contact, const std::string& text) {
    if (text.empty()) throw Error("message is empty");
    if (text.size() > MAX_BODY) throw Error("message is longer than 4,000 bytes");
    ContactKind kind;
    auto pad = route(contact, &kind);
    if (kind == ContactKind::Link) throw Error("Select a contact. The companion link carries no direct messages.");
    if (!pad) throw Error("this contact has no pad");
    uint32_t timer;
    {
        auto st = db_->q("SELECT timer FROM contacts WHERE id = ?");
        st.bind(contact);
        st.step();
        timer = uint32_t(st.i64(0));
    }
    Payload p;
    p.message_id = random_id();
    p.sent_at = now_ms();
    p.body = text;
    p.expire_seconds = timer;
    if (kind == ContactKind::Virtual) {
        p.type = PType::Relay;
        p.relay_type = PType::Text;
        p.contact_id = contact;
    } else {
        p.type = PType::Text;
    }
    try {
        Txn t(*db_);
        enqueue(*pad, p, &contact, &p.message_id);
        auto ins = db_->q("INSERT INTO messages(id, contact_id, outgoing, body, time, status, expire, expires_at) "
                          "VALUES(?, ?, 1, ?, ?, 0, ?, ?)");
        ins.bind(p.message_id).bind(contact).bind(text).bind(p.sent_at).bind(timer);
        if (timer) ins.bind(p.sent_at + uint64_t(timer) * 1000); else ins.bind_null();
        ins.run();
        t.commit();
    } catch (const MediaAbsent&) {
        discard_pending();
        detach(pad->pad_id);
        throw MediaAbsent("Insert pad media");
    } catch (...) {
        discard_pending();
        throw;
    }
    hook("committed");
    after_commit();
    return p.message_id;
}

void Messenger::retry(const Id16& contact) {
    db_->q("UPDATE outbox SET next_attempt = 0 WHERE contact_id = ?").bind(contact).run();
    flush_outbox();
}

// Sends each stored ciphertext that is due. A retry sends the same bytes; the
// client never encrypts again with a used slot (Section 9 rule 6).
void Messenger::flush_outbox() {
    if (!tx_ || !tx_->connected()) return;
    auto st = db_->q("SELECT seq, envelope FROM outbox WHERE next_attempt <= ? ORDER BY seq");
    st.bind(now_ms());
    while (st.step()) {
        uint64_t seq = st.u64(0);
        if (inflight_.count(seq)) continue;
        Bytes env = st.blob(1);
        if (env.size() != ENVELOPE_SIZE) continue;
        inflight_.insert(seq);
        tx_->send_envelope(seq, env.data());
        hook("sent");
    }
}

void Messenger::on_send_result(uint64_t seq, int status) {
    inflight_.erase(seq);
    Id16 contact{}, msg{};
    bool has_msg = false;
    int attempts = 0;
    {
        auto st = db_->q("SELECT contact_id, msg_id, attempts FROM outbox WHERE seq = ?");
        st.bind(seq);
        if (!st.step()) return;
        if (!st.is_null(0) && !st.is_null(1)) {
            contact = st.id(0);
            msg = st.id(1);
            has_msg = true;
        }
        attempts = int(st.i64(2));
    }
    if (status == 0) {
        Txn t(*db_);
        db_->q("DELETE FROM outbox WHERE seq = ?").bind(seq).run();
        if (has_msg)
            db_->q("UPDATE messages SET status = 1 WHERE id = ? AND contact_id = ? AND outgoing = 1 "
                   "AND status IN (0, 4)")
                .bind(msg).bind(contact).run();
        t.commit();
        if (has_msg) emit(Event::MessageChanged, contact);
        return;
    }
    // Not accepted: the recipient has no free address tag now (it is offline
    // and its window is full), or the rate limit was reached. Keep the
    // ciphertext and send it again later.
    uint64_t delay = std::min<uint64_t>(600000, 15000ull << std::min(attempts, 6));
    Txn t(*db_);
    db_->q("UPDATE outbox SET attempts = attempts + 1, next_attempt = ? WHERE seq = ?")
        .bind(now_ms() + delay).bind(seq).run();
    bool changed = false;
    if (has_msg) {
        db_->q("UPDATE messages SET status = 4 WHERE id = ? AND contact_id = ? AND outgoing = 1 AND status = 0")
            .bind(msg).bind(contact).run();
        changed = db_->changes() > 0;
    }
    t.commit();
    if (changed)
        emit(Event::SendFailed, contact,
             "Message not sent: the server did not accept it. It will be sent again; /retry sends it now.");
}

// ---------------------------------------------------------------------------
// Receive path (Section 4.5)
// ---------------------------------------------------------------------------

// Adds the address tag of the next slot past the window to the table and to
// the server set. The caller holds a transaction.
bool Messenger::extend_window(const PadRow& pad, PadRt& rt) {
    uint64_t hi;
    {
        auto st = db_->q("SELECT recv_hi FROM pads WHERE pad_id = ?");
        st.bind(pad.pad_id);
        st.step();
        hi = st.u64(0);
    }
    Id16 tag;
    for (;; hi++) {  // skip slots that are shredded (see enqueue)
        if (hi >= pad.slots) {
            db_->q("UPDATE pads SET recv_hi = ? WHERE pad_id = ?").bind(hi).bind(pad.pad_id).run();
            return false;
        }
        try {
            rt.store->read(pad.peer_half(), hi, SLOT_TAG_OFF, ADDR_TAG_SIZE, tag.data());
            break;
        } catch (const Shredded&) {
        }
    }
    db_->q("INSERT OR IGNORE INTO recv_window(tag, pad_id, slot) VALUES(?, ?, ?)")
        .bind(tag).bind(pad.pad_id).bind(hi).run();
    db_->q("UPDATE pads SET recv_hi = ? WHERE pad_id = ?").bind(hi + 1).bind(pad.pad_id).run();
    pend_.add_tags.push_back(tag);
    return true;
}

void Messenger::on_delivery(const uint8_t* d) {
    Id16 a;
    memcpy(a.data(), d, 16);
    Id16 pad_id;
    uint64_t slot;
    {
        // Step 1: the address tag gives the contact and the slot.
        auto st = db_->q("SELECT pad_id, slot FROM recv_window WHERE tag = ?");
        st.bind(a);
        if (!st.step()) {
            if (tx_) tx_->ack(a);  // unknown or replayed: reject
            return;
        }
        pad_id = st.id(0);
        slot = st.u64(1);
    }
    auto pad = pad_by_id(pad_id);
    if (!pad || pad->destroyed) return;
    auto defer = [&] {
        if (tx_) tx_->defer(a);
        for (auto& e : deferred_)
            if (memcmp(e.data(), d, 16) == 0) return;
        if (deferred_.size() < 4096) deferred_.emplace_back(d, d + DELIVERY_SIZE);
    };
    PadRt* rt = attached(pad_id);
    if (!rt) {
        // The tag cannot be checked with no pad. The message stays on the
        // server (no ack) and in memory until the media is inserted.
        defer();
        emit(Event::MediaNeeded, pad->contact_id, "Insert pad media");
        return;
    }
    try {
        SecureBuf sl(SLOT_SIZE), plain(MSG_SIZE);
        rt->store->read(pad->peer_half(), slot, 0, SLOT_SIZE, sl.data());
        // Step 2: verify. On a bad tag, reject and do not shred the slot. Put
        // the address tag back in the server set so that the true message can
        // still come.
        if (!open_delivery(sl.data(), d, plain.data())) {
            if (tx_) {
                tx_->ack(a);
                tx_->add_tags({a});
            }
            return;
        }
        // Step 3: parse. A payload that is authentic but not valid still uses
        // its slot.
        std::optional<Payload> p;
        try {
            p = decode_padded(plain.data());
        } catch (const Error&) {
        }
        // Step 4: one transaction for the window, the shred order and the
        // effects of the message.
        Txn t(*db_);
        uint64_t now = now_ms();
        db_->q("DELETE FROM recv_window WHERE tag = ?").bind(a).run();
        db_->q("INSERT OR IGNORE INTO shred_queue VALUES(?, ?, ?)").bind(pad_id).bind(pad->peer_half()).bind(slot).run();
        db_->q("UPDATE recv_window SET skipped_at = ? WHERE pad_id = ? AND slot < ? AND skipped_at IS NULL")
            .bind(now).bind(pad_id).bind(slot).run();
        extend_window(*pad, *rt);
        if (p) handle_payload(*pad, *p);
        pend_.acks.push_back(a);
        t.commit();
    } catch (const MediaAbsent&) {
        discard_pending();
        detach(pad_id);
        defer();
        return;
    } catch (const Shredded&) {
        // The slot was used before: this message can never be valid.
        discard_pending();
        db_->q("DELETE FROM recv_window WHERE tag = ?").bind(a).run();
        if (tx_) tx_->ack(a);
        return;
    } catch (const Error& e) {
        discard_pending();
        emit(Event::Notice, pad->contact_id, std::string("Cannot process a message: ") + e.what());
        return;
    }
    after_commit();
}

Id16 Messenger::virtual_contact(const Id16& id) {
    auto st = db_->q("SELECT 1 FROM contacts WHERE id = ?");
    st.bind(id);
    if (!st.step()) {
        db_->q("INSERT INTO contacts(id, name, kind, created_at) VALUES(?, ?, 2, ?)")
            .bind(id).bind("Contact " + hex(id).substr(0, 8)).bind(now_ms()).run();
        pend_.events.push_back({Event::ContactsChanged, id, ""});
    }
    return id;
}

static bool insert_message(Db& db, const Id16& id, const Id16& contact, bool outgoing, const std::string& body,
                           uint64_t time, int status, uint32_t expire, bool relayed) {
    auto ins = db.q("INSERT OR IGNORE INTO messages(id, contact_id, outgoing, body, time, status, expire, "
                    "expires_at, relayed) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)");
    ins.bind(id).bind(contact).bind(outgoing ? 1 : 0).bind(body).bind(time).bind(status).bind(expire);
    // An outgoing timer starts when the message is sent; an incoming timer
    // starts when the user reads the message.
    if (outgoing && expire) ins.bind(time + uint64_t(expire) * 1000); else ins.bind_null();
    ins.bind(relayed ? 1 : 0).run();
    return db.changes() > 0;
}

// Sets the status of an outgoing message. Returns true if it was relayed
// from the companion.
static bool set_out_status(Db& db, const Id16& contact, const Id16& id, MsgStatus s, uint64_t now) {
    bool relayed = false, found = false;
    {
        auto st = db.q("SELECT relayed FROM messages WHERE id = ? AND contact_id = ? AND outgoing = 1");
        st.bind(id).bind(contact);
        if (st.step()) {
            found = true;
            relayed = st.i64(0) != 0;
        }
    }
    if (!found) return false;
    if (s == MsgStatus::Delivered) {
        db.q("UPDATE messages SET status = 2 WHERE id = ? AND contact_id = ? AND outgoing = 1 AND status IN (0, 1, 4)")
            .bind(id).bind(contact).run();
    } else {
        db.q("UPDATE messages SET status = 3, read_at = ?1, "
             "expires_at = CASE WHEN expire > 0 THEN ?1 + expire * 1000 ELSE NULL END "
             "WHERE id = ?2 AND contact_id = ?3 AND outgoing = 1")
            .bind(now).bind(id).bind(contact).run();
    }
    // The message arrived, so its stored ciphertext is not needed.
    db.q("DELETE FROM outbox WHERE msg_id = ? AND contact_id = ?").bind(id).bind(contact).run();
    return relayed;
}

void Messenger::handle_payload(const PadRow& pad, const Payload& p) {
    ContactKind kind;
    {
        auto st = db_->q("SELECT kind FROM contacts WHERE id = ?");
        st.bind(pad.contact_id);
        if (!st.step()) return;
        kind = ContactKind(st.i64(0));
    }
    // RELAY is valid on the desktop-companion pad only, and that pad carries
    // nothing else.
    if (kind == ContactKind::Link) {
        if (p.type != PType::Relay) return;
        if (companion_) handle_relay_companion(p); else handle_relay_desktop(p);
        return;
    }
    if (p.type == PType::Relay) return;

    const Id16& c = pad.contact_id;
    uint64_t now = now_ms();
    switch (p.type) {
    case PType::Text: {
        if (!insert_message(*db_, p.message_id, c, false, p.body, now, int(MsgStatus::Delivered), p.expire_seconds,
                            false))
            break;  // duplicate message ID
        pend_.events.push_back({Event::NewMessage, c, ""});
        Payload r;
        r.type = PType::DeliveryReceipt;
        r.message_id = p.message_id;
        r.sent_at = now;
        try_enqueue(pad, r);
        relay(c, PType::Text, p.message_id, p.body, p.expire_seconds);
        break;
    }
    case PType::DeliveryReceipt:
    case PType::ReadReceipt: {
        MsgStatus s = p.type == PType::DeliveryReceipt ? MsgStatus::Delivered : MsgStatus::Read;
        if (set_out_status(*db_, c, p.message_id, s, now)) relay(c, p.type, p.message_id, "", 0);
        pend_.events.push_back({Event::MessageChanged, c, ""});
        break;
    }
    case PType::TimerUpdate:
        db_->q("UPDATE contacts SET timer = ? WHERE id = ?").bind(p.expire_seconds).bind(c).run();
        relay(c, PType::TimerUpdate, p.message_id, "", p.expire_seconds);
        pend_.events.push_back({Event::ContactsChanged, c, ""});
        break;
    case PType::ProfileUpdate: {
        std::string name = clean_name(p.body);
        if (name.empty() || !valid_utf8(reinterpret_cast<const uint8_t*>(name.data()), name.size())) break;
        db_->q("UPDATE contacts SET name = ? WHERE id = ?").bind(name).bind(c).run();
        relay(c, PType::ProfileUpdate, p.message_id, name, 0);
        pend_.events.push_back({Event::ContactsChanged, c, ""});
        break;
    }
    case PType::Relay:
        break;
    }
}

// Desktop role: a RELAY payload from the companion (Section 3.3, outbound).
void Messenger::handle_relay_desktop(const Payload& p) {
    const Id16& c = p.contact_id;
    ContactKind kind;
    auto pad = [&]() -> std::optional<PadRow> {
        try {
            auto r = route(c, &kind);
            return kind == ContactKind::Normal ? r : std::nullopt;
        } catch (const Error&) {
            return std::nullopt;
        }
    }();
    if (!pad) return;
    uint64_t now = now_ms();
    switch (p.relay_type) {
    case PType::Text: {
        if (p.body.empty()) break;
        uint32_t timer;
        {
            auto st = db_->q("SELECT timer FROM contacts WHERE id = ?");
            st.bind(c);
            st.step();
            timer = uint32_t(st.i64(0));
        }
        if (!insert_message(*db_, p.message_id, c, true, p.body, now, int(MsgStatus::Pending), timer, true)) break;
        Payload out;
        out.type = PType::Text;
        out.message_id = p.message_id;
        out.sent_at = now;
        out.body = p.body;
        out.expire_seconds = timer;
        try {
            enqueue(*pad, out, &c, &p.message_id);
        } catch (const Error&) {
            // No pad media for this contact, or the pad is used up.
            db_->q("UPDATE messages SET status = 4 WHERE id = ? AND contact_id = ? AND outgoing = 1")
                .bind(p.message_id).bind(c).run();
            pend_.events.push_back({Event::SendFailed, c, "A message from the companion was not sent: insert pad media."});
        }
        pend_.events.push_back({Event::MessageChanged, c, ""});
        break;
    }
    case PType::ReadReceipt: {
        db_->q("UPDATE messages SET read_at = ?1, "
               "expires_at = CASE WHEN expire > 0 THEN ?1 + expire * 1000 ELSE NULL END "
               "WHERE id = ?2 AND contact_id = ?3 AND outgoing = 0 AND read_at IS NULL")
            .bind(now).bind(p.message_id).bind(c).run();
        if (db_->changes() > 0 && setting_int("read_receipts")) {
            Payload r;
            r.type = PType::ReadReceipt;
            r.message_id = p.message_id;
            r.sent_at = now;
            try_enqueue(*pad, r);
        }
        break;
    }
    case PType::TimerUpdate: {
        db_->q("UPDATE contacts SET timer = ? WHERE id = ?").bind(p.expire_seconds).bind(c).run();
        Payload r;
        r.type = PType::TimerUpdate;
        r.message_id = random_id();
        r.sent_at = now;
        r.expire_seconds = p.expire_seconds;
        try_enqueue(*pad, r);
        pend_.events.push_back({Event::ContactsChanged, c, ""});
        break;
    }
    default:
        break;
    }
}

// Companion role: a RELAY payload from the desktop (Section 3.3, inbound).
void Messenger::handle_relay_companion(const Payload& p) {
    Id16 c = virtual_contact(p.contact_id);
    uint64_t now = now_ms();
    switch (p.relay_type) {
    case PType::Text:
        if (insert_message(*db_, p.message_id, c, false, p.body, now, int(MsgStatus::Delivered), p.expire_seconds, false))
            pend_.events.push_back({Event::NewMessage, c, ""});
        break;
    case PType::DeliveryReceipt:
    case PType::ReadReceipt:
        set_out_status(*db_, c, p.message_id,
                       p.relay_type == PType::DeliveryReceipt ? MsgStatus::Delivered : MsgStatus::Read, now);
        pend_.events.push_back({Event::MessageChanged, c, ""});
        break;
    case PType::TimerUpdate:
        db_->q("UPDATE contacts SET timer = ? WHERE id = ?").bind(p.expire_seconds).bind(c).run();
        pend_.events.push_back({Event::ContactsChanged, c, ""});
        break;
    case PType::ProfileUpdate: {
        std::string name = clean_name(p.body);
        if (name.empty()) break;
        db_->q("UPDATE contacts SET name = ? WHERE id = ?").bind(name).bind(c).run();
        pend_.events.push_back({Event::ContactsChanged, c, ""});
        break;
    }
    default:
        break;
    }
}

// ---------------------------------------------------------------------------
// After a commit: shred, tell the server, send, report
// ---------------------------------------------------------------------------

void Messenger::after_commit() {
    Pending p;
    std::swap(p, pend_);
    std::vector<Id16> ids;
    {
        auto st = db_->q("SELECT DISTINCT pad_id FROM shred_queue");
        while (st.step()) ids.push_back(st.id(0));
    }
    for (auto& id : ids) process_shreds(id);  // step 6
    hook("shredded");
    if (tx_ && tx_->connected()) {
        for (auto& a : p.acks) tx_->ack(a);
        if (!p.del_tags.empty()) tx_->del_tags(p.del_tags);
        if (!p.add_tags.empty()) tx_->add_tags(p.add_tags);
    }
    flush_outbox();  // step 7
    for (auto& e : p.events) emit(e.type, e.contact, e.text);
}

void Messenger::process_shreds(const Id16& pad_id) {
    PadRt* rt = attached(pad_id);
    auto pad = pad_by_id(pad_id);
    if (!rt || !pad) return;  // done when the media is inserted again
    std::vector<std::pair<int, uint64_t>> todo;
    {
        auto st = db_->q("SELECT half, slot FROM shred_queue WHERE pad_id = ?");
        st.bind(pad_id);
        while (st.step()) todo.emplace_back(int(st.i64(0)), st.u64(1));
    }
    try {
        for (auto& [half, slot] : todo) {
            rt->store->shred(half, slot);
            db_->q("DELETE FROM shred_queue WHERE pad_id = ? AND half = ? AND slot = ?")
                .bind(pad_id).bind(half).bind(slot).run();
        }
        // All slots below these marks are used and shredded. Delete the chunk
        // keys that are no longer necessary.
        uint64_t recv_low = pad->recv_hi;
        {
            auto st = db_->q("SELECT min(slot) FROM recv_window WHERE pad_id = ?");
            st.bind(pad_id);
            if (st.step() && !st.is_null(0)) recv_low = std::min(recv_low, st.u64(0));
        }
        uint64_t low[2];
        low[pad->my_half()] = pad->next_send;
        low[pad->peer_half()] = recv_low;
        rt->store->release(low[0], low[1]);
    } catch (const MediaAbsent&) {
        detach(pad_id);
    }
}

// ---------------------------------------------------------------------------
// Network events
// ---------------------------------------------------------------------------

void Messenger::on_connected() {
    inflight_.clear();
    std::vector<Id16> tags;
    {
        auto st = db_->q("SELECT tag FROM recv_window");
        while (st.step()) tags.push_back(st.id(0));
    }
    // Mix the tags of all contacts (Section 7.4 step 4).
    for (size_t i = tags.size(); i > 1; i--) std::swap(tags[i - 1], tags[randombytes_uniform(uint32_t(i))]);
    if (tx_) tx_->sync_tags(tags);
    // A new connection: try each stored ciphertext now.
    db_->q("UPDATE outbox SET next_attempt = 0").run();
    flush_outbox();
}

void Messenger::on_disconnected() { inflight_.clear(); }

// ---------------------------------------------------------------------------
// Periodic work
// ---------------------------------------------------------------------------

void Messenger::expire_skipped(uint64_t now) {
    if (now < SKIP_EXPIRY_MS) return;
    struct Row { Id16 tag, pad_id; uint64_t slot; };
    std::vector<Row> rows;
    {
        auto st = db_->q("SELECT tag, pad_id, slot FROM recv_window WHERE skipped_at IS NOT NULL AND skipped_at <= ?");
        st.bind(now - SKIP_EXPIRY_MS);
        while (st.step()) rows.push_back({st.id(0), st.id(1), st.u64(2)});
    }
    bool any = false;
    for (auto& r : rows) {
        auto pad = pad_by_id(r.pad_id);
        PadRt* rt = attached(r.pad_id);
        if (!pad || !rt) continue;  // wait for the media
        try {
            Txn t(*db_);
            db_->q("DELETE FROM recv_window WHERE tag = ?").bind(r.tag).run();
            db_->q("INSERT OR IGNORE INTO shred_queue VALUES(?, ?, ?)")
                .bind(r.pad_id).bind(pad->peer_half()).bind(r.slot).run();
            extend_window(*pad, *rt);
            pend_.del_tags.push_back(r.tag);
            t.commit();
            any = true;
        } catch (const MediaAbsent&) {
            discard_pending();
            detach(r.pad_id);
        }
    }
    if (any) after_commit();
}

void Messenger::tick(uint64_t now) {
    // Disappearing messages. secure_delete overwrites the deleted rows.
    std::vector<Id16> changed;
    {
        auto st = db_->q("SELECT DISTINCT contact_id FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?");
        st.bind(now);
        while (st.step()) changed.push_back(st.id(0));
    }
    if (!changed.empty()) {
        Txn t(*db_);
        db_->q("DELETE FROM outbox WHERE msg_id IN (SELECT id FROM messages WHERE expires_at IS NOT NULL "
               "AND expires_at <= ? AND outgoing = 1)").bind(now).run();
        db_->q("DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?").bind(now).run();
        t.commit();
        for (auto& c : changed) emit(Event::MessageChanged, c);
    }
    // Stored ciphertext that the server did not accept for 30 days.
    if (now > OUTBOX_LIFETIME_MS) {
        Txn t(*db_);
        db_->q("UPDATE messages SET status = 4 WHERE status = 0 AND outgoing = 1 AND id IN "
               "(SELECT msg_id FROM outbox WHERE created_at <= ?)").bind(now - OUTBOX_LIFETIME_MS).run();
        db_->q("DELETE FROM outbox WHERE created_at <= ?").bind(now - OUTBOX_LIFETIME_MS).run();
        t.commit();
    }
    expire_skipped(now);
    vault_.rotate_if_due(now);
    flush_outbox();
}

// ---------------------------------------------------------------------------
// Conversations
// ---------------------------------------------------------------------------

std::vector<ContactInfo> Messenger::contacts() {
    std::vector<ContactInfo> out;
    std::vector<Id16> ids;
    {
        auto st = db_->q("SELECT c.id FROM contacts c ORDER BY "
                         "(SELECT max(time) FROM messages m WHERE m.contact_id = c.id) DESC, c.created_at DESC");
        while (st.step()) ids.push_back(st.id(0));
    }
    for (auto& id : ids)
        if (auto c = contact(id)) out.push_back(*c);
    return out;
}

std::optional<ContactInfo> Messenger::contact(const Id16& id) {
    ContactInfo c;
    {
        auto st = db_->q("SELECT name, kind, timer, "
                         "(SELECT max(time) FROM messages m WHERE m.contact_id = c.id), "
                         "(SELECT count(*) FROM messages m WHERE m.contact_id = c.id AND outgoing = 0 AND read_at IS NULL) "
                         "FROM contacts c WHERE id = ?");
        st.bind(id);
        if (!st.step()) return std::nullopt;
        c.id = id;
        c.name = st.text(0);
        c.kind = ContactKind(st.i64(1));
        c.timer = uint32_t(st.i64(2));
        c.last_time = st.u64(3);
        c.unread = unsigned(st.i64(4));
    }
    auto pad = c.kind == ContactKind::Virtual ? link_pad() : pad_for_contact(id);
    if (pad) {
        c.destroyed = pad->destroyed;
        c.media_present = attached(pad->pad_id) != nullptr;
        c.slots = pad->slots;
        c.send_left = pad->destroyed ? 0 : pad->slots - pad->next_send;
    } else {
        c.destroyed = true;
    }
    return c;
}

std::vector<MessageInfo> Messenger::messages(const Id16& contact, unsigned limit) {
    std::vector<MessageInfo> out;
    auto st = db_->q("SELECT id, outgoing, body, time, status, expire FROM "
                     "(SELECT * FROM messages WHERE contact_id = ? ORDER BY seq DESC LIMIT ?) ORDER BY seq");
    st.bind(contact).bind(limit);
    while (st.step()) {
        MessageInfo m;
        m.id = st.id(0);
        m.outgoing = st.i64(1) != 0;
        m.body = st.text(2);
        m.time = st.u64(3);
        m.status = MsgStatus(st.i64(4));
        m.expire = uint32_t(st.i64(5));
        out.push_back(std::move(m));
    }
    return out;
}

void Messenger::mark_read(const Id16& contact) {
    struct Row { Id16 id; uint32_t expire; };
    std::vector<Row> rows;
    {
        auto st = db_->q("SELECT id, expire FROM messages WHERE contact_id = ? AND outgoing = 0 AND read_at IS NULL");
        st.bind(contact);
        while (st.step()) rows.push_back({st.id(0), uint32_t(st.i64(1))});
    }
    if (rows.empty()) return;
    ContactKind kind;
    auto pad = route(contact, &kind);
    bool receipts = setting_int("read_receipts") != 0;
    uint64_t now = now_ms();
    try {
        Txn t(*db_);
        db_->q("UPDATE messages SET read_at = ?1, "
               "expires_at = CASE WHEN expire > 0 THEN ?1 + expire * 1000 ELSE NULL END "
               "WHERE contact_id = ?2 AND outgoing = 0 AND read_at IS NULL")
            .bind(now).bind(contact).run();
        for (auto& r : rows) {
            if (!pad || pad->destroyed) break;
            Payload p;
            p.message_id = r.id;
            p.sent_at = now;
            if (kind == ContactKind::Virtual) {
                // The desktop must know the read time to start the timer.
                if (!receipts && r.expire == 0) continue;
                p.type = PType::Relay;
                p.relay_type = PType::ReadReceipt;
                p.contact_id = contact;
            } else {
                if (!receipts) continue;  // read receipts are off by default
                p.type = PType::ReadReceipt;
            }
            try_enqueue(*pad, p);
        }
        t.commit();
    } catch (...) {
        discard_pending();
        throw;
    }
    after_commit();
}

void Messenger::set_timer(const Id16& contact, uint32_t seconds) {
    ContactKind kind;
    auto pad = route(contact, &kind);
    if (kind == ContactKind::Link) throw Error("Select a contact.");
    if (!pad) throw Error("this contact has no pad");
    Payload p;
    p.message_id = random_id();
    p.sent_at = now_ms();
    p.expire_seconds = seconds;
    if (kind == ContactKind::Virtual) {
        p.type = PType::Relay;
        p.relay_type = PType::TimerUpdate;
        p.contact_id = contact;
    } else {
        p.type = PType::TimerUpdate;
    }
    try {
        Txn t(*db_);
        enqueue(*pad, p, nullptr, nullptr);
        db_->q("UPDATE contacts SET timer = ? WHERE id = ?").bind(seconds).bind(contact).run();
        if (kind == ContactKind::Normal) relay(contact, PType::TimerUpdate, p.message_id, "", seconds);
        t.commit();
    } catch (const MediaAbsent&) {
        discard_pending();
        throw MediaAbsent("Insert pad media");
    } catch (...) {
        discard_pending();
        throw;
    }
    emit(Event::ContactsChanged, contact);
    after_commit();
}

void Messenger::rename_contact(const Id16& contact, const std::string& name) {
    std::string clean = clean_name(name);
    if (clean.empty()) throw Error("name is empty");
    db_->q("UPDATE contacts SET name = ? WHERE id = ?").bind(clean).bind(contact).run();
    emit(Event::ContactsChanged, contact);
}

}  // namespace dcy
