// Messenger: the client engine. It owns the database, the vault and the
// attached pads, and implements the send and receive paths (spec Sections
// 4.4, 4.5, 7.4), receipts, timers and relay mode (Section 3.3).
//
// The class has no user interface and no network code. The network is behind
// the Transport interface. The class is not thread-safe: the application
// must call it from one thread at a time.
#pragma once
#include "db.h"
#include "pad_store.h"
#include "payload.h"

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>

namespace dcy {

constexpr unsigned RECV_WINDOW = 64;
constexpr uint64_t SKIP_EXPIRY_MS = 30ull * 24 * 3600 * 1000;  // the server queue limit

class Transport {
public:
    virtual ~Transport() = default;
    virtual bool connected() = 0;
    virtual void send_envelope(uint64_t request, const uint8_t* envelope) = 0;  // ENVELOPE_SIZE bytes
    virtual void sync_tags(const std::vector<Id16>& tags) = 0;  // replaces the full pending set
    virtual void add_tags(const std::vector<Id16>& tags) = 0;
    virtual void del_tags(const std::vector<Id16>& tags) = 0;
    virtual void ack(const Id16& tag) = 0;  // the server can delete the queued message
    // The message cannot be processed now (no pad media). The server keeps it
    // and sends it again at the next login.
    virtual void defer(const Id16& tag) = 0;
};

enum class MsgStatus : int { Pending = 0, Sent = 1, Delivered = 2, Read = 3, Failed = 4 };
enum class ContactKind : int {
    Normal = 0,   // a contact with its own pad
    Link = 1,     // the other end of the desktop-companion pad
    Virtual = 2,  // companion only: a contact of the desktop, reached by RELAY
};

struct ContactInfo {
    Id16 id{};
    std::string name;
    ContactKind kind = ContactKind::Normal;
    bool destroyed = false;
    bool media_present = false;
    uint64_t slots = 0;       // messages per direction in the pad
    uint64_t send_left = 0;   // messages that we can still send
    uint32_t timer = 0;
    uint64_t last_time = 0;
    unsigned unread = 0;
};

struct MessageInfo {
    Id16 id{};
    bool outgoing = false;
    std::string body;
    uint64_t time = 0;
    MsgStatus status = MsgStatus::Pending;
    uint32_t expire = 0;
};

struct MediaCandidate {
    std::string path;
    PadHeader header;
    std::string words;  // the 6-word check code; empty if the pad is bound
    bool for_us = false;
    bool imported = false;
};

struct Event {
    enum Type { NewMessage, MessageChanged, ContactsChanged, PadLow, MediaNeeded, SendFailed, Notice } type;
    Id16 contact{};
    std::string text;
};

class Messenger {
public:
    // `tx` can be null (offline). `companion` selects the companion role.
    Messenger(const std::string& dir, Sealer& sealer, Transport* tx, bool companion);
    ~Messenger();

    std::function<void(const Event&)> on_event;
    void set_transport(Transport* tx) { tx_ = tx; }
    // Test hook: called at each step of the send path with the step name.
    static void (*test_hook)(const char* step);

    // Account
    Id16 account_id();
    Bytes auth_token();
    bool registered();
    void set_registered();
    bool is_companion() const { return companion_; }
    std::string setting(const std::string& key);
    void set_setting(const std::string& key, const std::string& value);
    uint64_t setting_int(const std::string& key, uint64_t def = 0);
    void set_display_name(const std::string& name);  // sends PROFILE_UPDATE to contacts

    // Media and pads
    void add_media_path(const std::string& path);
    std::vector<MediaCandidate> rescan_media();
    Vault& vault() { return vault_; }
    // Import is three steps so that the long step can run with no lock:
    //   check_import -> PadStore::import(media, vault(), progress) -> finish_import
    MediaCandidate check_import(const std::string& path, bool link);
    Id16 finish_import(const std::string& path, const std::string& contact_name, bool link);
    void destroy_pad(const Id16& contact);
    void panic_wipe();  // the object must not be used after this call

    // Conversations
    std::vector<ContactInfo> contacts();
    std::optional<ContactInfo> contact(const Id16& id);
    std::vector<MessageInfo> messages(const Id16& contact, unsigned limit = 200);
    Id16 send_text(const Id16& contact, const std::string& text);
    void retry(const Id16& contact);  // sends the same ciphertext again
    void mark_read(const Id16& contact);
    void set_timer(const Id16& contact, uint32_t seconds);
    void rename_contact(const Id16& contact, const std::string& name);

    // Network events (from the Transport owner)
    void on_connected();
    void on_disconnected();
    void on_delivery(const uint8_t* delivery);  // DELIVERY_SIZE bytes
    void on_send_result(uint64_t request, int status);  // 0 = accepted

    // Call about once per second: timers, skipped slots, key rotation, retries.
    void tick(uint64_t now);

private:
    struct PadRow {
        Id16 pad_id{}, contact_id{}, peer{};
        bool we_are_a = false;
        uint64_t slots = 0, next_send = 0, recv_hi = 0;
        bool destroyed = false;
        int my_half() const { return we_are_a ? 0 : 1; }
        int peer_half() const { return we_are_a ? 1 : 0; }
    };
    struct PadRt {
        std::string path;
        std::shared_ptr<Media> media;
        std::unique_ptr<PadStore> store;
    };
    struct Pending {
        std::vector<Id16> add_tags, del_tags, acks;
        std::vector<Event> events;
    };

    void schema();
    std::optional<PadRow> pad_by_id(const Id16& pad_id);
    std::optional<PadRow> pad_for_contact(const Id16& contact);
    std::optional<PadRow> link_pad();
    std::optional<PadRow> route(const Id16& contact, ContactKind* kind);
    PadRt* attached(const Id16& pad_id);
    void detach(const Id16& pad_id);
    bool attach(const std::string& path, std::shared_ptr<Media> m, const PadHeader& h);

    void enqueue(const PadRow& pad, const Payload& p, const Id16* contact, const Id16* msg_id);
    bool try_enqueue(const PadRow& pad, const Payload& p);
    void relay(const Id16& contact, PType type, const Id16& msg_id, const std::string& body, uint32_t expire);
    bool extend_window(const PadRow& pad, PadRt& rt);
    void handle_payload(const PadRow& pad, const Payload& p);
    void handle_relay_desktop(const Payload& p);
    void handle_relay_companion(const Payload& p);
    Id16 virtual_contact(const Id16& id);

    void after_commit();
    void discard_pending() { pend_ = Pending(); }
    void process_shreds(const Id16& pad_id);
    void flush_outbox();
    void expire_skipped(uint64_t now);
    void emit(Event::Type t, const Id16& contact = Id16{}, const std::string& text = "");

    std::string dir_;
    Transport* tx_;
    bool companion_;
    Vault vault_;
    std::unique_ptr<Db> db_;
    std::map<Id16, PadRt> pads_;
    std::vector<Bytes> deferred_;
    std::set<uint64_t> inflight_;
    Pending pend_;
};

}  // namespace dcy
