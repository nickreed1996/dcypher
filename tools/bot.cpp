// dcypher-bot: a headless test client for multi-machine tests.
//
// It runs the same engine as the terminal client and the GUI (Messenger plus
// RelayClient) and logs every event as one JSON line, so that the logs of
// several machines can be merged and checked.
//
//   dcypher-bot init   --profile DIR --pass-file F --server H:P --pin PIN --name NAME
//   dcypher-bot import --profile DIR --pass-file F --pad FILE --contact NAME
//   dcypher-bot run    --profile DIR --pass-file F --log FILE [--duration S]
//                      [--interval-ms N] [--size BYTES] [--burst N] [--linger S] [--only CONTACT]
//
// Test messages carry "dcy-test from=A to=B seq=N t=MS" and a filler that the
// receiver checks, so the logs show loss, duplicates, order, delay and damage.
// TEST TOOL ONLY: the profile uses passphrase key storage from a file.
#include "session.h"

#include <sys/resource.h>
#include <unistd.h>

#include <atomic>
#include <csignal>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <thread>

using namespace dcy;

namespace {

std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop = true; }

struct Opts {
    std::string cmd, profile, pass_file, server, pin, name, pad, contact, log, only;
    double duration = 0, linger = 30;
    unsigned interval_ms = 1000, size = 200, burst = 0;
};

std::string read_pass(const std::string& f) {
    std::ifstream in(f);
    std::string s;
    std::getline(in, s);
    if (s.empty()) throw Error("the passphrase file is empty or missing");
    return s;
}

FILE* g_log = stdout;
std::mutex g_log_mu;
void logj(const std::string& body) {
    std::lock_guard<std::mutex> l(g_log_mu);
    fprintf(g_log, "{\"t\":%llu,%s}\n", static_cast<unsigned long long>(now_ms()), body.c_str());
    fflush(g_log);
}
std::string q(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') o += '\\';
        if (uint8_t(c) < 0x20) continue;
        o += c;
    }
    return o + "\"";
}

// The filler is a function of the header, so the receiver can check every byte.
std::string filler(const std::string& head, size_t total) {
    std::string out = head;
    uint32_t h = 2166136261u;
    for (char c : head) h = (h ^ uint8_t(c)) * 16777619u;
    while (out.size() < total) {
        h = h * 1103515245u + 12345u;
        out += char('a' + (h >> 16) % 26);
    }
    out.resize(std::max(total, head.size()));
    return out;
}

std::string field(const std::string& body, const std::string& key) {
    size_t p = body.find(" " + key + "=");
    if (p == std::string::npos) return "";
    p += key.size() + 2;
    size_t e = body.find(' ', p);
    return body.substr(p, e == std::string::npos ? std::string::npos : e - p);
}

const char* status_name(MsgStatus s) {
    switch (s) {
    case MsgStatus::Pending: return "pending";
    case MsgStatus::Sent: return "sent";
    case MsgStatus::Delivered: return "delivered";
    case MsgStatus::Read: return "read";
    case MsgStatus::Failed: return "failed";
    }
    return "?";
}

class Bot {
public:
    explicit Bot(const Opts& o) : o_(o) {}

    void open(bool create) {
        ProfileConfig pc{o_.profile, "", 0x0180DC00};
        std::string pass = read_pass(o_.pass_file);
        if (create) {
            if (profile_mode(o_.profile)) throw Error("the profile exists");
            sealer_ = create_profile(pc, KeyMode::Pass, Role::Desktop, pass);
        } else {
            auto mode = profile_mode(o_.profile);
            if (!mode) throw Error("no profile; use init");
            sealer_ = open_sealer(pc, *mode, Role::Desktop, pass);
        }
        m_ = std::make_unique<Messenger>(o_.profile, *sealer_, nullptr, false);
        m_->on_event = [this](const Event& e) { events_.push_back(e); };
    }

    void init() {
        open(true);
        store_server_settings(*m_, {o_.server, o_.pin, ""});
        if (!o_.name.empty()) m_->set_display_name(o_.name);
        printf("%s\n", hex(m_->account_id()).c_str());
    }

    void import() {
        open(false);
        MediaCandidate c = m_->check_import(o_.pad, false);
        printf("pad %s, %llu slots per direction, check code: %s\n", hex(c.header.pad_id).c_str(),
               static_cast<unsigned long long>(c.header.slots()), c.words.c_str());
        uint64_t t0 = now_ms();
        {
            Media media(o_.pad);
            PadStore::import(media, m_->vault(), [](uint64_t, uint64_t) { return true; });
        }
        m_->add_media_path(o_.pad);
        Id16 id = m_->finish_import(o_.pad, o_.contact, false);
        printf("imported in %.1f s, contact %s (%s)\n", double(now_ms() - t0) / 1000, o_.contact.c_str(),
               hex(id).c_str());
    }

    void run() {
        open(false);
        net_ = make_relay_client(*m_);
        if (!net_) throw Error("no server is set");
        m_->set_transport(net_.get());
        me_ = m_->setting("display_name");
        auto locked = [this](const std::function<void()>& f) {
            std::lock_guard<std::mutex> l(mu_);
            try {
                f();
                drain();
            } catch (const std::exception& e) {
                logj("\"ev\":\"error\",\"text\":" + q(e.what()));
            }
        };
        net_->on_registered = [=] { locked([&] { m_->set_registered(); }); };
        net_->on_connected = [=] {
            locked([&] {
                logj("\"ev\":\"net\",\"state\":\"online\"");
                m_->on_connected();
            });
        };
        net_->on_disconnected = [=] {
            locked([&] {
                logj("\"ev\":\"net\",\"state\":\"offline\"");
                m_->on_disconnected();
            });
        };
        net_->on_delivery = [=](const uint8_t* d) { locked([&] { m_->on_delivery(d); }); };
        net_->on_send_result = [=](uint64_t r, int st) {
            locked([&] {
                if (st != 0) logj("\"ev\":\"send_result\",\"status\":" + std::to_string(st));
                m_->on_send_result(r, st);
            });
        };
        net_->on_error = [=](const std::string& e) { logj("\"ev\":\"net\",\"state\":\"error\",\"text\":" + q(e)); };

        {
            std::lock_guard<std::mutex> l(mu_);
            m_->rescan_media();
            for (auto& c : m_->contacts()) {
                if (o_.only.empty() || c.name == o_.only) contacts_.push_back(c);
                logj("\"ev\":\"pad\",\"phase\":\"start\",\"contact\":" + q(c.name) + ",\"slots\":" +
                     std::to_string(c.slots) + ",\"send_left\":" + std::to_string(c.send_left) +
                     ",\"media\":" + (c.media_present ? "true" : "false"));
                for (auto& msg : m_->messages(c.id, 100000))
                    if (msg.outgoing) status_[msg.id] = msg.status;
                    else seen_[c.id].insert(msg.id);
            }
        }
        logj("\"ev\":\"start\",\"me\":" + q(me_) + ",\"duration\":" + std::to_string(o_.duration) +
             ",\"interval_ms\":" + std::to_string(o_.interval_ms) + ",\"size\":" + std::to_string(o_.size) +
             ",\"burst\":" + std::to_string(o_.burst));
        net_->start();

        // Wait up to 15 s for the first login, so that the test sends online.
        for (int i = 0; i < 150 && !net_->connected() && !g_stop; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));

        uint64_t start = now_ms(), send_end = start + uint64_t(o_.duration * 1000);
        uint64_t end = send_end + uint64_t(o_.linger * 1000), next = start, last_tick = 0;
        if (o_.burst) {
            std::lock_guard<std::mutex> l(mu_);
            for (unsigned i = 0; i < o_.burst; i++)
                for (auto& c : contacts_) send_one(c);
            drain();
        }
        while (!g_stop && now_ms() < end) {
            uint64_t now = now_ms();
            if (o_.duration > 0 && now < send_end && now >= next) {
                std::lock_guard<std::mutex> l(mu_);
                for (auto& c : contacts_) send_one(c);
                drain();
                next += o_.interval_ms;
            }
            if (now - last_tick >= 1000) {
                std::lock_guard<std::mutex> l(mu_);
                try {
                    m_->tick(now);
                    if (now - last_scan_ > 3000) {
                        last_scan_ = now;
                        m_->rescan_media();
                    }
                    drain();
                } catch (const std::exception& e) {
                    logj("\"ev\":\"error\",\"text\":" + q(e.what()));
                }
                last_tick = now;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        net_->stop();
        std::lock_guard<std::mutex> l(mu_);
        drain();
        for (auto& c0 : contacts_) {
            auto c = m_->contact(c0.id);
            if (!c) continue;
            logj("\"ev\":\"pad\",\"phase\":\"end\",\"contact\":" + q(c->name) + ",\"slots\":" +
                 std::to_string(c->slots) + ",\"send_left\":" + std::to_string(c->send_left));
        }
        struct rusage ru;
        getrusage(RUSAGE_SELF, &ru);
        logj("\"ev\":\"end\",\"cpu_user_s\":" + std::to_string(double(ru.ru_utime.tv_sec) + double(ru.ru_utime.tv_usec) / 1e6) +
             ",\"cpu_sys_s\":" + std::to_string(double(ru.ru_stime.tv_sec) + double(ru.ru_stime.tv_usec) / 1e6) +
             ",\"max_rss_kb\":" + std::to_string(ru.ru_maxrss));
        m_.reset();
        net_.reset();
    }

private:
    void send_one(const ContactInfo& c) {
        uint64_t seq = ++seq_[c.id];
        std::string head = "dcy-test from=" + me_ + " to=" + c.name + " seq=" + std::to_string(seq) +
                           " t=" + std::to_string(now_ms()) + " ";
        std::string body = filler(head, o_.size);
        try {
            Id16 id = m_->send_text(c.id, body);
            status_[id] = MsgStatus::Pending;
            logj("\"ev\":\"send\",\"to\":" + q(c.name) + ",\"seq\":" + std::to_string(seq) + ",\"bytes\":" +
                 std::to_string(body.size()) + ",\"msg\":" + q(hex(id)));
        } catch (const std::exception& e) {
            logj("\"ev\":\"send_error\",\"to\":" + q(c.name) + ",\"seq\":" + std::to_string(seq) + ",\"text\":" +
                 q(e.what()));
        }
    }

    // The caller holds the lock.
    void drain() {
        for (int round = 0; round < 8 && !events_.empty(); round++) {
            std::vector<Event> ev;
            ev.swap(events_);
            std::set<Id16> check;
            for (auto& e : ev) {
                if (e.type == Event::NewMessage || e.type == Event::MessageChanged) check.insert(e.contact);
                else if (e.type != Event::ContactsChanged) {
                    auto c = m_->contact(e.contact);
                    logj("\"ev\":\"notice\",\"kind\":" + std::to_string(int(e.type)) + ",\"contact\":" +
                         q(c ? c->name : "") + ",\"text\":" + q(e.text));
                }
            }
            for (auto& id : check) scan(id);
        }
    }

    void scan(const Id16& cid) {
        auto c = m_->contact(cid);
        std::string cname = c ? c->name : hex(cid);
        for (auto& msg : m_->messages(cid, 2000)) {
            if (msg.outgoing) {
                auto it = status_.find(msg.id);
                if (it != status_.end() && it->second != msg.status) {
                    it->second = msg.status;
                    logj("\"ev\":\"status\",\"to\":" + q(cname) + ",\"msg\":" + q(hex(msg.id)) + ",\"status\":\"" +
                         status_name(msg.status) + "\"");
                }
            } else if (seen_[cid].insert(msg.id).second) {
                std::string from = field(msg.body, "from"), seq = field(msg.body, "seq"), t = field(msg.body, "t");
                std::string head = msg.body.substr(0, msg.body.find(" t=") == std::string::npos ? 0 : msg.body.find(' ', msg.body.find(" t=") + 3) + 1);
                bool intact = !head.empty() && filler(head, msg.body.size()) == msg.body;
                logj("\"ev\":\"recv\",\"from\":" + q(from) + ",\"contact\":" + q(cname) + ",\"seq\":" +
                     (seq.empty() ? "0" : seq) + ",\"sent\":" + (t.empty() ? "0" : t) + ",\"bytes\":" +
                     std::to_string(msg.body.size()) + ",\"intact\":" + (intact ? "true" : "false") + ",\"to\":" +
                     q(field(msg.body, "to")));
            }
        }
    }

    Opts o_;
    std::mutex mu_;
    std::unique_ptr<Sealer> sealer_;
    std::unique_ptr<Messenger> m_;
    std::unique_ptr<RelayClient> net_;
    std::vector<Event> events_;
    std::vector<ContactInfo> contacts_;
    std::map<Id16, uint64_t> seq_;
    std::map<Id16, MsgStatus> status_;
    std::map<Id16, std::set<Id16>> seen_;
    std::string me_;
    uint64_t last_scan_ = 0;
};

}  // namespace

int main(int argc, char** argv) {
    Opts o;
    if (argc < 2) {
        fprintf(stderr, "Usage: dcypher-bot init|import|run --profile DIR --pass-file FILE ... (see source)\n");
        return 2;
    }
    o.cmd = argv[1];
    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (i + 1 >= argc) {
            fprintf(stderr, "missing value for %s\n", a.c_str());
            return 2;
        }
        std::string v = argv[++i];
        if (a == "--profile") o.profile = v;
        else if (a == "--pass-file") o.pass_file = v;
        else if (a == "--server") o.server = v;
        else if (a == "--pin") o.pin = v;
        else if (a == "--name") o.name = v;
        else if (a == "--pad") o.pad = v;
        else if (a == "--contact") o.contact = v;
        else if (a == "--log") o.log = v;
        else if (a == "--only") o.only = v;
        else if (a == "--duration") o.duration = atof(v.c_str());
        else if (a == "--linger") o.linger = atof(v.c_str());
        else if (a == "--interval-ms") o.interval_ms = unsigned(atoi(v.c_str()));
        else if (a == "--size") o.size = unsigned(atoi(v.c_str()));
        else if (a == "--burst") o.burst = unsigned(atoi(v.c_str()));
        else {
            fprintf(stderr, "unknown option %s\n", a.c_str());
            return 2;
        }
    }
    try {
        if (sodium_init() < 0) throw Error("libsodium init failed");
        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);
        signal(SIGPIPE, SIG_IGN);
        if (!o.log.empty()) {
            g_log = fopen(o.log.c_str(), "a");
            if (!g_log) throw Error("cannot open the log file");
        }
        Bot b(o);
        if (o.cmd == "init") b.init();
        else if (o.cmd == "import") b.import();
        else if (o.cmd == "run") b.run();
        else throw Error("unknown command");
    } catch (const std::exception& e) {
        fprintf(stderr, "Error: %s\n", e.what());
        return 1;
    }
    return 0;
}
