// dcypher: terminal client for the desktop and for the companion device.
//
// This file has screens and input only. All cryptography is in the core
// (spec Section 3.1). Text from contacts is shown as plain text: control
// characters are removed, and nothing is interpreted (Section 6.1).
#include "relay_client.h"

#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <map>
#include <mutex>

using namespace dcy;

namespace {

struct Options {
    std::string profile;
    bool companion = false, no_tpm = false, app_lock = false;
    std::string tcti;
    uint32_t nv_base = 0x0180DC00;
    std::string server, pin, socks;
    int passphrase_fd = -1;
};

volatile sig_atomic_t g_cancel = 0;
void on_sigint(int) { g_cancel = 1; }

// Line input from the terminal with no stdio buffer, so that poll() on the
// terminal and the lines that are ready always agree.
class LineReader {
public:
    // Takes one complete line from the buffer.
    bool pop(std::string& line) {
        size_t nl = buf_.find('\n');
        if (nl == std::string::npos) return false;
        line = buf_.substr(0, nl);
        buf_.erase(0, nl + 1);
        return true;
    }
    // Reads once. Returns false at the end of the input.
    bool fill() {
        char tmp[4096];
        ssize_t n;
        do {
            n = read(STDIN_FILENO, tmp, sizeof tmp);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) return false;
        buf_.append(tmp, size_t(n));
        return true;
    }
    // Waits for a line (for a question to the user).
    std::string wait() {
        std::string line;
        while (!pop(line))
            if (!fill()) {
                line.swap(buf_);
                break;
            }
        return line;
    }

private:
    std::string buf_;
};
LineReader g_in;

std::string read_line() { return g_in.wait(); }

std::string read_secret(const char* prompt, int fd) {
    std::string s;
    if (fd >= 0) {
        char ch;
        while (read(fd, &ch, 1) == 1 && ch != '\n') s += ch;
        return s;
    }
    struct termios old, off;
    bool tty = tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) {
        off = old;
        off.c_lflag &= ~tcflag_t(ECHO);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &off);
    }
    printf("%s", prompt);
    fflush(stdout);
    s = read_line();
    if (tty) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        printf("\n");
    }
    return s;
}

std::string clock_text(uint64_t ms) {
    time_t t = time_t(ms / 1000);
    struct tm tm;
    localtime_r(&t, &tm);
    char buf[32];
    strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", &tm);
    return buf;
}

std::string group(uint64_t v) {
    std::string s = std::to_string(v);
    for (int i = int(s.size()) - 3; i > 0; i -= 3) s.insert(size_t(i), ",");
    return s;
}

const char* status_text(MsgStatus s) {
    switch (s) {
    case MsgStatus::Pending: return "sending";
    case MsgStatus::Sent: return "sent";
    case MsgStatus::Delivered: return "delivered";
    case MsgStatus::Read: return "read";
    case MsgStatus::Failed: return "NOT SENT";
    }
    return "";
}

std::string timer_text(uint32_t s) { return s ? std::to_string(s) + " s" : "off"; }

// Desktop notification: "New message" only. No sender and no text (Section 8.2).
void notify() {
    pid_t pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, 1);
            dup2(devnull, 2);
        }
        execlp("notify-send", "notify-send", "DCypher", "New message", static_cast<char*>(nullptr));
        _exit(0);
    }
    if (pid > 0) waitpid(pid, nullptr, WNOHANG);
}

class App {
public:
    explicit App(Options o) : opt_(std::move(o)) {}

    // Returns true to unlock again (app lock), false to quit.
    bool session();

private:
    void unlock();
    void start_net();
    void drain();
    void show_new(bool all);
    void show_header();
    void command(const std::string& line);
    void import(const std::string& path, const std::string& name, bool link);
    void list_contacts();
    void help();
    bool need_open();

    Options opt_;
    std::string mode_;
    std::mutex mu_;
    std::unique_ptr<Sealer> sealer_;
    std::unique_ptr<Messenger> m_;
    std::unique_ptr<RelayClient> net_;
    std::vector<Event> events_;
    std::vector<ContactInfo> listed_;
    std::optional<Id16> open_;
    std::map<Id16, MsgStatus> shown_;
    std::string draft_;
    bool quit_ = false, lock_ = false, online_ = false;
    std::string net_error_;
};

void App::unlock() {
    make_dir(opt_.profile);
    std::string mode_path = opt_.profile + "/mode";
    if (file_exists(mode_path)) {
        Bytes b = read_file(mode_path);
        mode_.assign(b.begin(), b.end());
    } else {
        mode_ = (opt_.companion || opt_.no_tpm) ? "pass" : opt_.app_lock ? "tpm+pass" : "tpm";
        if (mode_ != "pass" && !tpm_supported()) throw Error("This build has no TPM support. Use --no-tpm.");
        if (mode_ != "tpm") {
            std::string a = read_secret("New passphrase: ", opt_.passphrase_fd);
            std::string b = opt_.passphrase_fd >= 0 ? a : read_secret("Passphrase again: ", -1);
            if (a != b || a.size() < 8) throw Error("The passphrases must be the same and 8 characters or more.");
            SecureBuf key = derive_passphrase_key(opt_.profile, a, opt_.companion ? PwParams::companion() : PwParams::desktop());
            sodium_memzero(a.data(), a.size());
            sodium_memzero(b.data(), b.size());
            sealer_ = mode_ == "pass" ? make_passphrase_sealer(opt_.profile, std::move(key))
                                      : make_tpm_sealer(opt_.tcti, std::move(key), opt_.nv_base);
        } else {
            sealer_ = make_tpm_sealer(opt_.tcti, SecureBuf(), opt_.nv_base);
        }
        m_ = std::make_unique<Messenger>(opt_.profile, *sealer_, nullptr, opt_.companion);
        write_file_atomic(mode_path, reinterpret_cast<const uint8_t*>(mode_.data()), mode_.size());
        m_.reset();
    }
    if (!sealer_) {
        SecureBuf key;
        if (mode_ != "tpm") {
            std::string a = read_secret("Passphrase: ", opt_.passphrase_fd);
            key = derive_passphrase_key(opt_.profile, a, opt_.companion ? PwParams::companion() : PwParams::desktop());
            sodium_memzero(a.data(), a.size());
        }
        sealer_ = mode_ == "pass" ? make_passphrase_sealer(opt_.profile, std::move(key))
                                  : make_tpm_sealer(opt_.tcti, std::move(key), opt_.nv_base);
    }
}

void App::start_net() {
    if (!opt_.server.empty()) m_->set_setting("server", opt_.server);
    if (!opt_.pin.empty()) m_->set_setting("server_pin", opt_.pin);
    if (!opt_.socks.empty()) m_->set_setting("socks", opt_.socks == "off" ? "" : opt_.socks);
    std::string server = m_->setting("server");
    if (server.empty()) {
        printf("No server is set. Start again with --server HOST:PORT --pin KEY_PIN.\n");
        return;
    }
    auto split = [](const std::string& s, std::string* host, uint16_t* port) {
        size_t c = s.rfind(':');
        if (c == std::string::npos) throw Error("use HOST:PORT");
        *host = s.substr(0, c);
        *port = uint16_t(atoi(s.c_str() + c + 1));
    };
    RelayClient::Config cfg;
    split(server, &cfg.host, &cfg.port);
    cfg.pin = m_->setting("server_pin");
    std::string socks = m_->setting("socks");
    if (!socks.empty()) split(socks, &cfg.socks_host, &cfg.socks_port);
    cfg.account = m_->account_id();
    cfg.token = m_->auth_token();
    cfg.registered = m_->registered();
    net_ = std::make_unique<RelayClient>(cfg);

    // The callbacks run on the network thread. They take the lock, call the
    // engine, and show the results.
    auto locked = [this](const std::function<void()>& f) {
        std::lock_guard<std::mutex> l(mu_);
        try {
            if (m_) f();
            drain();
        } catch (const std::exception& e) {
            printf("! %s\n", e.what());
        }
        fflush(stdout);
    };
    net_->on_registered = [=] { locked([&] { m_->set_registered(); }); };
    net_->on_connected = [=] {
        locked([&] {
            online_ = true;
            net_error_.clear();
            m_->on_connected();
        });
    };
    net_->on_disconnected = [=] {
        locked([&] {
            online_ = false;
            m_->on_disconnected();
        });
    };
    net_->on_delivery = [=](const uint8_t* d) { locked([&] { m_->on_delivery(d); }); };
    net_->on_send_result = [=](uint64_t r, int s) { locked([&] { m_->on_send_result(r, s); }); };
    net_->on_error = [=](const std::string& e) {
        locked([&] {
            if (e != net_error_) printf("! Network: %s\n", e.c_str());
            net_error_ = e;
        });
    };
}

// Shows what the engine reported. The caller holds the lock.
void App::drain() {
    for (int round = 0; round < 8 && !events_.empty(); round++) {
        std::vector<Event> ev;
        ev.swap(events_);
        bool refresh = false, alert = false;
        for (auto& e : ev) {
            switch (e.type) {
            case Event::NewMessage:
                if (open_ && *open_ == e.contact) refresh = true;
                else {
                    auto c = m_->contact(e.contact);
                    printf("* New message from %s. Use /contacts and /open.\n", c ? c->name.c_str() : "a contact");
                }
                alert = true;
                break;
            case Event::MessageChanged:
                if (open_ && *open_ == e.contact) refresh = true;
                break;
            case Event::ContactsChanged:
                break;
            case Event::PadLow:
            case Event::MediaNeeded:
            case Event::SendFailed:
            case Event::Notice: {
                auto c = m_->contact(e.contact);
                printf("! %s%s%s\n", c ? c->name.c_str() : "", c ? ": " : "", e.text.c_str());
                break;
            }
            }
        }
        if (refresh) show_new(false);
        if (alert) notify();
    }
}

// Prints messages of the open conversation that are new or have a new status.
void App::show_new(bool all) {
    if (!open_) return;
    if (all) shown_.clear();
    for (auto& msg : m_->messages(*open_)) {
        auto it = shown_.find(msg.id);
        if (it == shown_.end()) {
            std::string body = sanitize_text(msg.body, true);
            for (size_t p = 0; (p = body.find('\n', p)) != std::string::npos; p += 5) body.replace(p, 1, "\n    ");
            if (msg.outgoing) printf("[%s] me (%s): %s\n", clock_text(msg.time).c_str(), status_text(msg.status), body.c_str());
            else printf("[%s] > %s\n", clock_text(msg.time).c_str(), body.c_str());
            shown_[msg.id] = msg.status;
        } else if (msg.outgoing && it->second != msg.status) {
            std::string head = sanitize_text(msg.body, false).substr(0, 24);
            printf("  (%s: \"%s%s\")\n", status_text(msg.status), head.c_str(), msg.body.size() > 24 ? "..." : "");
            it->second = msg.status;
        }
    }
    m_->mark_read(*open_);  // the user saw the messages: timers start here
}

void App::show_header() {
    auto c = m_->contact(*open_);
    if (!c) return;
    printf("--- %s ---\n", c->name.c_str());
    if (c->destroyed) {
        printf("The pad for this contact is destroyed. Exchange a new pad in person.\n");
    } else {
        double pct = c->slots ? 100.0 * double(c->send_left) / double(c->slots) : 0;
        printf("Pad remaining: %.1f%% (about %s messages)%s   Timer: %s\n", pct, group(c->send_left).c_str(),
               pct <= 10 ? "  LOW: exchange a new pad" : "", timer_text(c->timer).c_str());
        if (!c->media_present) printf("Insert pad media. You cannot send to this contact now.\n");
    }
}

void App::list_contacts() {
    listed_ = m_->contacts();
    if (listed_.empty()) {
        printf("No contacts. Use /import PATH NAME to import a pad.\n");
        return;
    }
    int i = 1;
    for (auto& c : listed_) {
        std::string pad = c.destroyed ? "pad destroyed"
                          : !c.media_present ? "insert pad media"
                          : c.send_left * 10 <= c.slots ? "pad low" : "pad ok";
        std::string kind = c.kind == ContactKind::Link ? " [desktop-companion link]" : "";
        printf("%2d. %-24s %s  %s  %s%s\n", i++, c.name.c_str(), c.last_time ? clock_text(c.last_time).c_str() : "-",
               pad.c_str(), c.unread ? ("unread: " + std::to_string(c.unread)).c_str() : "", kind.c_str());
    }
}

void App::help() {
    printf("Type a message and press Enter to send it. End a line with \\ to add a new line.\n"
           "/contacts            list contacts, newest first\n"
           "/open N              open the conversation with contact N\n"
           "/close               close the conversation\n"
           "/scan                show inserted pad media\n"
           "/media PATH          add a device or file to the media list\n"
           "/import PATH [NAME]  import a pad for a new contact\n"
           "/import-link PATH    import the desktop-companion pad\n"
           "/timer SECONDS       disappearing messages for this contact (0 = off)\n"
           "/retry               send again (the same ciphertext)\n"
           "/rename NAME         change the name of this contact\n"
           "/name NAME           set your display name\n"
           "/default-timer S     timer for new contacts\n"
           "/receipts on|off     read receipts (default: off)\n"
           "/idle SECONDS        lock after this idle time (0 = off; needs a passphrase)\n"
           "/destroy             destroy the pad of this contact\n"
           "/panic               delete all keys and messages now\n"
           "/status  /lock  /quit\n");
}

bool App::need_open() {
    if (!open_) printf("Open a conversation first: /contacts, then /open N.\n");
    return bool(open_);
}

void App::import(const std::string& path, const std::string& name, bool link) {
    MediaCandidate c;
    {
        std::lock_guard<std::mutex> l(mu_);
        c = m_->check_import(path, link);
    }
    uint64_t gb = c.header.pad_len;
    printf("Pad %s, %.1f MB, %s messages for each direction.\n", hex(c.header.pad_id).substr(0, 8).c_str(),
           double(gb) / 1e6, group(c.header.slots()).c_str());
    if (!c.words.empty()) {
        printf("Check code:  %s\n", c.words.c_str());
        printf("Compare this code with the code from the pad generator.\n"
               "If it is different, do not use the pad. Does it match? Type yes: ");
        fflush(stdout);
        if (read_line() != "yes") {
            printf("Import stopped. The media is not changed.\n");
            return;
        }
    } else {
        printf("This import was started before. It continues now.\n");
    }
    printf("Importing. Do not remove the media. Press Ctrl+C to stop; you can continue later.\n");
    g_cancel = 0;
    uint64_t t0 = now_ms(), last = 0;
    {
        Media media(path);
        PadStore::import(media, m_->vault(), [&](uint64_t done, uint64_t total) {
            uint64_t now = now_ms();
            if (now - last >= 1000 && done > 0) {
                last = now;
                double rate = double(done) / double(now - t0 + 1);
                printf("\r%5.1f%%  about %llu s left   ", 100.0 * double(done) / double(total),
                       static_cast<unsigned long long>(double(total - done) / rate / 1000));
                fflush(stdout);
            }
            return !g_cancel;
        });
    }
    printf("\r100.0%%                      \n");
    std::lock_guard<std::mutex> l(mu_);
    m_->add_media_path(path);
    Id16 id = m_->finish_import(path, name, link);
    auto info = m_->contact(id);
    printf("Pad imported and bound to this computer. Contact: %s\n", info ? info->name.c_str() : "");
    drain();
}

void App::command(const std::string& line) {
    size_t sp = line.find(' ');
    std::string cmd = line.substr(0, sp);
    std::string arg = sp == std::string::npos ? "" : line.substr(line.find_first_not_of(' ', sp) == std::string::npos
                                                                     ? line.size() : line.find_first_not_of(' ', sp));
    if (cmd == "/import" || cmd == "/import-link") {
        if (arg.empty()) throw Error("Use " + cmd + " PATH [NAME]");
        size_t s2 = arg.find(' ');
        import(arg.substr(0, s2), s2 == std::string::npos ? "" : arg.substr(s2 + 1), cmd == "/import-link");
        return;
    }
    std::lock_guard<std::mutex> l(mu_);
    if (cmd == "/help") help();
    else if (cmd == "/quit") quit_ = true;
    else if (cmd == "/lock") {
        if (mode_ == "tpm") printf("The app lock needs a passphrase. Make the profile with --app-lock.\n");
        else lock_ = true;
    } else if (cmd == "/contacts") list_contacts();
    else if (cmd == "/open") {
        size_t n = size_t(atoi(arg.c_str()));
        if (listed_.empty()) listed_ = m_->contacts();
        if (n < 1 || n > listed_.size()) throw Error("Use /contacts, then /open N.");
        open_ = listed_[n - 1].id;
        show_header();
        show_new(true);
    } else if (cmd == "/close") {
        open_.reset();
        shown_.clear();
    } else if (cmd == "/scan") {
        auto found = m_->rescan_media();
        if (found.empty()) printf("No pad media found. Use /media PATH to add a device.\n");
        for (auto& c : found)
            printf("%s  pad %s  %s%s\n", c.path.c_str(), hex(c.header.pad_id).substr(0, 8).c_str(),
                   c.imported ? "imported" : c.for_us ? "new: use /import" : "for different accounts",
                   c.words.empty() ? "" : ("  code: " + c.words).c_str());
    } else if (cmd == "/media") {
        if (arg.empty()) throw Error("Use /media PATH");
        m_->add_media_path(arg);
        m_->rescan_media();
    } else if (cmd == "/name") {
        m_->set_display_name(arg);
    } else if (cmd == "/default-timer") {
        m_->set_setting("default_timer", std::to_string(strtoul(arg.c_str(), nullptr, 10)));
    } else if (cmd == "/receipts") {
        if (arg != "on" && arg != "off") throw Error("Use /receipts on or /receipts off");
        m_->set_setting("read_receipts", arg == "on" ? "1" : "0");
    } else if (cmd == "/idle") {
        m_->set_setting("idle_lock", std::to_string(strtoul(arg.c_str(), nullptr, 10)));
    } else if (cmd == "/status") {
        printf("Account ID: %s\nRole: %s\nServer: %s (%s)\nKey storage: %s\nName: %s\nRead receipts: %s\n",
               hex(m_->account_id()).c_str(), m_->is_companion() ? "companion" : "desktop", m_->setting("server").c_str(),
               online_ ? "connected" : "not connected", mode_.c_str(), m_->setting("display_name").c_str(),
               m_->setting_int("read_receipts") ? "on" : "off");
    } else if (cmd == "/panic") {
        printf("This deletes all keys, pads and messages on this computer. Type PANIC: ");
        fflush(stdout);
        if (read_line() == "PANIC") {
            m_->panic_wipe();
            remove_file_zeroed(opt_.profile + "/mode");
            printf("Done.\n");
            fflush(stdout);
            _exit(0);
        }
    } else if (cmd == "/timer" || cmd == "/retry" || cmd == "/rename" || cmd == "/destroy") {
        if (!need_open()) return;
        if (cmd == "/timer") {
            m_->set_timer(*open_, uint32_t(strtoul(arg.c_str(), nullptr, 10)));
            printf("Timer: %s\n", timer_text(uint32_t(strtoul(arg.c_str(), nullptr, 10))).c_str());
        } else if (cmd == "/retry") {
            m_->retry(*open_);
        } else if (cmd == "/rename") {
            m_->rename_contact(*open_, arg);
        } else {
            printf("This shreds all unused pad bytes for this contact. You cannot undo it. Type DESTROY: ");
            fflush(stdout);
            if (read_line() == "DESTROY") {
                m_->destroy_pad(*open_);
                printf("Pad destroyed.\n");
            }
        }
    } else {
        printf("Unknown command. Use /help.\n");
    }
    drain();
}

bool App::session() {
    unlock();
    {
        std::lock_guard<std::mutex> l(mu_);
        m_ = std::make_unique<Messenger>(opt_.profile, *sealer_, nullptr, opt_.companion);
        m_->on_event = [this](const Event& e) { events_.push_back(e); };
        start_net();
        m_->set_transport(net_.get());
        m_->rescan_media();
        printf("DCypher %s. Account ID: %s\nUse /help for commands.\n", opt_.companion ? "companion" : "desktop",
               hex(m_->account_id()).c_str());
        list_contacts();
        drain();
    }
    if (net_) net_->start();

    uint64_t last_input = now_ms(), last_scan = 0;
    quit_ = lock_ = false;
    while (!quit_ && !lock_) {
        fflush(stdout);
        struct pollfd p = {STDIN_FILENO, POLLIN, 0};
        int r = poll(&p, 1, 1000);
        uint64_t now = now_ms();
        bool eof = r > 0 && !g_in.fill();
        std::string line;
        while (!quit_ && !lock_ && g_in.pop(line)) {
            last_input = now;
            try {
                if (!draft_.empty() || line.empty() || line[0] != '/') {
                    // A message. A line that ends with a backslash continues.
                    bool more = !line.empty() && line.back() == '\\';
                    if (more) line.pop_back();
                    draft_ += line;
                    if (more) {
                        draft_ += '\n';
                    } else if (!draft_.empty()) {
                        std::string text;
                        text.swap(draft_);
                        std::lock_guard<std::mutex> l(mu_);
                        if (need_open()) {
                            // Byte counter near the limit (Section 9 rule 2).
                            if (text.size() > MAX_BODY)
                                printf("! %s / 4,000 bytes: the message is too long. It was not sent.\n",
                                       group(text.size()).c_str());
                            else {
                                if (text.size() > MAX_BODY - 400)
                                    printf("  (%s / 4,000 bytes)\n", group(text.size()).c_str());
                                m_->send_text(*open_, text);
                                show_new(false);
                            }
                        }
                        drain();
                    }
                } else {
                    command(line);
                }
            } catch (const std::exception& e) {
                printf("! %s\n", e.what());
            }
        }
        if (eof) break;
        std::lock_guard<std::mutex> l(mu_);
        try {
            m_->tick(now);
            if (now - last_scan > 3000) {
                last_scan = now;
                m_->rescan_media();
            }
            drain();
        } catch (const std::exception& e) {
            printf("! %s\n", e.what());
        }
        uint64_t idle = m_->setting_int("idle_lock");
        if (idle && mode_ != "tpm" && now - last_input > idle * 1000) lock_ = true;
    }

    if (net_) net_->stop();
    std::lock_guard<std::mutex> l(mu_);
    m_.reset();
    net_.reset();
    sealer_.reset();
    open_.reset();
    shown_.clear();
    listed_.clear();
    draft_.clear();
    if (lock_) {
        printf("\033[2J\033[HLocked.\n");
        return true;
    }
    return false;
}

void usage() {
    fprintf(stderr,
            "Usage: dcypher --profile DIR [options]\n"
            "  --server HOST:PORT   relay server (stored in the profile)\n"
            "  --pin HEX            server key pin, 64 hex characters (stored)\n"
            "  --socks HOST:PORT    SOCKS5 proxy, for example Tor at 127.0.0.1:9050 (stored; 'off' removes it)\n"
            "First start of a profile:\n"
            "  --app-lock           TPM and a passphrase (second factor and app lock)\n"
            "  --companion          companion device: passphrase binding, relay mode\n"
            "  --no-tpm             desktop with no TPM: passphrase binding only\n"
            "Other:\n"
            "  --tcti STRING        tpm2-tss TCTI, for example device:/dev/tpmrm0\n"
            "  --nv-base N          first TPM NV index for this profile\n"
            "  --passphrase-fd N    read the passphrase from this file descriptor\n");
}

}  // namespace

int main(int argc, char** argv) {
    Options o;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) {
                usage();
                exit(2);
            }
            return argv[++i];
        };
        if (a == "--profile") o.profile = next();
        else if (a == "--companion") o.companion = true;
        else if (a == "--no-tpm") o.no_tpm = true;
        else if (a == "--app-lock") o.app_lock = true;
        else if (a == "--tcti") o.tcti = next();
        else if (a == "--nv-base") o.nv_base = uint32_t(strtoul(next().c_str(), nullptr, 0));
        else if (a == "--server") o.server = next();
        else if (a == "--pin") o.pin = next();
        else if (a == "--socks") o.socks = next();
        else if (a == "--passphrase-fd") o.passphrase_fd = atoi(next().c_str());
        else {
            usage();
            return 2;
        }
    }
    if (o.profile.empty()) {
        usage();
        return 2;
    }
    try {
        harden_process();
        signal(SIGPIPE, SIG_IGN);
        struct sigaction sa = {};
        sa.sa_handler = on_sigint;  // Ctrl+C stops an import; /quit ends the program
        sigaction(SIGINT, &sa, nullptr);
        App app(o);
        while (app.session()) {}
    } catch (const std::exception& e) {
        fprintf(stderr, "Error: %s\n", e.what());
        return 1;
    }
    return 0;
}
