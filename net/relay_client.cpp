#include "relay_client.h"

#include "proto.h"
#include "ws.h"

#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

namespace dcy {

RelayClient::RelayClient(Config cfg) : cfg_(std::move(cfg)) {
    if (cfg_.pin.size() != 64) throw Error("the server key pin is necessary (64 hex characters)");
    if (cfg_.token.size() != 32) throw Error("bad account token");
    wake_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wake_fd_ < 0) throw Error("eventfd failed");
}

RelayClient::~RelayClient() {
    stop();
    close(wake_fd_);
}

void RelayClient::start() {
    if (thread_.joinable()) return;
    stop_ = false;
    thread_ = std::thread([this] { run(); });
}

void RelayClient::stop() {
    stop_ = true;
    uint64_t one = 1;
    if (write(wake_fd_, &one, 8) < 0) {}
    if (thread_.joinable()) thread_.join();
}

void RelayClient::post(Bytes frame) {
    if (!logged_in_) return;  // the Messenger sends its state again after each login
    {
        std::lock_guard<std::mutex> l(mu_);
        queue_.push_back(std::move(frame));
    }
    uint64_t one = 1;
    if (write(wake_fd_, &one, 8) < 0) {}
}

void RelayClient::send_envelope(uint64_t request, const uint8_t* env) {
    Bytes f(1 + 8 + ENVELOPE_SIZE);
    f[0] = op::SEND;
    put_le64(f.data() + 1, request);
    memcpy(f.data() + 9, env, ENVELOPE_SIZE);
    post(std::move(f));
}

void RelayClient::tags_frame(uint8_t opcode, const std::vector<Id16>& tags) {
    Bytes f(1 + 16 * tags.size());
    f[0] = opcode;
    for (size_t i = 0; i < tags.size(); i++) memcpy(f.data() + 1 + 16 * i, tags[i].data(), 16);
    post(std::move(f));
}

void RelayClient::sync_tags(const std::vector<Id16>& tags) { tags_frame(op::SYNC_TAGS, tags); }
void RelayClient::add_tags(const std::vector<Id16>& tags) { tags_frame(op::ADD_TAGS, tags); }
void RelayClient::del_tags(const std::vector<Id16>& tags) { tags_frame(op::DEL_TAGS, tags); }
void RelayClient::ack(const Id16& tag) { tags_frame(op::ACK, {tag}); }
void RelayClient::defer(const Id16& tag) { tags_frame(op::DEFER, {tag}); }
void RelayClient::delete_account() { post(Bytes{op::DELETE_ACCOUNT}); }

bool RelayClient::wait(int ms) {
    struct pollfd p = {wake_fd_, POLLIN, 0};
    poll(&p, 1, ms);
    return !stop_;
}

void RelayClient::run() {
    int backoff = 1000;
    while (!stop_) {
        uint64_t t0 = now_ms();
        try {
            session();
        } catch (const Error& e) {
            if (on_error) on_error(e.what());
        }
        if (logged_in_.exchange(false) && on_disconnected) on_disconnected();
        {
            std::lock_guard<std::mutex> l(mu_);
            queue_.clear();
        }
        // Wait before the next attempt; longer after repeated quick failures.
        backoff = now_ms() - t0 > 60000 ? 1000 : std::min(backoff * 2, 60000);
        if (!wait(backoff + int(randombytes_uniform(1000)))) break;
    }
}

void RelayClient::session() {
    SSL_CTX* ctx = make_client_ctx();
    struct CtxFree {
        SSL_CTX* c;
        ~CtxFree() { free_tls_ctx(c); }
    } ctx_free{ctx};
    int fd = tcp_connect(cfg_.host, cfg_.port, cfg_.socks_host, cfg_.socks_port, 20);
    WsConn ws(fd, ctx, WsConn::Client, MAX_FRAME, cfg_.host, cfg_.pin);

    auto login = [&] {
        Bytes f(1 + 16 + 32);
        f[0] = op::LOGIN;
        memcpy(f.data() + 1, cfg_.account.data(), 16);
        memcpy(f.data() + 17, cfg_.token.data(), 32);
        ws.send(f);
    };
    bool greeted = false;
    uint64_t last_ping = now_ms();

    while (!stop_) {
        struct pollfd p[2] = {{ws.fd(), ws.poll_events(), 0}, {wake_fd_, POLLIN, 0}};
        poll(p, 2, ws.inbox.empty() ? 1000 : 0);  // a write pass can leave frames in the inbox
        if (p[1].revents) {
            uint64_t v;
            if (read(wake_fd_, &v, 8) < 0) {}
        }
        bool alive = ws.pump();
        if (ws.is_open() && !greeted) {
            greeted = true;
            if (cfg_.registered) {
                login();
            } else {
                Bytes f(17);
                f[0] = op::REG_BEGIN;
                memcpy(f.data() + 1, cfg_.account.data(), 16);
                ws.send(f);
            }
        }
        while (!ws.inbox.empty()) {
            Bytes m = std::move(ws.inbox.front());
            ws.inbox.pop_front();
            if (m.empty()) continue;
            switch (m[0]) {
            case op::CHALLENGE: {
                if (m.size() != 34 || m[33] > 32) throw Error("server: bad challenge");
                Bytes f(1 + 16 + 32 + 8);
                f[0] = op::REGISTER;
                memcpy(f.data() + 1, cfg_.account.data(), 16);
                memcpy(f.data() + 17, cfg_.token.data(), 32);
                pow_solve(m.data() + 1, cfg_.account.data(), m[33], f.data() + 49);
                ws.send(f);
                break;
            }
            case op::REGISTERED:
                cfg_.registered = true;
                if (on_registered) on_registered();
                login();
                break;
            case op::LOGIN_OK:
                logged_in_ = true;
                if (on_connected) on_connected();
                break;
            case op::SEND_RESULT:
                if (m.size() == 10 && on_send_result) on_send_result(get_le64(m.data() + 1), m[9]);
                break;
            case op::DELIVER:
                if (m.size() == 1 + DELIVERY_SIZE && on_delivery) on_delivery(m.data() + 1);
                break;
            case op::ERROR: {
                uint8_t code = m.size() > 1 ? m[1] : 0;
                throw Error(code == ERR_AUTH     ? "server: login refused"
                            : code == ERR_EXISTS ? "server: the account ID is in use"
                            : code == ERR_POW    ? "server: proof of work refused"
                                                 : "server: protocol error");
            }
            default:
                break;
            }
        }
        if (!alive) throw Error(ws.error().empty() ? "connection lost" : ws.error());
        if (logged_in_) {
            std::deque<Bytes> q;
            {
                std::lock_guard<std::mutex> l(mu_);
                q.swap(queue_);
            }
            for (auto& f : q) ws.send(f);
        }
        uint64_t now = now_ms();
        if (last_ping + 30000 < now && ws.is_open()) {
            ws.ping();
            last_ping = now;
        }
        if (ws.last_rx + 100000 < now) throw Error("server does not answer");
        if (ws.pending_out() > 0) ws.pump();
    }
}

}  // namespace dcy
