#include "server.h"

#include "payload.h"
#include "proto.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <set>

namespace dcy {

static constexpr int DELIVER_WINDOW = 32;        // messages sent and not yet acknowledged
static constexpr uint64_t HELLO_TIMEOUT_MS = 30000;
static constexpr uint64_t IDLE_TIMEOUT_MS = 120000;
static constexpr double SEND_BURST = 60, SEND_PER_SEC = 5;
static constexpr size_t MAX_OUT = 8u << 20;

struct RelayServer::Conn {
    Conn(int fd, SSL_CTX* ctx) : ws(fd, ctx, WsConn::Server, MAX_FRAME) {}
    WsConn ws;
    bool authed = false, registered = false, has_challenge = false, closing = false;
    Id16 account{};
    uint8_t challenge[32];
    uint64_t since = now_ms();
    double tokens = SEND_BURST;
    uint64_t refill = now_ms();
    int inflight = 0;
    int64_t last_id = 0;
};

static uint64_t today() { return now_ms() / 86400000ull; }

static void token_hash(const uint8_t* token, uint8_t* out) {
    crypto_generichash(out, 32, token, 32, nullptr, 0);
}

RelayServer::RelayServer(const ServerConfig& cfg) : cfg_(cfg), db_(cfg.db_path, nullptr) {
    // The server stores: account IDs with a hash of the account token, the
    // pending address tags, and queued ciphertext with an expiry day.
    // It stores no sender, no IP address and no arrival time.
    db_.exec("CREATE TABLE IF NOT EXISTS accounts(id BLOB PRIMARY KEY, token_hash BLOB NOT NULL) WITHOUT ROWID;"
             "CREATE TABLE IF NOT EXISTS tags(account BLOB NOT NULL, tag BLOB NOT NULL, PRIMARY KEY(account, tag))"
             "  WITHOUT ROWID;"
             "CREATE TABLE IF NOT EXISTS queue(id INTEGER PRIMARY KEY AUTOINCREMENT, account BLOB NOT NULL,"
             "  tag BLOB NOT NULL, body BLOB NOT NULL, expire_day INTEGER NOT NULL, UNIQUE(account, tag));");
    ctx_ = make_server_ctx(cfg.cert, cfg.key);

    listen_fd_ = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg.port);
    if (inet_pton(AF_INET, cfg.bind.c_str(), &addr.sin_addr) != 1) throw Error("bad bind address");
    if (bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) != 0 || listen(listen_fd_, 128) != 0)
        throw Error("cannot listen on port " + std::to_string(cfg.port));
    socklen_t len = sizeof addr;
    getsockname(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), &len);
    port_ = ntohs(addr.sin_port);
    wake_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
}

RelayServer::~RelayServer() {
    conns_.clear();
    if (listen_fd_ >= 0) close(listen_fd_);
    if (wake_fd_ >= 0) close(wake_fd_);
    if (ctx_) free_tls_ctx(ctx_);
}

void RelayServer::stop() {
    stop_ = true;
    uint64_t one = 1;
    if (write(wake_fd_, &one, 8) < 0) {}
}

void RelayServer::expire(uint64_t day) {
    db_.q("DELETE FROM queue WHERE expire_day <= ?").bind(day).run();
}

void RelayServer::accept_one() {
    // The peer address is not requested: the server has no use for it.
    int fd = accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) return;
    if (conns_.size() >= cfg_.max_conns) {
        close(fd);
        return;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    try {
        conns_[fd] = std::make_unique<Conn>(fd, ctx_);
    } catch (const Error&) {
    }
}

void RelayServer::reply(Conn& c, uint8_t opcode, const uint8_t* body, size_t n) {
    Bytes f(1 + n);
    f[0] = opcode;
    if (n) memcpy(f.data() + 1, body, n);
    c.ws.send(f);
}

void RelayServer::error(Conn& c, uint8_t code) {
    reply(c, op::ERROR, &code, 1);
    c.closing = true;
}

void RelayServer::pump_queue(Conn& c) {
    if (!c.authed || c.inflight >= DELIVER_WINDOW || c.ws.pending_out() > MAX_OUT) return;
    auto st = db_.q("SELECT id, body FROM queue WHERE account = ? AND id > ? ORDER BY id LIMIT ?");
    st.bind(c.account).bind(c.last_id).bind(DELIVER_WINDOW - c.inflight);
    while (st.step()) {
        c.last_id = st.i64(0);
        Bytes body = st.blob(1);
        if (body.size() != DELIVERY_SIZE) continue;
        reply(c, op::DELIVER, body.data(), body.size());
        c.inflight++;
    }
}

// Returns false if the frame is not valid: the connection is then closed.
bool RelayServer::handle(Conn& c, const Bytes& m) {
    if (m.empty()) return false;
    const uint8_t* b = m.data() + 1;
    size_t n = m.size() - 1;
    switch (m[0]) {
    case op::REG_BEGIN: {
        if (n != 16 || c.authed || c.registered) return false;
        randombytes_buf(c.challenge, 32);
        c.has_challenge = true;
        uint8_t out[33];
        memcpy(out, c.challenge, 32);
        out[32] = uint8_t(cfg_.pow_bits);
        reply(c, op::CHALLENGE, out, sizeof out);
        return true;
    }
    case op::REGISTER: {
        if (n != 16 + 32 + 8 || !c.has_challenge) return false;
        c.has_challenge = false;  // one attempt for each challenge
        if (!pow_ok(c.challenge, b, b + 48, cfg_.pow_bits)) {
            error(c, ERR_POW);
            return true;
        }
        uint8_t h[32];
        token_hash(b + 16, h);
        db_.q("INSERT OR IGNORE INTO accounts VALUES(?, ?)").bind(b, 16).bind(h, 32).run();
        if (db_.changes() == 0) {
            error(c, ERR_EXISTS);
            return true;
        }
        c.registered = true;
        reply(c, op::REGISTERED);
        return true;
    }
    case op::LOGIN: {
        if (n != 16 + 32 || c.authed) return false;
        uint8_t h[32];
        token_hash(b + 16, h);
        Bytes want;
        {
            auto st = db_.q("SELECT token_hash FROM accounts WHERE id = ?");
            st.bind(b, 16);
            if (st.step()) want = st.blob(0);
        }
        if (want.size() != 32 || sodium_memcmp(want.data(), h, 32) != 0) {
            error(c, ERR_AUTH);
            return true;
        }
        memcpy(c.account.data(), b, 16);
        // One connection for each account: a new login replaces the old one.
        auto it = online_.find(c.account);
        if (it != online_.end()) {
            it->second->authed = false;
            it->second->closing = true;
        }
        online_[c.account] = &c;
        c.authed = true;
        reply(c, op::LOGIN_OK);
        pump_queue(c);
        return true;
    }
    case op::SYNC_TAGS:
    case op::ADD_TAGS:
    case op::DEL_TAGS: {
        if (!c.authed || n % 16 != 0 || n / 16 > MAX_TAGS_PER_ACCOUNT) return false;
        Txn t(db_);
        if (m[0] == op::SYNC_TAGS) db_.q("DELETE FROM tags WHERE account = ?").bind(c.account).run();
        if (m[0] == op::DEL_TAGS) {
            for (size_t i = 0; i < n; i += 16)
                db_.q("DELETE FROM tags WHERE account = ? AND tag = ?").bind(c.account).bind(b + i, 16).run();
        } else {
            size_t have = 0;
            {
                auto st = db_.q("SELECT count(*) FROM tags WHERE account = ?");
                st.bind(c.account);
                st.step();
                have = size_t(st.i64(0));
            }
            // A tag whose message is in the queue is used: do not accept it
            // again, or the queued message could be replayed.
            for (size_t i = 0; i < n && have < MAX_TAGS_PER_ACCOUNT; i += 16) {
                db_.q("INSERT OR IGNORE INTO tags SELECT ?1, ?2 WHERE NOT EXISTS "
                      "(SELECT 1 FROM queue WHERE account = ?1 AND tag = ?2)")
                    .bind(c.account).bind(b + i, 16).run();
                have += size_t(db_.changes());
            }
        }
        t.commit();
        return true;
    }
    case op::SEND: {
        if (n != 8 + ENVELOPE_SIZE) return false;
        uint8_t res[9];
        memcpy(res, b, 8);
        uint64_t now = now_ms();
        c.tokens = std::min(SEND_BURST, c.tokens + double(now - c.refill) / 1000.0 * SEND_PER_SEC);
        c.refill = now;
        if (c.tokens < 1) {
            res[8] = SEND_RATE_LIMIT;
            reply(c, op::SEND_RESULT, res, 9);
            return true;
        }
        c.tokens -= 1;
        const uint8_t* recipient = b + 8;
        const uint8_t* tag = recipient + 16;
        Txn t(db_);
        // Deliver only if the address tag is in the recipient's pending set,
        // then delete the tag: a replay fails (Section 7.4). If the queue is
        // full, keep the tag, so that the sender can retry the same
        // ciphertext when the recipient has fetched its queue.
        bool pending;
        {
            auto st = db_.q("SELECT 1 FROM tags WHERE account = ? AND tag = ?");
            st.bind(recipient, 16).bind(tag, 16);
            pending = st.step();
        }
        if (!pending) {
            res[8] = SEND_NO_TAG;
        } else {
            auto cnt = db_.q("SELECT count(*) FROM queue WHERE account = ?");
            cnt.bind(recipient, 16);
            cnt.step();
            if (uint64_t(cnt.i64(0)) >= cfg_.max_queue) {
                res[8] = SEND_QUEUE_FULL;
            } else {
                db_.q("DELETE FROM tags WHERE account = ? AND tag = ?").bind(recipient, 16).bind(tag, 16).run();
                db_.q("INSERT OR IGNORE INTO queue(account, tag, body, expire_day) VALUES(?, ?, ?, ?)")
                    .bind(recipient, 16).bind(tag, 16).bind(tag, DELIVERY_SIZE).bind(today() + cfg_.queue_days).run();
                res[8] = SEND_OK;
            }
        }
        t.commit();
        reply(c, op::SEND_RESULT, res, 9);
        if (res[8] == SEND_OK) {
            Id16 rid;
            memcpy(rid.data(), recipient, 16);
            auto it = online_.find(rid);
            if (it != online_.end()) pump_queue(*it->second);
        }
        return true;
    }
    case op::ACK:
    case op::DEFER: {
        if (!c.authed || n != 16) return false;
        if (m[0] == op::ACK) {
            db_.q("DELETE FROM queue WHERE account = ? AND tag = ?").bind(c.account).bind(b, 16).run();
            if (db_.changes() > 0 && c.inflight > 0) c.inflight--;
        } else if (c.inflight > 0) {
            c.inflight--;
        }
        pump_queue(c);
        return true;
    }
    case op::DELETE_ACCOUNT: {
        if (!c.authed || n != 0) return false;
        Txn t(db_);
        db_.q("DELETE FROM queue WHERE account = ?").bind(c.account).run();
        db_.q("DELETE FROM tags WHERE account = ?").bind(c.account).run();
        db_.q("DELETE FROM accounts WHERE id = ?").bind(c.account).run();
        t.commit();
        c.closing = true;
        return true;
    }
    default:
        return false;
    }
}

void RelayServer::run() {
    uint64_t last_expire = 0;
    std::vector<struct pollfd> pfds;
    while (!stop_) {
        pfds.clear();
        pfds.push_back({listen_fd_, POLLIN, 0});
        pfds.push_back({wake_fd_, POLLIN, 0});
        for (auto& [fd, c] : conns_) pfds.push_back({fd, c->ws.poll_events(), 0});
        poll(pfds.data(), nfds_t(pfds.size()), 1000);
        if (stop_) break;
        uint64_t now = now_ms();

        // Reads, handles every received frame, and writes. A write pass can
        // also read, so handle again until no frame is left: a frame must
        // never stay in the inbox with no socket event to wake the loop.
        auto service = [&](Conn& c) -> bool {
            bool alive = c.ws.pump();
            try {
                for (;;) {
                    while (alive && !c.closing && !c.ws.inbox.empty()) {
                        Bytes m = std::move(c.ws.inbox.front());
                        c.ws.inbox.pop_front();
                        if (!handle(c, m)) error(c, ERR_PROTOCOL);
                    }
                    if (!alive || c.ws.pending_out() == 0) break;
                    alive = c.ws.pump();
                    if (c.closing || c.ws.inbox.empty()) break;
                }
            } catch (const Error&) {
                alive = false;  // database error: drop the connection, keep the server
            }
            return alive;
        };
        // A connection must log in quickly, and must not be silent.
        // (Additions, not subtractions: last_rx can be later than `now`.)
        auto expired = [&](Conn& c) {
            return (c.closing && c.ws.pending_out() == 0) || (!c.authed && c.since + HELLO_TIMEOUT_MS < now) ||
                   c.ws.last_rx + IDLE_TIMEOUT_MS < now || c.ws.pending_out() > 2 * MAX_OUT;
        };
        std::set<int> dead;
        for (size_t i = 2; i < pfds.size(); i++) {
            auto it = conns_.find(pfds[i].fd);
            if (it == conns_.end()) continue;
            Conn& c = *it->second;
            if ((pfds[i].revents && !service(c)) || expired(c)) dead.insert(pfds[i].fd);
        }
        // Connections that got data from another connection's SEND.
        for (auto& [fd, c] : conns_)
            if (!dead.count(fd) && c->ws.pending_out() > 0 && (!service(*c) || expired(*c))) dead.insert(fd);
        for (int fd : dead) {
            auto it = conns_.find(fd);
            if (it == conns_.end()) continue;
            auto on = online_.find(it->second->account);
            if (on != online_.end() && on->second == it->second.get()) online_.erase(on);
            conns_.erase(it);
        }
        if (pfds[0].revents & POLLIN) accept_one();
        if (last_expire + 3600000 < now) {
            last_expire = now;
            try {
                expire(today());
            } catch (const Error&) {
            }
        }
    }
}

}  // namespace dcy
