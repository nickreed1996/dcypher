// Tests with the real relay server and the real client transport on
// 127.0.0.1 (TLS 1.3, WebSocket).
#include "helpers.h"
#include "proto.h"
#include "relay_client.h"
#include "server.h"
#include "ws.h"

#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <thread>

using namespace t;

namespace {

struct NetServer {
    std::string dir = temp_dir();
    ServerConfig cfg;
    std::unique_ptr<RelayServer> srv;
    std::thread th;
    std::string pin;
    explicit NetServer(unsigned pow_bits = 8) {
        cfg.cert = dir + "/cert.pem";
        cfg.key = dir + "/key.pem";
        cfg.db_path = dir + "/server.db";
        cfg.bind = "127.0.0.1";
        cfg.port = 0;
        cfg.pow_bits = pow_bits;
        make_self_signed(cfg.cert, cfg.key, "localhost");
        pin = cert_file_pin(cfg.cert);
        start();
    }
    void start() {
        srv = std::make_unique<RelayServer>(cfg);
        cfg.port = srv->port();  // the same port after a restart
        th = std::thread([this] { srv->run(); });
    }
    void stop() {
        if (!srv) return;
        srv->stop();
        th.join();
        srv.reset();
    }
    ~NetServer() { stop(); }
};

// A client: Messenger + RelayClient, with the lock that an application uses.
struct NetPeer {
    std::string dir = temp_dir();
    std::unique_ptr<Sealer> sealer = test_sealer(dir);
    std::mutex mu;
    std::unique_ptr<Messenger> m;
    std::unique_ptr<RelayClient> net;
    std::vector<std::string> errors;
    NetServer& server;

    explicit NetPeer(NetServer& s, const std::string& pin_override = "") : server(s) {
        m = std::make_unique<Messenger>(dir, *sealer, nullptr, false);
        RelayClient::Config c;
        c.host = "127.0.0.1";
        c.port = s.cfg.port;
        c.pin = pin_override.empty() ? s.pin : pin_override;
        c.account = m->account_id();
        c.token = m->auth_token();
        c.registered = m->registered();
        net = std::make_unique<RelayClient>(c);
        auto locked = [this](const std::function<void()>& f) {
            std::lock_guard<std::mutex> l(mu);
            f();
        };
        net->on_registered = [=] { locked([&] { m->set_registered(); }); };
        net->on_connected = [=] { locked([&] { m->on_connected(); }); };
        net->on_disconnected = [=] { locked([&] { m->on_disconnected(); }); };
        net->on_delivery = [=](const uint8_t* d) { locked([&] { m->on_delivery(d); }); };
        net->on_send_result = [=](uint64_t r, int st) { locked([&] { m->on_send_result(r, st); }); };
        net->on_error = [=](const std::string& e) { locked([&] { errors.push_back(e); }); };
        m->set_transport(net.get());
        net->start();
    }
    ~NetPeer() { net->stop(); }

    template <class F>
    auto with(F f) {
        std::lock_guard<std::mutex> l(mu);
        return f(*m);
    }
    bool wait(const std::function<bool(Messenger&)>& pred, int timeout_ms = 15000) {
        for (int waited = 0; waited < timeout_ms; waited += 20) {
            {
                std::lock_guard<std::mutex> l(mu);
                if (pred(*m)) return true;
            }
            usleep(20000);
        }
        return false;
    }
    bool wait_online() {
        return wait([this](Messenger&) { return net->connected(); });
    }
    Id16 import(const std::string& media, const std::string& name) {
        with([&](Messenger& mm) { return mm.check_import(media, false); });
        {
            Media md(media);
            PadStore::import(md, m->vault(), nullptr);
        }
        return with([&](Messenger& mm) {
            mm.add_media_path(media);
            return mm.finish_import(media, name, false);
        });
    }
};

bool got(Messenger& m, const Id16& c, const std::string& body) {
    for (auto& x : m.messages(c))
        if (!x.outgoing && x.body == body) return true;
    return false;
}

// A raw protocol client for hostile tests.
struct Raw {
    SSL_CTX* ctx;
    std::unique_ptr<WsConn> ws;
    Raw(NetServer& s, SSL_CTX* use_ctx = nullptr) : ctx(use_ctx ? use_ctx : make_client_ctx()) {
        int fd = tcp_connect("127.0.0.1", s.cfg.port, "", 0, 5);
        ws = std::make_unique<WsConn>(fd, ctx, WsConn::Client, MAX_FRAME, "localhost", s.pin);
    }
    ~Raw() {
        ws.reset();
        free_tls_ctx(ctx);
    }
    bool step(int ms) {
        struct pollfd p = {ws->fd(), ws->poll_events(), 0};
        poll(&p, 1, ms);
        return ws->pump();
    }
    bool open(int timeout_ms = 5000) {
        for (int t = 0; t < timeout_ms && !ws->is_open(); t += 10)
            if (!step(10)) return false;
        return ws->is_open();
    }
    void send(const Bytes& b) {
        ws->send(b);
        step(0);
    }
    // The next message, or an empty vector if the connection closed or the time ran out.
    Bytes recv(int timeout_ms = 5000) {
        for (int t = 0; t < timeout_ms; t += 10) {
            if (!ws->inbox.empty()) {
                Bytes m = ws->inbox.front();
                ws->inbox.pop_front();
                return m;
            }
            if (!step(10)) break;
        }
        if (!ws->inbox.empty()) {
            Bytes m = ws->inbox.front();
            ws->inbox.pop_front();
            return m;
        }
        return {};
    }
    bool closed(int timeout_ms = 5000) {
        for (int t = 0; t < timeout_ms; t += 10)
            if (!step(10)) return true;
        return false;
    }
    // Registers and logs in a new account. Returns the account ID.
    Id16 login_new(unsigned bits, uint8_t* token_out = nullptr) {
        Id16 id = random_id();
        uint8_t token[32];
        randombytes_buf(token, 32);
        if (token_out) memcpy(token_out, token, 32);
        Bytes f = {op::REG_BEGIN};
        f.insert(f.end(), id.begin(), id.end());
        send(f);
        Bytes ch = recv();
        CHECK(ch.size() == 34 && ch[0] == op::CHALLENGE && ch[33] == bits);
        Bytes reg(1 + 16 + 32 + 8);
        reg[0] = op::REGISTER;
        memcpy(reg.data() + 1, id.data(), 16);
        memcpy(reg.data() + 17, token, 32);
        pow_solve(ch.data() + 1, id.data(), bits, reg.data() + 49);
        send(reg);
        CHECK(recv() == Bytes{op::REGISTERED});
        Bytes login(1 + 48);
        login[0] = op::LOGIN;
        memcpy(login.data() + 1, id.data(), 16);
        memcpy(login.data() + 17, token, 32);
        send(login);
        CHECK(recv() == Bytes{op::LOGIN_OK});
        return id;
    }
};

Bytes send_frame(uint64_t req, const Id16& rcpt, const Id16& tag) {
    Bytes f(1 + 8 + ENVELOPE_SIZE);
    f[0] = op::SEND;
    put_le64(f.data() + 1, req);
    memcpy(f.data() + 9, rcpt.data(), 16);
    memcpy(f.data() + 25, tag.data(), 16);
    randombytes_buf(f.data() + 41, MSG_SIZE + 16);
    return f;
}

Bytes tags_frame(uint8_t opcode, const std::vector<Id16>& tags) {
    Bytes f = {opcode};
    for (auto& tg : tags) f.insert(f.end(), tg.begin(), tg.end());
    return f;
}

}  // namespace

TEST(net_end_to_end) {
    NetServer server;
    NetPeer a(server), b(server);
    CHECK(a.wait_online() && b.wait_online());  // registered (proof of work) and logged in
    CHECK(a.with([](Messenger& m) { return m.registered(); }));
    std::string ma = a.dir + "/m.img", mb = b.dir + "/m.img";
    make_pad(a.m->account_id(), b.m->account_id(), 2, ma, mb);
    Id16 ca = a.import(ma, "Bob"), cb = b.import(mb, "Alice");

    Id16 id = a.with([&](Messenger& m) { return m.send_text(ca, "over TLS 1.3"); });
    CHECK(b.wait([&](Messenger& m) { return got(m, cb, "over TLS 1.3"); }));
    CHECK(a.wait([&](Messenger& m) {
        for (auto& x : m.messages(ca))
            if (x.id == id) return x.status == MsgStatus::Delivered;
        return false;
    }));
    b.with([&](Messenger& m) { return m.send_text(cb, "and back"); });
    CHECK(a.wait([&](Messenger& m) { return got(m, ca, "and back"); }));

    // The recipient is offline: the server queues the message.
    b.net->stop();
    for (int i = 0; i < 5; i++) a.with([&](Messenger& m) { return m.send_text(ca, "queued " + std::to_string(i)); });
    CHECK(a.wait([&](Messenger& m) {
        int sent = 0;
        for (auto& x : m.messages(ca)) sent += x.outgoing && x.status == MsgStatus::Sent;
        return sent == 5;
    }));
    // The queue survives a restart of the server.
    server.stop();
    server.start();
    b.net->start();
    for (int i = 0; i < 5; i++) CHECK(b.wait([&](Messenger& m) { return got(m, cb, "queued " + std::to_string(i)); }));
    CHECK(a.wait_online());

    // After delivery the server holds no message.
    CHECK(a.wait([&](Messenger& m) {
        for (auto& x : m.messages(ca))
            if (x.outgoing && x.status != MsgStatus::Delivered) return false;
        return true;
    }));
    usleep(300000);
    a.net->stop();
    b.net->stop();
    server.stop();
    Db db(server.cfg.db_path, nullptr);
    auto q = db.q("SELECT count(*) FROM queue");
    q.step();
    CHECK(q.i64(0) == 0);
    // The server stored 64 pending tags for each account, and nothing that
    // names a sender, an address or a time of arrival.
    auto tg = db.q("SELECT count(*) FROM tags");
    tg.step();
    CHECK(tg.i64(0) == 2 * RECV_WINDOW);
    std::set<std::string> cols;
    for (const char* table : {"accounts", "tags", "queue"}) {
        auto st = db.q((std::string("SELECT name FROM pragma_table_info('") + table + "')").c_str());
        while (st.step()) cols.insert(std::string(table) + "." + st.text(0));
    }
    CHECK(cols == (std::set<std::string>{"accounts.id", "accounts.token_hash", "tags.account", "tags.tag", "queue.id",
                                         "queue.account", "queue.tag", "queue.body", "queue.expire_day"}));
    // The account token is stored as a hash.
    Bytes token = a.m->auth_token();
    auto acc = db.q("SELECT token_hash FROM accounts WHERE id = ?");
    acc.bind(a.m->account_id());
    CHECK(acc.step());
    CHECK(acc.blob(0) != token);
}

TEST(net_wrong_pin_is_refused) {
    NetServer server;
    std::string wrong(64, 'a');
    NetPeer a(server, wrong);
    CHECK(a.wait([&](Messenger&) { return !a.errors.empty(); }));
    CHECK(a.with([&](Messenger&) { return a.errors[0]; }).find("pin") != std::string::npos);
    CHECK(!a.net->connected());
    CHECK(!a.with([](Messenger& m) { return m.registered(); }));  // nothing was sent to the wrong server
    CHECK_THROWS(RelayClient(RelayClient::Config{}));              // a client with no pin is not possible
}

TEST(net_tls_1_3_only) {
    NetServer server;
    SSL_CTX* old = make_client_ctx();
    SSL_CTX_set_min_proto_version(old, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(old, TLS1_2_VERSION);
    Raw r(server, old);
    CHECK(!r.open());
    // Plain text is refused too.
    int fd = tcp_connect("127.0.0.1", server.cfg.port, "", 0, 5);
    const char* req = "GET /v1 HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n";
    CHECK(send(fd, req, strlen(req), MSG_NOSIGNAL) > 0);
    char buf[64];
    struct pollfd p = {fd, POLLIN, 0};
    poll(&p, 1, 5000);
    CHECK(recv(fd, buf, sizeof buf, 0) <= 0 || memcmp(buf, "HTTP", 4) != 0);
    close(fd);
    Raw ok(server);
    CHECK(ok.open());  // the server still works
}

TEST(net_server_rules) {
    NetServer server(10);
    Raw a(server), b(server);
    CHECK(a.open() && b.open());

    // No login: tag and queue operations are refused.
    {
        Raw anon(server);
        CHECK(anon.open());
        anon.send(tags_frame(op::SYNC_TAGS, {random_id()}));
        Bytes e = anon.recv();
        CHECK(e.size() == 2 && e[0] == op::ERROR && e[1] == ERR_PROTOCOL);
        CHECK(anon.closed());
    }
    uint8_t token_a[32];
    Id16 ida = a.login_new(10, token_a);
    Id16 idb = b.login_new(10);

    // A wrong account token is refused.
    {
        Raw thief(server);
        CHECK(thief.open());
        Bytes login(49, 0);
        login[0] = op::LOGIN;
        memcpy(login.data() + 1, ida.data(), 16);
        thief.send(login);
        Bytes e = thief.recv();
        CHECK(e.size() == 2 && e[0] == op::ERROR && e[1] == ERR_AUTH);
    }
    // An account ID cannot be registered two times, and the proof of work is checked.
    {
        Raw dup(server);
        CHECK(dup.open());
        Bytes f = {op::REG_BEGIN};
        f.insert(f.end(), ida.begin(), ida.end());
        dup.send(f);
        Bytes ch = dup.recv();
        Bytes reg(57, 0);
        reg[0] = op::REGISTER;
        memcpy(reg.data() + 1, ida.data(), 16);
        pow_solve(ch.data() + 1, ida.data(), 10, reg.data() + 49);
        dup.send(reg);
        Bytes e = dup.recv();
        CHECK(e.size() == 2 && e[1] == ERR_EXISTS);

        Raw lazy(server);
        CHECK(lazy.open());
        Id16 idn = random_id();
        f = {op::REG_BEGIN};
        f.insert(f.end(), idn.begin(), idn.end());
        lazy.send(f);
        ch = lazy.recv();
        memcpy(reg.data() + 1, idn.data(), 16);
        uint8_t nonce[8];
        for (uint64_t n = 0;; n++) {  // a nonce that does not solve the challenge
            put_le64(nonce, n);
            if (!pow_ok(ch.data() + 1, idn.data(), nonce, 10)) break;
        }
        memcpy(reg.data() + 49, nonce, 8);
        lazy.send(reg);
        e = lazy.recv();
        CHECK(e.size() == 2 && e[1] == ERR_POW);
    }

    // Spam control: the server accepts a message only for a pending tag.
    Id16 tag1 = random_id(), tag2 = random_id();
    a.send(send_frame(1, idb, tag1));
    Bytes r = a.recv();
    CHECK(r.size() == 10 && r[0] == op::SEND_RESULT && get_le64(r.data() + 1) == 1 && r[9] == SEND_NO_TAG);
    a.send(send_frame(2, random_id(), tag1));  // unknown recipient: the same answer
    r = a.recv();
    CHECK(r[9] == SEND_NO_TAG);

    b.send(tags_frame(op::SYNC_TAGS, {tag1, tag2}));
    usleep(100000);
    Bytes msg = send_frame(3, idb, tag1);
    a.send(msg);
    r = a.recv();
    CHECK(r[9] == SEND_OK);
    Bytes d = b.recv();
    CHECK(d.size() == 1 + DELIVERY_SIZE && d[0] == op::DELIVER);
    CHECK(memcmp(d.data() + 1, msg.data() + 25, DELIVERY_SIZE) == 0);  // no sender, no other data

    // Replay: the tag was deleted.
    a.send(msg);
    r = a.recv();
    CHECK(r[9] == SEND_NO_TAG);
    // The recipient cannot put a tag back while its message is in the queue.
    b.send(tags_frame(op::ADD_TAGS, {tag1}));
    usleep(100000);
    a.send(msg);
    r = a.recv();
    CHECK(r[9] == SEND_NO_TAG);
    // After the ack, the message is deleted from the server.
    b.send(tags_frame(op::ACK, {tag1}));
    // A sender does not need a login (sealed sender).
    Raw anon(server);
    CHECK(anon.open());
    anon.send(send_frame(9, idb, tag2));
    r = anon.recv();
    CHECK(r.size() == 10 && r[9] == SEND_OK);
    d = b.recv();
    CHECK(d.size() == 1 + DELIVERY_SIZE);

    // Rate limit for senders.
    int limited = 0;
    for (uint64_t i = 0; i < 100; i++) a.send(send_frame(100 + i, idb, random_id()));
    for (int i = 0; i < 100; i++) {
        r = a.recv();
        CHECK(r.size() == 10);
        limited += r[9] == SEND_RATE_LIMIT;
    }
    CHECK(limited >= 30);

    // DELETE_ACCOUNT removes the account data.
    b.send(Bytes{op::DELETE_ACCOUNT});
    CHECK(b.closed());
    server.stop();
    Db db(server.cfg.db_path, nullptr);
    auto st = db.q("SELECT (SELECT count(*) FROM accounts WHERE id = ?1) + (SELECT count(*) FROM tags WHERE account = ?1)"
                   " + (SELECT count(*) FROM queue WHERE account = ?1)");
    st.bind(idb);
    st.step();
    CHECK(st.i64(0) == 0);
}

// A full queue must not use up the address tag: the sender retries the same
// ciphertext and it is delivered when the recipient has fetched its queue.
TEST(net_full_queue_keeps_the_tag) {
    NetServer server;
    server.stop();
    server.cfg.max_queue = 1;
    server.start();
    Raw a(server);
    Id16 idb, tag1 = random_id(), tag2 = random_id();
    uint8_t token_b[32];
    {
        Raw b(server);
        CHECK(a.open() && b.open());
        idb = b.login_new(8, token_b);
        b.send(tags_frame(op::SYNC_TAGS, {tag1, tag2}));
        usleep(100000);
    }  // b is offline
    usleep(100000);
    a.send(send_frame(1, idb, tag1));
    Bytes r = a.recv();
    CHECK(r.size() == 10 && r[9] == SEND_OK);
    Bytes msg2 = send_frame(2, idb, tag2);
    a.send(msg2);
    r = a.recv();
    CHECK(r.size() == 10 && r[9] == SEND_QUEUE_FULL);
    a.send(msg2);  // the retry finds the tag again
    r = a.recv();
    CHECK(r.size() == 10 && r[9] == SEND_QUEUE_FULL);

    Raw b(server);
    CHECK(b.open());
    Bytes login(1 + 48);
    login[0] = op::LOGIN;
    memcpy(login.data() + 1, idb.data(), 16);
    memcpy(login.data() + 17, token_b, 32);
    b.send(login);
    CHECK(b.recv() == Bytes{op::LOGIN_OK});
    Bytes d = b.recv();
    CHECK(d.size() == 1 + DELIVERY_SIZE && d[0] == op::DELIVER && memcmp(d.data() + 1, tag1.data(), 16) == 0);
    b.send(tags_frame(op::ACK, {tag1}));
    usleep(100000);

    a.send(msg2);
    r = a.recv();
    CHECK(r.size() == 10 && r[9] == SEND_OK);
    d = b.recv();
    CHECK(d.size() == 1 + DELIVERY_SIZE && memcmp(d.data() + 1, msg2.data() + 25, DELIVERY_SIZE) == 0);
}

TEST(net_queue_expires_after_30_days) {
    NetServer server;
    Id16 idb, tag = random_id();
    {
        Raw a(server), b(server);
        CHECK(a.open() && b.open());
        idb = b.login_new(8);
        b.send(tags_frame(op::SYNC_TAGS, {tag}));
        usleep(100000);
        b.ws.reset();  // offline
        usleep(100000);
        a.send(send_frame(1, idb, tag));
        Bytes r = a.recv();
        CHECK(r.size() == 10 && r[9] == SEND_OK);
    }
    server.stop();
    server.cfg.port = 0;
    RelayServer srv(server.cfg);
    uint64_t today = now_ms() / 86400000ull;
    auto count = [&] {
        auto st = srv.db().q("SELECT count(*) FROM queue");
        st.step();
        return st.i64(0);
    };
    srv.expire(today + 29);
    CHECK(count() == 1);
    srv.expire(today + 30);
    CHECK(count() == 0);
}

TEST(net_server_survives_garbage) {
    NetServer server;
    // Random bytes with no TLS.
    for (int i = 0; i < 20; i++) {
        int fd = tcp_connect("127.0.0.1", server.cfg.port, "", 0, 5);
        uint8_t junk[512];
        randombytes_buf(junk, sizeof junk);
        if (send(fd, junk, 1 + randombytes_uniform(sizeof junk), MSG_NOSIGNAL) < 0) {}
        close(fd);
    }
    // Random protocol frames, before and after a login.
    for (int round = 0; round < 60; round++) {
        Raw r(server);
        CHECK(r.open());
        if (round % 2) r.login_new(8);
        for (int k = 0; k < 20; k++) {
            Bytes f(1 + randombytes_uniform(round % 3 ? 80 : 5000));
            randombytes_buf(f.data(), f.size());
            if (k % 2) f[0] = uint8_t(1 + randombytes_uniform(10));  // a valid opcode with a random body
            r.send(f);
            if (!r.step(1)) break;
        }
    }
    // A frame that is larger than the limit.
    {
        Raw r(server);
        CHECK(r.open());
        Bytes big(MAX_FRAME + 100, 4);
        r.send(big);
        CHECK(r.closed(10000));
    }
    Raw ok(server);
    CHECK(ok.open());
    ok.login_new(8);  // the server still works
}
