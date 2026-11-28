// Relay server (spec Section 7). It queues ciphertext and checks address
// tags. It has no keys and no pads. It does not store the sender of a
// message, does not log, and never reads or records IP addresses.
#pragma once
#include "db.h"
#include "ws.h"

#include <atomic>
#include <map>
#include <memory>

namespace dcy {

struct ServerConfig {
    std::string bind = "0.0.0.0";
    uint16_t port = 8443;       // 0 = any free port (tests)
    std::string cert, key;      // PEM files
    std::string db_path;
    unsigned pow_bits = 18;     // cost of account creation
    unsigned max_conns = 4096;
    unsigned queue_days = 30;   // undelivered messages expire (Section 6.3)
    unsigned max_queue = 100000;  // queued messages per account
};

class RelayServer {
public:
    explicit RelayServer(const ServerConfig& cfg);
    ~RelayServer();
    uint16_t port() const { return port_; }
    void run();   // returns after stop()
    void stop();  // safe from another thread or a signal handler

    // Test access.
    Db& db() { return db_; }
    void expire(uint64_t today);

private:
    struct Conn;
    void accept_one();
    bool handle(Conn& c, const Bytes& m);
    void pump_queue(Conn& c);
    void reply(Conn& c, uint8_t opcode, const uint8_t* body = nullptr, size_t n = 0);
    void error(Conn& c, uint8_t code);

    ServerConfig cfg_;
    Db db_;
    SSL_CTX* ctx_ = nullptr;
    int listen_fd_ = -1, wake_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::map<int, std::unique_ptr<Conn>> conns_;
    std::map<Id16, Conn*> online_;
};

}  // namespace dcy
