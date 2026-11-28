// RelayClient: one WebSocket to the relay server, on its own thread
// (spec Section 6.3). It registers the account on first use, logs in, and
// connects again after a failure. It implements Transport for the Messenger.
//
// The callbacks run on the network thread. The Transport methods can be
// called from any thread and never block.
#pragma once
#include "messenger.h"

#include <atomic>
#include <deque>
#include <mutex>
#include <thread>

namespace dcy {

class RelayClient : public Transport {
public:
    struct Config {
        std::string host;
        uint16_t port = 443;
        std::string pin;          // hex SHA-256 of the server public key (required)
        std::string socks_host;   // optional SOCKS5 proxy (Tor)
        uint16_t socks_port = 0;
        Id16 account{};
        Bytes token;              // 32 bytes
        bool registered = false;
    };

    std::function<void()> on_registered;
    std::function<void()> on_connected;
    std::function<void()> on_disconnected;
    std::function<void(const uint8_t*)> on_delivery;     // DELIVERY_SIZE bytes
    std::function<void(uint64_t, int)> on_send_result;
    std::function<void(const std::string&)> on_error;

    explicit RelayClient(Config cfg);
    ~RelayClient() override;
    void start();
    void stop();
    void delete_account();  // asks the server to remove the account and all its data

    bool connected() override { return logged_in_; }
    void send_envelope(uint64_t request, const uint8_t* envelope) override;
    void sync_tags(const std::vector<Id16>& tags) override;
    void add_tags(const std::vector<Id16>& tags) override;
    void del_tags(const std::vector<Id16>& tags) override;
    void ack(const Id16& tag) override;
    void defer(const Id16& tag) override;

private:
    void run();
    void session();
    bool wait(int ms);  // false if stop was requested
    void post(Bytes frame);
    void tags_frame(uint8_t opcode, const std::vector<Id16>& tags);

    Config cfg_;
    std::thread thread_;
    std::atomic<bool> stop_{false}, logged_in_{false};
    int wake_fd_ = -1;
    std::mutex mu_;
    std::deque<Bytes> queue_;
};

}  // namespace dcy
