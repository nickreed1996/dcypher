// A small WebSocket (RFC 6455) connection over TLS 1.3 for non-blocking
// sockets. There is no plain-text mode (spec Section 6.3). Binary messages
// only; fragmented messages are not accepted.
#pragma once
#include "util.h"

#include <deque>

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;

namespace dcy {

// TLS 1.3 only. The caller frees the context with free_tls_ctx.
SSL_CTX* make_server_ctx(const std::string& cert_path, const std::string& key_path);
SSL_CTX* make_client_ctx();
void free_tls_ctx(SSL_CTX* ctx);

// Hex SHA-256 of the certificate's SubjectPublicKeyInfo: the value that the
// client pins.
std::string cert_file_pin(const std::string& cert_path);
// Writes a new self-signed certificate (P-256) and key (mode 0600).
void make_self_signed(const std::string& cert_path, const std::string& key_path, const std::string& host);

// Connects (optionally through a SOCKS5 proxy, for example Tor) and returns a
// non-blocking socket. Throws Error.
int tcp_connect(const std::string& host, uint16_t port, const std::string& socks_host, uint16_t socks_port,
                int timeout_s);

class WsConn {
public:
    enum Role { Server, Client };

    // Takes the socket. For a client, `pin` is the hex SPKI pin of the server.
    WsConn(int fd, SSL_CTX* ctx, Role role, size_t max_msg, const std::string& host = "",
           const std::string& pin = "");
    ~WsConn();
    WsConn(const WsConn&) = delete;
    WsConn& operator=(const WsConn&) = delete;

    int fd() const { return fd_; }
    short poll_events() const;
    // Reads, writes and parses. Returns false when the connection is dead.
    // Received messages go to `inbox`.
    bool pump();
    bool is_open() const { return state_ == Open; }
    void send(const uint8_t* data, size_t n);
    void send(const Bytes& b) { send(b.data(), b.size()); }
    void ping();
    size_t pending_out() const { return out_.size() - out_off_; }
    const std::string& error() const { return err_; }

    std::deque<Bytes> inbox;
    uint64_t last_rx = 0;  // time (ms) of the last received bytes, including pings and pongs

private:
    enum State { TlsHandshake, Http, Open, Dead };
    bool fail(const char* why);
    bool check_pin();
    bool parse_http();
    bool parse_frames();
    void frame(uint8_t opcode, const uint8_t* data, size_t n);

    int fd_;
    SSL* ssl_ = nullptr;
    Role role_;
    size_t max_msg_;
    std::string host_, pin_, key_, err_;
    State state_ = TlsHandshake;
    bool want_write_ = false;
    Bytes in_, out_;
    size_t out_off_ = 0;
};

}  // namespace dcy
