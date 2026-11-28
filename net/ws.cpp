#include "ws.h"

#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>

namespace dcy {

// ---------------------------------------------------------------------------
// TLS contexts, pins, certificates
// ---------------------------------------------------------------------------

static SSL_CTX* base_ctx(const SSL_METHOD* m) {
    SSL_CTX* ctx = SSL_CTX_new(m);
    if (!ctx) throw Error("TLS: cannot make context");
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    return ctx;
}

SSL_CTX* make_server_ctx(const std::string& cert, const std::string& key) {
    SSL_CTX* ctx = base_ctx(TLS_server_method());
    if (SSL_CTX_use_certificate_chain_file(ctx, cert.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key.c_str(), SSL_FILETYPE_PEM) != 1 || SSL_CTX_check_private_key(ctx) != 1) {
        SSL_CTX_free(ctx);
        throw Error("TLS: cannot load the certificate or key");
    }
    return ctx;
}

SSL_CTX* make_client_ctx() {
    SSL_CTX* ctx = base_ctx(TLS_client_method());
    // The client does not use the CA system. It accepts one public key only:
    // the pinned key (checked in WsConn::check_pin before any data is sent).
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    return ctx;
}

void free_tls_ctx(SSL_CTX* ctx) { SSL_CTX_free(ctx); }

static std::string spki_pin(X509* cert) {
    unsigned char* der = nullptr;
    int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
    if (n <= 0) return "";
    uint8_t h[32];
    crypto_hash_sha256(h, der, size_t(n));
    OPENSSL_free(der);
    return hex(h, 32);
}

std::string cert_file_pin(const std::string& path) {
    FILE* f = fopen(path.c_str(), "r");
    if (!f) throw Error("cannot open certificate " + path);
    X509* c = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    if (!c) throw Error("cannot read certificate " + path);
    std::string pin = spki_pin(c);
    X509_free(c);
    return pin;
}

void make_self_signed(const std::string& cert_path, const std::string& key_path, const std::string& host) {
    EVP_PKEY* key = EVP_EC_gen("P-256");
    X509* x = X509_new();
    if (!key || !x) throw Error("cannot make certificate");
    uint8_t serial[8];
    randombytes_buf(serial, sizeof serial);
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), get_le64(serial) >> 1);
    X509_set_version(x, 2);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 10L * 365 * 24 * 3600);
    X509_set_pubkey(x, key);
    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(host.c_str()), -1, -1, 0);
    X509_set_issuer_name(x, name);
    if (!X509_sign(x, key, EVP_sha256())) throw Error("cannot sign certificate");
    int kfd = open(key_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    FILE* kf = kfd >= 0 ? fdopen(kfd, "w") : nullptr;
    FILE* cf = fopen(cert_path.c_str(), "w");
    bool ok = kf && cf && PEM_write_PrivateKey(kf, key, nullptr, nullptr, 0, nullptr, nullptr) && PEM_write_X509(cf, x);
    if (kf) fclose(kf);
    if (cf) fclose(cf);
    X509_free(x);
    EVP_PKEY_free(key);
    if (!ok) throw Error("cannot write certificate or key");
}

// ---------------------------------------------------------------------------
// TCP connect, optional SOCKS5
// ---------------------------------------------------------------------------

static void io_all(int fd, uint8_t* buf, size_t n, bool wr) {
    while (n) {
        ssize_t r = wr ? ::send(fd, buf, n, MSG_NOSIGNAL) : ::recv(fd, buf, n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) throw Error("proxy: connection failed");
        buf += r;
        n -= size_t(r);
    }
}

int tcp_connect(const std::string& host, uint16_t port, const std::string& socks_host, uint16_t socks_port,
                int timeout_s) {
    bool proxy = !socks_host.empty();
    const std::string& chost = proxy ? socks_host : host;
    uint16_t cport = proxy ? socks_port : port;
    struct addrinfo hints = {}, *res = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(chost.c_str(), std::to_string(cport).c_str(), &hints, &res) != 0 || !res)
        throw Error("cannot resolve " + chost);
    int fd = -1;
    for (struct addrinfo* a = res; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = {timeout_s, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        if (connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) throw Error("cannot connect to " + chost);
    try {
        if (proxy) {
            // SOCKS5, no authentication, connect by host name so that the
            // proxy does the name lookup (necessary for .onion names).
            if (host.size() > 255) throw Error("proxy: host name is too long");
            uint8_t hello[3] = {5, 1, 0}, rep[4];
            io_all(fd, hello, 3, true);
            io_all(fd, rep, 2, false);
            if (rep[0] != 5 || rep[1] != 0) throw Error("proxy: no accepted method");
            Bytes req = {5, 1, 0, 3, uint8_t(host.size())};
            req.insert(req.end(), host.begin(), host.end());
            req.push_back(uint8_t(port >> 8));
            req.push_back(uint8_t(port));
            io_all(fd, req.data(), req.size(), true);
            io_all(fd, rep, 4, false);
            if (rep[0] != 5 || rep[1] != 0) throw Error("proxy: connect refused");
            uint8_t skip[262];
            size_t alen = rep[3] == 1 ? 4 : rep[3] == 4 ? 16 : 0;
            if (rep[3] == 3) {
                io_all(fd, skip, 1, false);
                alen = skip[0];
            }
            io_all(fd, skip, alen + 2, false);
        }
    } catch (...) {
        close(fd);
        throw;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}

// ---------------------------------------------------------------------------
// WsConn
// ---------------------------------------------------------------------------

static std::string ws_accept(const std::string& key) {
    std::string in = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_Digest(in.data(), in.size(), md, &n, EVP_sha1(), nullptr);
    unsigned char b64[64];
    int len = EVP_EncodeBlock(b64, md, int(n));
    return std::string(reinterpret_cast<char*>(b64), size_t(len));
}

WsConn::WsConn(int fd, SSL_CTX* ctx, Role role, size_t max_msg, const std::string& host, const std::string& pin)
    : fd_(fd), role_(role), max_msg_(max_msg), host_(host), pin_(pin) {
    ssl_ = SSL_new(ctx);
    if (!ssl_) {
        close(fd_);
        throw Error("TLS: cannot make session");
    }
    SSL_set_fd(ssl_, fd_);
    last_rx = now_ms();
    if (role_ == Server) SSL_set_accept_state(ssl_);
    else SSL_set_connect_state(ssl_);
}

WsConn::~WsConn() {
    if (ssl_) {
        if (state_ != TlsHandshake) SSL_shutdown(ssl_);
        SSL_free(ssl_);
    }
    close(fd_);
}

bool WsConn::fail(const char* why) {
    if (err_.empty()) err_ = why;
    state_ = Dead;
    return false;
}

short WsConn::poll_events() const {
    short ev = POLLIN;
    if (want_write_ || (state_ != TlsHandshake && pending_out() > 0)) ev |= POLLOUT;
    return ev;
}

bool WsConn::check_pin() {
    X509* c = SSL_get1_peer_certificate(ssl_);
    if (!c) return false;
    std::string got = spki_pin(c);
    X509_free(c);
    return !pin_.empty() && got.size() == pin_.size() && sodium_memcmp(got.data(), pin_.data(), got.size()) == 0;
}

bool WsConn::pump() {
    if (state_ == Dead) return false;
    want_write_ = false;
    ERR_clear_error();
    if (state_ == TlsHandshake) {
        int r = SSL_do_handshake(ssl_);
        if (r != 1) {
            int e = SSL_get_error(ssl_, r);
            if (e == SSL_ERROR_WANT_WRITE) want_write_ = true;
            else if (e != SSL_ERROR_WANT_READ) return fail("TLS handshake failed");
            return true;
        }
        if (role_ == Client) {
            if (!check_pin()) return fail("server key does not match the pin");
            uint8_t rnd[16];
            unsigned char b64[32];
            randombytes_buf(rnd, sizeof rnd);
            int n = EVP_EncodeBlock(b64, rnd, sizeof rnd);
            key_.assign(reinterpret_cast<char*>(b64), size_t(n));
            std::string req = "GET /v1 HTTP/1.1\r\nHost: " + host_ +
                              "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key_ +
                              "\r\nSec-WebSocket-Version: 13\r\n\r\n";
            out_.insert(out_.end(), req.begin(), req.end());
        }
        state_ = Http;
    }

    // Read all that is available.
    bool eof = false;
    for (;;) {
        uint8_t buf[16384];
        int n = SSL_read(ssl_, buf, sizeof buf);
        if (n > 0) {
            in_.insert(in_.end(), buf, buf + n);
            last_rx = now_ms();
            if (state_ == Http ? !parse_http() : !parse_frames()) return false;
            if (state_ == Open && !in_.empty() && !parse_frames()) return false;
            continue;
        }
        int e = SSL_get_error(ssl_, n);
        if (e == SSL_ERROR_WANT_READ) break;
        if (e == SSL_ERROR_WANT_WRITE) {
            want_write_ = true;
            break;
        }
        eof = true;
        break;
    }

    // Write.
    while (pending_out() > 0) {
        size_t k = std::min<size_t>(pending_out(), 16384);
        int n = SSL_write(ssl_, out_.data() + out_off_, int(k));
        if (n > 0) {
            out_off_ += size_t(n);
            continue;
        }
        int e = SSL_get_error(ssl_, n);
        if (e == SSL_ERROR_WANT_WRITE || e == SSL_ERROR_WANT_READ) break;
        return fail("write failed");
    }
    if (out_off_ == out_.size()) {
        out_.clear();
        out_off_ = 0;
    } else if (out_off_ > (1u << 20)) {
        out_.erase(out_.begin(), out_.begin() + long(out_off_));
        out_off_ = 0;
    }
    if (eof) return fail("connection closed");
    return true;
}

static bool header_has(const std::string& head, const char* name, std::string* value) {
    // Case-insensitive header lookup.
    std::string low(head);
    std::transform(low.begin(), low.end(), low.begin(), [](unsigned char c) { return char(tolower(c)); });
    std::string key = std::string("\r\n") + name + ":";
    size_t p = low.find(key);
    if (p == std::string::npos) return false;
    size_t s = p + key.size(), e = head.find("\r\n", s);
    while (s < e && head[s] == ' ') s++;
    *value = head.substr(s, e - s);
    return true;
}

bool WsConn::parse_http() {
    static const char END[] = "\r\n\r\n";
    auto it = std::search(in_.begin(), in_.end(), END, END + 4);
    if (it == in_.end()) return in_.size() > 8192 ? fail("HTTP header is too long") : true;
    std::string head(in_.begin(), it + 2);
    in_.erase(in_.begin(), it + 4);
    std::string v;
    if (role_ == Server) {
        std::string up, key, ver;
        if (head.compare(0, 4, "GET ") != 0 || !header_has(head, "upgrade", &up) ||
            !header_has(head, "sec-websocket-key", &key) || !header_has(head, "sec-websocket-version", &ver) ||
            ver != "13" || key.size() != 24)
            return fail("not a WebSocket request");
        std::transform(up.begin(), up.end(), up.begin(), [](unsigned char c) { return char(tolower(c)); });
        if (up != "websocket") return fail("not a WebSocket request");
        std::string resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           "Sec-WebSocket-Accept: " + ws_accept(key) + "\r\n\r\n";
        out_.insert(out_.end(), resp.begin(), resp.end());
    } else {
        if (head.compare(0, 12, "HTTP/1.1 101") != 0 || !header_has(head, "sec-websocket-accept", &v) ||
            v != ws_accept(key_))
            return fail("WebSocket upgrade refused");
    }
    state_ = Open;
    return true;
}

bool WsConn::parse_frames() {
    size_t pos = 0;
    while (state_ == Open) {
        size_t avail = in_.size() - pos;
        if (avail < 2) break;
        const uint8_t* p = in_.data() + pos;
        uint8_t b0 = p[0], b1 = p[1];
        bool masked = b1 & 0x80;
        // FIN must be set (no fragments); RSV bits must be zero. A server
        // accepts masked frames only; a client accepts unmasked frames only.
        if ((b0 & 0xF0) != 0x80 || masked != (role_ == Server)) return fail("bad WebSocket frame");
        uint8_t opcode = b0 & 0x0F;
        uint64_t len = b1 & 0x7F;
        size_t hdr = 2;
        if (len == 126) {
            if (avail < 4) break;
            len = uint64_t(p[2]) << 8 | p[3];
            hdr = 4;
        } else if (len == 127) {
            if (avail < 10) break;
            len = 0;
            for (int i = 0; i < 8; i++) len = len << 8 | p[2 + i];
            hdr = 10;
        }
        if (len > max_msg_ || (opcode >= 8 && len > 125)) return fail("WebSocket message is too long");
        size_t total = hdr + (masked ? 4 : 0) + size_t(len);
        if (avail < total) break;
        Bytes payload(p + hdr + (masked ? 4 : 0), p + total);
        if (masked) {
            const uint8_t* mk = p + hdr;
            for (size_t i = 0; i < payload.size(); i++) payload[i] ^= mk[i & 3];
        }
        pos += total;
        switch (opcode) {
        case 2: inbox.push_back(std::move(payload)); break;
        case 9: frame(0xA, payload.data(), payload.size()); break;
        case 0xA: break;
        case 8:
            frame(8, nullptr, 0);
            in_.clear();
            return fail("closed by peer");
        default: return fail("WebSocket frame type is not accepted");
        }
    }
    in_.erase(in_.begin(), in_.begin() + long(pos));
    return true;
}

void WsConn::frame(uint8_t opcode, const uint8_t* data, size_t n) {
    uint8_t h[14];
    size_t hl = 2;
    h[0] = 0x80 | opcode;
    uint8_t mask_bit = role_ == Client ? 0x80 : 0;
    if (n < 126) {
        h[1] = mask_bit | uint8_t(n);
    } else if (n < 65536) {
        h[1] = mask_bit | 126;
        h[2] = uint8_t(n >> 8);
        h[3] = uint8_t(n);
        hl = 4;
    } else {
        h[1] = mask_bit | 127;
        for (int i = 0; i < 8; i++) h[2 + i] = uint8_t(uint64_t(n) >> (56 - 8 * i));
        hl = 10;
    }
    uint8_t mk[4] = {0, 0, 0, 0};
    if (role_ == Client) {
        randombytes_buf(mk, 4);
        memcpy(h + hl, mk, 4);
        hl += 4;
    }
    out_.insert(out_.end(), h, h + hl);
    size_t at = out_.size();
    out_.insert(out_.end(), data, data + n);
    if (role_ == Client)
        for (size_t i = 0; i < n; i++) out_[at + i] ^= mk[i & 3];
}

void WsConn::send(const uint8_t* data, size_t n) {
    if (state_ == Open) frame(2, data, n);
}

void WsConn::ping() {
    if (state_ == Open) frame(9, nullptr, 0);
}

}  // namespace dcy
