#include "session.h"

#include <cstdlib>

namespace dcy {

namespace {

std::string read_small(const std::string& path) {
    Bytes b = read_file(path);
    std::string s(b.begin(), b.end());
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    return s;
}

void write_small(const std::string& path, const std::string& s) {
    write_file_atomic(path, reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

const char* role_name(Role r) { return r == Role::Companion ? "companion" : "desktop"; }

PwParams pw_params(Role role) { return role == Role::Companion ? PwParams::companion() : PwParams::desktop(); }

std::unique_ptr<Sealer> make_sealer(const ProfileConfig& cfg, KeyMode mode, Role role, std::string& passphrase) {
    SecureBuf key;
    if (needs_passphrase(mode)) key = derive_passphrase_key(cfg.dir, passphrase, pw_params(role));
    sodium_memzero(&passphrase[0], passphrase.size());
    passphrase.clear();
    if (mode == KeyMode::Pass) return make_passphrase_sealer(cfg.dir, std::move(key));
    return make_tpm_sealer(cfg.tcti, std::move(key), cfg.nv_base);
}

// HOST:PORT with a port from 1 to 65535.
void split_host_port(const std::string& s, std::string* host, uint16_t* port) {
    size_t c = s.rfind(':');
    if (c == std::string::npos || c == 0 || c + 1 >= s.size()) throw Error("Use HOST:PORT, for example relay.example.org:8443.");
    char* end = nullptr;
    unsigned long p = strtoul(s.c_str() + c + 1, &end, 10);
    if (*end != '\0' || p == 0 || p > 65535) throw Error("The port must be a number from 1 to 65535.");
    *host = s.substr(0, c);
    *port = uint16_t(p);
}

}  // namespace

const char* key_mode_name(KeyMode m) {
    switch (m) {
    case KeyMode::Tpm: return "tpm";
    case KeyMode::TpmPass: return "tpm+pass";
    case KeyMode::Pass: return "pass";
    }
    return "";
}

std::optional<KeyMode> profile_mode(const std::string& dir) {
    std::string path = dir + "/mode";
    if (!file_exists(path)) return std::nullopt;
    std::string s = read_small(path);
    if (s == "tpm") return KeyMode::Tpm;
    if (s == "tpm+pass") return KeyMode::TpmPass;
    if (s == "pass") return KeyMode::Pass;
    throw Error("The profile mode file is not valid: " + path);
}

Role profile_role(const std::string& dir, Role fallback) {
    std::string path = dir + "/role";
    if (!file_exists(path)) {
        if (file_exists(dir + "/mode")) write_small(path, role_name(fallback));
        return fallback;
    }
    std::string s = read_small(path);
    if (s == "desktop") return Role::Desktop;
    if (s == "companion") return Role::Companion;
    throw Error("The profile role file is not valid: " + path);
}

std::unique_ptr<Sealer> create_profile(const ProfileConfig& cfg, KeyMode mode, Role role, std::string& passphrase) {
    struct Wipe {
        std::string& s;
        ~Wipe() { sodium_memzero(&s[0], s.size()); s.clear(); }
    } wipe{passphrase};
    if (profile_mode(cfg.dir)) throw Error("A profile exists in " + cfg.dir + ".");
    if (mode != KeyMode::Pass && !tpm_supported()) throw Error("This build has no TPM support. Use passphrase-only key storage.");
    if (role == Role::Companion && mode != KeyMode::Pass) throw Error("The companion device has no TPM. Use passphrase-only key storage.");
    if (needs_passphrase(mode) && passphrase.size() < 8) throw Error("The passphrase must be 8 characters or more.");
    make_dir(cfg.dir);
    auto sealer = make_sealer(cfg, mode, role, passphrase);
    // Make the keys and the database now, so that a failure (for example no
    // TPM) shows before the profile is marked as made.
    { Messenger init(cfg.dir, *sealer, nullptr, role == Role::Companion); }
    write_small(cfg.dir + "/role", role_name(role));
    write_small(cfg.dir + "/mode", key_mode_name(mode));
    return sealer;
}

std::unique_ptr<Sealer> open_sealer(const ProfileConfig& cfg, KeyMode mode, Role role, std::string& passphrase) {
    return make_sealer(cfg, mode, role, passphrase);
}

void remove_profile_files(const std::string& dir) {
    remove_file_zeroed(dir + "/mode");
    remove_file_zeroed(dir + "/role");
}

ServerSettings server_settings(Messenger& m) {
    return {m.setting("server"), m.setting("server_pin"), m.setting("socks")};
}

void check_server_settings(const ServerSettings& s) {
    std::string host;
    uint16_t port;
    if (!s.server.empty()) {
        split_host_port(s.server, &host, &port);
        uint8_t pin[32];
        if (!unhex(s.pin, pin, sizeof pin)) throw Error("The key pin must be 64 hex characters (dcypher-server prints it).");
    }
    if (!s.socks.empty()) split_host_port(s.socks, &host, &port);
}

void store_server_settings(Messenger& m, const ServerSettings& s) {
    check_server_settings(s);
    m.set_setting("server", s.server);
    m.set_setting("server_pin", s.pin);
    m.set_setting("socks", s.socks);
}

std::unique_ptr<RelayClient> make_relay_client(Messenger& m) {
    ServerSettings s = server_settings(m);
    if (s.server.empty()) return nullptr;
    RelayClient::Config cfg;
    split_host_port(s.server, &cfg.host, &cfg.port);
    cfg.pin = s.pin;
    if (!s.socks.empty()) split_host_port(s.socks, &cfg.socks_host, &cfg.socks_port);
    cfg.account = m.account_id();
    cfg.token = m.auth_token();
    cfg.registered = m.registered();
    return std::make_unique<RelayClient>(cfg);
}

}  // namespace dcy
