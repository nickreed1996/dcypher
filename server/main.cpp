// dcypher-server: the relay server.
#include "server.h"

#include <sys/stat.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>

using namespace dcy;

static RelayServer* g_server = nullptr;
static void on_signal(int) {
    if (g_server) g_server->stop();
}

static void usage() {
    fprintf(stderr,
            "Usage:\n"
            "  dcypher-server --gen-cert HOST --cert FILE --key FILE\n"
            "  dcypher-server --cert FILE --key FILE --db FILE [--bind ADDR] [--port N] [--pow-bits N]\n"
            "\n"
            "The server prints the key pin at start. Give the pin to the users.\n"
            "For a Tor onion service, use --bind 127.0.0.1.\n");
}

int main(int argc, char** argv) {
    ServerConfig cfg;
    std::string gen_host;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) {
                usage();
                exit(2);
            }
            return argv[++i];
        };
        if (a == "--cert") cfg.cert = next();
        else if (a == "--key") cfg.key = next();
        else if (a == "--db") cfg.db_path = next();
        else if (a == "--bind") cfg.bind = next();
        else if (a == "--port") cfg.port = uint16_t(atoi(next().c_str()));
        else if (a == "--pow-bits") cfg.pow_bits = unsigned(atoi(next().c_str()));
        else if (a == "--gen-cert") gen_host = next();
        else {
            usage();
            return 2;
        }
    }
    try {
        if (sodium_init() < 0) throw Error("libsodium init failed");
        umask(077);
        signal(SIGPIPE, SIG_IGN);
        if (!gen_host.empty()) {
            if (cfg.cert.empty() || cfg.key.empty()) {
                usage();
                return 2;
            }
            make_self_signed(cfg.cert, cfg.key, gen_host);
            printf("Key pin: %s\n", cert_file_pin(cfg.cert).c_str());
            return 0;
        }
        if (cfg.cert.empty() || cfg.key.empty() || cfg.db_path.empty() || cfg.pow_bits > 32) {
            usage();
            return 2;
        }
        RelayServer server(cfg);
        g_server = &server;
        signal(SIGINT, on_signal);
        signal(SIGTERM, on_signal);
        // This is the only output. The server writes no log of connections.
        printf("Listening on %s:%u\nKey pin: %s\n", cfg.bind.c_str(), unsigned(server.port()),
               cert_file_pin(cfg.cert).c_str());
        fflush(stdout);
        server.run();
    } catch (const Error& e) {
        fprintf(stderr, "Error: %s\n", e.what());
        return 1;
    }
    return 0;
}
