// Profile and session setup that the terminal client and the GUI share:
// the key storage mode, the device role, the sealer, and the relay client.
//
// A profile directory holds two small plain files besides the encrypted data:
//   mode  "tpm", "tpm+pass" or "pass"   (how the master key is sealed)
//   role  "desktop" or "companion"      (Section 3.3)
// Neither file is secret. Both are written once, when the profile is made.
#pragma once
#include "relay_client.h"

#include <optional>

namespace dcy {

enum class KeyMode { Tpm, TpmPass, Pass };
enum class Role { Desktop, Companion };

struct ProfileConfig {
    std::string dir;
    std::string tcti;              // tpm2-tss TCTI; "" = system default
    uint32_t nv_base = 0x0180DC00;  // first TPM NV index of this profile
};

const char* key_mode_name(KeyMode m);
inline bool needs_passphrase(KeyMode m) { return m != KeyMode::Tpm; }

// Empty if the directory has no profile yet.
std::optional<KeyMode> profile_mode(const std::string& dir);
// The stored role. A profile made by an older version has no role file; the
// caller's choice is then used and stored.
Role profile_role(const std::string& dir, Role fallback);

// Makes a new profile and returns its sealer. `passphrase` is used when the
// mode needs one (8 characters or more) and is set to zero after use.
std::unique_ptr<Sealer> create_profile(const ProfileConfig& cfg, KeyMode mode, Role role, std::string& passphrase);

// Opens the sealer of an existing profile. A wrong passphrase shows only when
// the engine loads a key (Messenger constructor). `passphrase` is set to zero.
std::unique_ptr<Sealer> open_sealer(const ProfileConfig& cfg, KeyMode mode, Role role, std::string& passphrase);

// Removes the mode and role files after a panic wipe.
void remove_profile_files(const std::string& dir);

// Server settings, stored in the encrypted profile.
struct ServerSettings {
    std::string server;  // HOST:PORT
    std::string pin;     // 64 hex characters
    std::string socks;   // HOST:PORT, or "" for a direct connection
};
ServerSettings server_settings(Messenger& m);
// Throws Error with a message for the user if the settings are not valid.
void check_server_settings(const ServerSettings& s);
// Checks and stores the settings.
void store_server_settings(Messenger& m, const ServerSettings& s);

// A relay client for the stored settings, or null if no server is set. The
// caller sets the callbacks, calls Messenger::set_transport and start().
std::unique_ptr<RelayClient> make_relay_client(Messenger& m);

}  // namespace dcy
