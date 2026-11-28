// Client-server protocol. Each WebSocket binary message is one frame:
//   opcode (1 byte) | body
// The server never learns the sender of an envelope: SEND has no sender field
// and the server does not store which connection sent it.
#pragma once
#include "util.h"

namespace dcy {
namespace op {

// Client to server
constexpr uint8_t REG_BEGIN = 1;    // account_id(16)
constexpr uint8_t REGISTER = 2;     // account_id(16) | auth_token(32) | pow_nonce(8)
constexpr uint8_t LOGIN = 3;        // account_id(16) | auth_token(32)
constexpr uint8_t SYNC_TAGS = 4;    // n * tag(16): replaces the pending set
constexpr uint8_t ADD_TAGS = 5;     // n * tag(16)
constexpr uint8_t DEL_TAGS = 6;     // n * tag(16)
constexpr uint8_t SEND = 7;         // request(8) | envelope(4144)
constexpr uint8_t ACK = 8;          // tag(16): the message is received; delete it
constexpr uint8_t DEFER = 9;        // tag(16): keep the message; send it again at the next login
constexpr uint8_t DELETE_ACCOUNT = 10;

// Server to client
constexpr uint8_t CHALLENGE = 0x81;    // challenge(32) | bits(1)
constexpr uint8_t REGISTERED = 0x82;
constexpr uint8_t LOGIN_OK = 0x83;
constexpr uint8_t SEND_RESULT = 0x84;  // request(8) | status(1)
constexpr uint8_t DELIVER = 0x85;      // tag(16) | ciphertext(4096) | mac(16)
constexpr uint8_t ERROR = 0x8F;        // code(1)

}  // namespace op

enum SendStatus : uint8_t { SEND_OK = 0, SEND_NO_TAG = 1, SEND_RATE_LIMIT = 2, SEND_QUEUE_FULL = 3 };
enum ErrCode : uint8_t { ERR_PROTOCOL = 1, ERR_AUTH = 2, ERR_EXISTS = 3, ERR_POW = 4, ERR_LIMIT = 5 };

constexpr size_t MAX_TAGS_PER_ACCOUNT = 65536;  // 64 tags for each of 1,024 contacts
constexpr size_t MAX_FRAME = 1 + 16 * MAX_TAGS_PER_ACCOUNT;

// Proof of work for account creation (Section 5.1 step 3):
// BLAKE2b-256(challenge | account_id | nonce) must start with `bits` zero bits.
inline bool pow_ok(const uint8_t* challenge, const uint8_t* account, const uint8_t* nonce, unsigned bits) {
    uint8_t in[56], h[32];
    memcpy(in, challenge, 32);
    memcpy(in + 32, account, 16);
    memcpy(in + 48, nonce, 8);
    crypto_generichash(h, sizeof h, in, sizeof in, nullptr, 0);
    for (unsigned i = 0; i < bits; i++)
        if (h[i / 8] & (0x80u >> (i % 8))) return false;
    return true;
}

inline void pow_solve(const uint8_t* challenge, const uint8_t* account, unsigned bits, uint8_t* nonce) {
    for (uint64_t n = 0;; n++) {
        put_le64(nonce, n);
        if (pow_ok(challenge, account, nonce, bits)) return;
    }
}

}  // namespace dcy
