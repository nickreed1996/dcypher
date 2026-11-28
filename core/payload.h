// Inner payload codec and wire envelope (spec Sections 4.4, 6.1, 6.2).
#pragma once
#include "pad_format.h"

namespace dcy {

enum class PType : uint32_t {
    Text = 1,
    DeliveryReceipt = 2,
    ReadReceipt = 3,
    TimerUpdate = 4,
    ProfileUpdate = 5,
    Relay = 6,
};

constexpr size_t MAX_BODY = 4000;

struct Payload {
    PType type = PType::Text;
    Id16 message_id{};
    uint64_t sent_at = 0;
    std::string body;
    uint32_t expire_seconds = 0;
    // RELAY only
    Id16 contact_id{};
    PType relay_type = PType::Text;
};

// Encodes and pads to exactly MSG_SIZE bytes. Throws Error if the payload is
// not valid (body too long, body not UTF-8, bad type).
void encode_padded(const Payload& p, uint8_t* out);

// Strict decoder. Throws Error on: bad padding, unknown or repeated field,
// wrong wire type, unknown type, body that is not UTF-8, or a missing field.
Payload decode_padded(const uint8_t* in);

// Wire envelope: recipient_id (16) | address_tag (16) | ciphertext (4096) | tag (16)
constexpr size_t ENVELOPE_SIZE = 16 + ADDR_TAG_SIZE + MSG_SIZE + MAC_SIZE;  // 4144
constexpr size_t DELIVERY_SIZE = ADDR_TAG_SIZE + MSG_SIZE + MAC_SIZE;       // 4128, no recipient

// Encrypts one padded plaintext with one pad slot (Section 4.4 steps 4, 5).
// `slot` is SLOT_SIZE bytes; `out` is ENVELOPE_SIZE bytes.
void seal_envelope(const Id16& recipient, const uint8_t* slot, const uint8_t* plaintext, uint8_t* out);

// Verifies the tag in constant time and decrypts (Section 4.5 steps 2, 3).
// `delivery` is DELIVERY_SIZE bytes. Returns false if the tag is bad;
// `plaintext` is then not written.
bool open_delivery(const uint8_t* slot, const uint8_t* delivery, uint8_t* plaintext);

}  // namespace dcy
