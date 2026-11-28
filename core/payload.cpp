#include "payload.h"

namespace dcy {

static bool known_type(uint64_t t) { return t >= 1 && t <= 6; }

namespace {
struct Writer {
    uint8_t* p;
    size_t n = 0, cap;
    void byte(uint8_t b) {
        if (n >= cap) throw Error("payload is too long");
        p[n++] = b;
    }
    void varint(uint64_t v) {
        while (v >= 0x80) {
            byte(uint8_t(v) | 0x80);
            v >>= 7;
        }
        byte(uint8_t(v));
    }
    void field_varint(int f, uint64_t v) {
        if (v == 0) return;  // proto3: default values are not encoded
        byte(uint8_t(f << 3));
        varint(v);
    }
    void field_bytes(int f, const uint8_t* d, size_t len) {
        if (len == 0) return;
        byte(uint8_t(f << 3 | 2));
        varint(len);
        if (n + len > cap) throw Error("payload is too long");
        memcpy(p + n, d, len);
        n += len;
    }
};

struct Reader {
    const uint8_t* p;
    size_t n, i = 0;
    bool done() const { return i >= n; }
    uint64_t varint() {
        uint64_t v = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (i >= n) throw Error("payload: truncated varint");
            uint8_t b = p[i++];
            if (shift == 63 && b > 1) throw Error("payload: varint overflow");
            v |= uint64_t(b & 0x7F) << shift;
            if (!(b & 0x80)) {
                if (b == 0 && shift != 0) throw Error("payload: varint is not minimal");
                return v;
            }
        }
        throw Error("payload: varint is too long");
    }
    const uint8_t* bytes(size_t len) {
        if (len > n - i) throw Error("payload: truncated field");
        const uint8_t* r = p + i;
        i += len;
        return r;
    }
};
}  // namespace

void encode_padded(const Payload& pl, uint8_t* out) {
    if (!known_type(uint64_t(pl.type))) throw Error("payload: bad type");
    if (pl.body.size() > MAX_BODY) throw Error("message is longer than 4,000 bytes");
    if (!valid_utf8(reinterpret_cast<const uint8_t*>(pl.body.data()), pl.body.size()))
        throw Error("message is not valid UTF-8");
    sodium_memzero(out, MSG_SIZE);
    Writer w{out + 2, 0, MSG_SIZE - 2};
    w.field_varint(1, uint64_t(pl.type));
    w.byte(2 << 3 | 2);
    w.varint(16);
    for (uint8_t b : pl.message_id) w.byte(b);
    w.field_varint(3, pl.sent_at);
    w.field_bytes(4, reinterpret_cast<const uint8_t*>(pl.body.data()), pl.body.size());
    w.field_varint(5, pl.expire_seconds);
    if (pl.type == PType::Relay) {
        if (!known_type(uint64_t(pl.relay_type)) || pl.relay_type == PType::Relay)
            throw Error("payload: bad relay type");
        w.byte(6 << 3 | 2);
        w.varint(16);
        for (uint8_t b : pl.contact_id) w.byte(b);
        w.field_varint(7, uint64_t(pl.relay_type));
    }
    out[0] = uint8_t(w.n >> 8);
    out[1] = uint8_t(w.n);
}

Payload decode_padded(const uint8_t* in) {
    size_t len = size_t(in[0]) << 8 | in[1];
    if (len > MSG_SIZE - 2) throw Error("payload: bad length");
    if (!sodium_is_zero(in + 2 + len, MSG_SIZE - 2 - len)) throw Error("payload: padding is not zero");
    Reader r{in + 2, len};
    Payload p;
    uint64_t type = 0, relay_type = 0;
    unsigned seen = 0;
    while (!r.done()) {
        uint64_t key = r.varint();
        uint64_t field = key >> 3;
        unsigned wt = unsigned(key & 7);
        if (field < 1 || field > 7) throw Error("payload: unknown field");
        if (seen & (1u << field)) throw Error("payload: repeated field");
        seen |= 1u << field;
        bool is_len = field == 2 || field == 4 || field == 6;
        if (wt != (is_len ? 2u : 0u)) throw Error("payload: wrong wire type");
        if (is_len) {
            uint64_t l = r.varint();
            if (l > len) throw Error("payload: truncated field");
            const uint8_t* d = r.bytes(size_t(l));
            if (field == 4) {
                if (l > MAX_BODY) throw Error("payload: body is too long");
                if (!valid_utf8(d, size_t(l))) throw Error("payload: body is not valid UTF-8");
                p.body.assign(reinterpret_cast<const char*>(d), size_t(l));
            } else {
                if (l != 16) throw Error("payload: bad ID length");
                memcpy(field == 2 ? p.message_id.data() : p.contact_id.data(), d, 16);
            }
        } else {
            uint64_t v = r.varint();
            if (field == 1) type = v;
            else if (field == 3) p.sent_at = v;
            else if (field == 5) {
                if (v > UINT32_MAX) throw Error("payload: bad timer");
                p.expire_seconds = uint32_t(v);
            } else relay_type = v;
        }
    }
    if (!known_type(type)) throw Error("payload: unknown type");
    if (!(seen & (1u << 2))) throw Error("payload: no message ID");
    p.type = PType(type);
    bool relay_fields = seen & (1u << 6 | 1u << 7);
    if (p.type == PType::Relay) {
        if (!(seen & (1u << 6)) || !known_type(relay_type) || relay_type == uint64_t(PType::Relay))
            throw Error("payload: bad relay fields");
        p.relay_type = PType(relay_type);
    } else if (relay_fields) {
        throw Error("payload: relay fields on a payload that is not RELAY");
    }
    return p;
}

void seal_envelope(const Id16& recipient, const uint8_t* slot, const uint8_t* plaintext, uint8_t* out) {
    memcpy(out, recipient.data(), 16);
    uint8_t* a = out + 16;
    uint8_t* c = a + ADDR_TAG_SIZE;
    memcpy(a, slot + SLOT_TAG_OFF, ADDR_TAG_SIZE);
    for (size_t i = 0; i < MSG_SIZE; i++) c[i] = plaintext[i] ^ slot[SLOT_ENC_OFF + i];
    crypto_onetimeauth(c + MSG_SIZE, a, ADDR_TAG_SIZE + MSG_SIZE, slot + SLOT_MAC_OFF);
}

bool open_delivery(const uint8_t* slot, const uint8_t* d, uint8_t* plaintext) {
    if (crypto_onetimeauth_verify(d + ADDR_TAG_SIZE + MSG_SIZE, d, ADDR_TAG_SIZE + MSG_SIZE, slot + SLOT_MAC_OFF) != 0)
        return false;
    const uint8_t* c = d + ADDR_TAG_SIZE;
    for (size_t i = 0; i < MSG_SIZE; i++) plaintext[i] = c[i] ^ slot[SLOT_ENC_OFF + i];
    return true;
}

}  // namespace dcy
