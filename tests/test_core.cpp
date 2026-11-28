// Tests for the pad format, the payload codec, the vault and the pad store.
#include "helpers.h"
#include "prng.h"

#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace t;

TEST(process_is_hardened) {
    struct rlimit rl;
    CHECK(getrlimit(RLIMIT_CORE, &rl) == 0 && rl.rlim_cur == 0);  // no crash dumps
    CHECK(prctl(PR_GET_DUMPABLE) == 0);
    SecureBuf b(100);
    CHECK(sodium_is_zero(b.data(), b.size()));
}

TEST(slot_counts_match_the_spec) {
    PadHeader h;
    h.pad_len = 64000000000ull;
    CHECK(h.slots() == 7722007);
    h.pad_len = 128000000000ull;
    CHECK(h.slots() == 15444015);
    CHECK(SLOT_SIZE == 16 + 32 + 4096);
    CHECK(ENVELOPE_SIZE == 16 + 16 + 4096 + 16);
}

TEST(header_roundtrip_and_check_words) {
    std::string d = temp_dir();
    Id16 a = random_id(), b = random_id();
    PadHeader h = make_pad(a, b, 1, d + "/p", "");
    Bytes raw = read_at(d + "/p", 0, HEADER_SIZE);
    PadHeader p = PadHeader::parse(raw.data(), h.media_size());
    CHECK(p.pad_id == h.pad_id && p.pad_len == h.pad_len && p.pad_hash == h.pad_hash);
    CHECK(memcmp(p.user_a.data(), p.user_b.data(), 16) < 0);
    std::string w = check_words(h.pad_hash);
    CHECK(std::count(w.begin(), w.end(), ' ') == 5);
    std::array<uint8_t, 32> zero{};
    CHECK(check_words(zero) == "abandon abandon abandon abandon abandon abandon");
    std::array<uint8_t, 32> ones;
    ones.fill(0xFF);
    CHECK(check_words(ones) == "zoo zoo zoo zoo zoo zoo");
}

TEST(header_rejects_bad_input) {
    std::string d = temp_dir();
    PadHeader h = make_pad(random_id(), random_id(), 1, d + "/p", "");
    Bytes good = read_at(d + "/p", 0, HEADER_SIZE);
    auto bad = [&](size_t off, uint8_t v) {
        Bytes x = good;
        x[off] = v;
        CHECK_THROWS(PadHeader::parse(x.data(), h.media_size()));
    };
    bad(0, 'X');     // magic
    bad(4, 2);       // version
    bad(6, 9);       // state
    bad(7, 1);       // reserved
    bad(64, 1);      // chunk size
    bad(200, 1);     // reserved area
    bad(31, 0x7F);   // pad length far too large
    CHECK_THROWS(PadHeader::parse(good.data(), h.media_size() - 1));  // media too small
    Bytes swapped = good;  // account IDs not in order
    memcpy(swapped.data() + 32, good.data() + 48, 16);
    memcpy(swapped.data() + 48, good.data() + 32, 16);
    CHECK_THROWS(PadHeader::parse(swapped.data(), 0));
    // Fuzz: random changes must give a valid header or an Error, never a crash.
    for (int i = 0; i < 20000; i++) {
        Bytes x = good;
        for (int k = 0; k < 3; k++) x[randombytes_uniform(128)] = uint8_t(randombytes_uniform(256));
        try {
            PadHeader p = PadHeader::parse(x.data(), h.media_size());
            CHECK(p.media_size() <= h.media_size());
        } catch (const Error&) {
        }
    }
}

TEST(payload_roundtrip) {
    Payload p;
    p.type = PType::Text;
    p.message_id = random_id();
    p.sent_at = 1795651200123ull;
    p.body = "h\xC3\xA9llo \xF0\x9F\x99\x82\nline two";
    p.expire_seconds = 3600;
    uint8_t buf[MSG_SIZE];
    encode_padded(p, buf);
    Payload q = decode_padded(buf);
    CHECK(q.type == p.type && q.message_id == p.message_id && q.sent_at == p.sent_at && q.body == p.body &&
          q.expire_seconds == p.expire_seconds);

    p.body.assign(MAX_BODY, 'x');  // the largest body fits in 4,096 bytes
    encode_padded(p, buf);
    CHECK(decode_padded(buf).body.size() == MAX_BODY);
    p.body.push_back('x');
    CHECK_THROWS(encode_padded(p, buf));
    p.body = "\xC3\x28";  // not UTF-8
    CHECK_THROWS(encode_padded(p, buf));

    Payload r;
    r.type = PType::Relay;
    r.relay_type = PType::Text;
    r.message_id = random_id();
    r.contact_id = random_id();
    r.body = "relayed";
    encode_padded(r, buf);
    Payload s = decode_padded(buf);
    CHECK(s.type == PType::Relay && s.relay_type == PType::Text && s.contact_id == r.contact_id && s.body == "relayed");
}

// Builds a padded plaintext from raw protobuf bytes.
static void pad_raw(const Bytes& pb, uint8_t* out) {
    memset(out, 0, MSG_SIZE);
    out[0] = uint8_t(pb.size() >> 8);
    out[1] = uint8_t(pb.size());
    memcpy(out + 2, pb.data(), pb.size());
}

TEST(payload_decoder_is_strict) {
    uint8_t buf[MSG_SIZE];
    Bytes id(16, 7);
    auto with = [&](Bytes extra, bool base = true) {
        Bytes pb;
        if (base) {
            pb = {0x08, 0x01, 0x12, 0x10};
            pb.insert(pb.end(), id.begin(), id.end());
        }
        pb.insert(pb.end(), extra.begin(), extra.end());
        pad_raw(pb, buf);
    };
    with({});
    CHECK(decode_padded(buf).type == PType::Text);
    with({0x08, 0x07, 0x12, 0x10, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}, false);
    CHECK_THROWS(decode_padded(buf));  // unknown type 7
    with({0x12, 0x10, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}, false);
    CHECK_THROWS(decode_padded(buf));  // no type
    with({0x08, 0x01}, false);
    CHECK_THROWS(decode_padded(buf));  // no message ID
    with({0x40, 0x01});
    CHECK_THROWS(decode_padded(buf));  // unknown field 8
    with({0x08, 0x02});
    CHECK_THROWS(decode_padded(buf));  // repeated field
    with({0x22, 0x02, 0xC3, 0x28});
    CHECK_THROWS(decode_padded(buf));  // body is not UTF-8
    with({0x22, 0x05, 'a'});
    CHECK_THROWS(decode_padded(buf));  // truncated body
    with({0x20, 0x01});
    CHECK_THROWS(decode_padded(buf));  // wrong wire type for body
    with({0x38, 0x01});
    CHECK_THROWS(decode_padded(buf));  // relay field on a TEXT payload
    with({0x18, 0x80, 0x00});
    CHECK_THROWS(decode_padded(buf));  // varint is not minimal
    with({});
    buf[MSG_SIZE - 1] = 1;
    CHECK_THROWS(decode_padded(buf));  // padding is not zero
    with({});
    buf[0] = 0xFF;
    CHECK_THROWS(decode_padded(buf));  // length is too large
    // Overlong, surrogate and out-of-range UTF-8.
    CHECK(!valid_utf8(reinterpret_cast<const uint8_t*>("\xC0\x80"), 2));
    CHECK(!valid_utf8(reinterpret_cast<const uint8_t*>("\xED\xA0\x80"), 3));
    CHECK(!valid_utf8(reinterpret_cast<const uint8_t*>("\xF4\x90\x80\x80"), 4));
    CHECK(valid_utf8(reinterpret_cast<const uint8_t*>("\xF4\x8F\xBF\xBF"), 4));
}

TEST(payload_fuzz) {
    Payload p;
    p.message_id = random_id();
    p.body = "The quick brown fox";
    p.sent_at = 12345;
    uint8_t good[MSG_SIZE], buf[MSG_SIZE];
    encode_padded(p, good);
    for (int i = 0; i < 200000; i++) {
        memcpy(buf, good, MSG_SIZE);
        if (i % 4 == 0) randombytes_buf(buf, 64);
        else for (int k = 0; k < 1 + int(randombytes_uniform(4)); k++) buf[randombytes_uniform(48)] ^= uint8_t(1u << randombytes_uniform(8));
        try {
            Payload q = decode_padded(buf);
            CHECK(q.body.size() <= MAX_BODY && uint32_t(q.type) >= 1 && uint32_t(q.type) <= 6);
            CHECK(valid_utf8(reinterpret_cast<const uint8_t*>(q.body.data()), q.body.size()));
        } catch (const Error&) {
        }
    }
}

TEST(envelope_seal_and_open) {
    uint8_t slot[SLOT_SIZE], plain[MSG_SIZE], env[ENVELOPE_SIZE], out[MSG_SIZE];
    randombytes_buf(slot, sizeof slot);
    randombytes_buf(plain, sizeof plain);
    Id16 rcpt = random_id();
    seal_envelope(rcpt, slot, plain, env);
    CHECK(memcmp(env, rcpt.data(), 16) == 0);
    CHECK(memcmp(env + 16, slot, 16) == 0);  // the address tag is the first 16 slot bytes
    for (size_t i = 0; i < MSG_SIZE; i++) CHECK(env[32 + i] == uint8_t(plain[i] ^ slot[48 + i]));
    CHECK(open_delivery(slot, env + 16, out));
    CHECK(memcmp(out, plain, MSG_SIZE) == 0);
    // The Poly1305 tag is the libsodium one-time authenticator over a || c.
    uint8_t mac[16];
    crypto_onetimeauth(mac, env + 16, 16 + MSG_SIZE, slot + 16);
    CHECK(memcmp(mac, env + ENVELOPE_SIZE - 16, 16) == 0);
}

TEST(sanitize_removes_control_characters) {
    CHECK(sanitize_text("a\x1b[31mb", false) == "a [31mb");
    CHECK(sanitize_text("a\nb\r\x07", true) == "a\nb  ");
    CHECK(sanitize_text("a\nb", false) == "a b");
    CHECK(sanitize_text("x\xC2\x9By", false) == "x y");  // C1 CSI
    CHECK(sanitize_text("\xC3\xA9", false) == "\xC3\xA9");
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

static KeyTable random_table(uint32_t n) {
    KeyTable t;
    t.state = TABLE_READY;
    t.n = n;
    t.keys = SecureBuf(size_t(n) * 32);
    randombytes_buf(t.keys.data(), t.keys.size());
    return t;
}

TEST(vault_tables_and_rotation) {
    std::string d = temp_dir();
    auto sealer = test_sealer(d);
    Id16 pad = random_id();
    KeyTable t0 = random_table(5);
    {
        Vault v(*sealer, d);
        v.open();
        v.save_table(pad, t0);
        CHECK(v.generation() == 1);
    }
    std::string path = d + "/pads/" + hex(pad) + ".keys";
    Bytes old_copy = read_file(path);
    {
        Vault v(*sealer, d);
        v.open();
        KeyTable t = v.load_table(pad);
        CHECK(t.n == 5 && memcmp(t.keys.data(), t0.keys.data(), 160) == 0);
        SecureBuf k1 = v.db_key(), k2 = v.db_key();
        CHECK(k1.size() == 32 && memcmp(k1.data(), k2.data(), 32) == 0);

        CHECK(!v.rotate_if_due(now_ms() + 3600 * 1000));
        CHECK(v.rotate_if_due(now_ms() + Vault::ROTATE_INTERVAL_MS + 1));  // every day
        CHECK(v.generation() == 2);
        CHECK(sealer->exists(SLOT_MASTER_0) && !sealer->exists(SLOT_MASTER_1));  // old key destroyed
        t = v.load_table(pad);
        CHECK(memcmp(t.keys.data(), t0.keys.data(), 160) == 0);

        // An old copy of the table (as an SSD can keep it) cannot be opened.
        write_file_atomic(path, old_copy.data(), old_copy.size());
        CHECK_THROWS(v.load_table(pad));
    }
    // A changed table file is rejected.
    {
        Vault v(*sealer, d);
        v.open();
        v.save_table(pad, t0);
        Bytes f = read_file(path);
        f[f.size() - 20] ^= 1;
        write_file_atomic(path, f.data(), f.size());
        CHECK_THROWS(v.load_table(pad));
    }
}

// A sealer that fails at a selected call, to stop a rotation part way.
struct FlakySealer : Sealer {
    Sealer& inner;
    int fail_destroy_at = -1, destroys = 0;
    explicit FlakySealer(Sealer& s) : inner(s) {}
    bool exists(int s) override { return inner.exists(s); }
    void store(int s, const uint8_t* d, size_t n) override { inner.store(s, d, n); }
    SecureBuf load(int s) override { return inner.load(s); }
    void destroy(int s) override {
        if (destroys++ == fail_destroy_at) throw Error("simulated crash");
        inner.destroy(s);
    }
};

TEST(vault_completes_a_stopped_rotation) {
    std::string d = temp_dir();
    auto sealer = test_sealer(d);
    Id16 pad = random_id();
    KeyTable t0 = random_table(3);
    FlakySealer flaky(*sealer);
    {
        Vault v(flaky, d);
        v.open();
        v.save_table(pad, t0);
        flaky.destroys = 0;
        flaky.fail_destroy_at = 1;  // the destroy of the old key, after the tables were rewritten
        CHECK_THROWS(v.rotate());
    }
    CHECK(sealer->exists(SLOT_MASTER_0) && sealer->exists(SLOT_MASTER_1));
    flaky.fail_destroy_at = -1;
    Vault v(flaky, d);
    v.open();
    CHECK(v.generation() == 2);
    CHECK(sealer->exists(SLOT_MASTER_0) && !sealer->exists(SLOT_MASTER_1));
    KeyTable t = v.load_table(pad);
    CHECK(memcmp(t.keys.data(), t0.keys.data(), 96) == 0);
}

TEST(sealer_wrong_passphrase_and_panic_wipe) {
    std::string d = temp_dir();
    Id16 pad = random_id();
    {
        auto sealer = test_sealer(d, "correct horse");
        Vault v(*sealer, d);
        v.open();
        v.save_table(pad, random_table(2));
        v.db_key();
    }
    {
        auto wrong = test_sealer(d, "wrong horse");
        Vault v(*wrong, d);
        CHECK_THROWS(v.open());
    }
    auto sealer = test_sealer(d, "correct horse");
    Vault v(*sealer, d);
    v.open();
    v.wipe();
    CHECK(!sealer->exists(SLOT_MASTER_0) && !sealer->exists(SLOT_MASTER_1) && !sealer->exists(SLOT_DB_KEY));
    CHECK(!v.has_table(pad));
}

// ---------------------------------------------------------------------------
// Pad import and binding
// ---------------------------------------------------------------------------

struct Imported {
    std::string dir = temp_dir(), media = dir + "/media.img";
    std::unique_ptr<Sealer> sealer = test_sealer(dir);
    Vault vault{*sealer, dir};
    PadHeader h;
    Bytes raw;  // the pad data before binding
    explicit Imported(unsigned mib = 3) {
        vault.open();
        h = make_pad(random_id(), random_id(), mib, media, "");
        raw = read_at(media, h.data_off(), h.pad_len);
    }
    void run(const std::function<bool(uint64_t, uint64_t)>& progress = nullptr) {
        Media m(media);
        PadStore::import(m, vault, progress);
    }
    std::unique_ptr<PadStore> store() {
        auto m = std::make_shared<Media>(media);
        return std::make_unique<PadStore>(m, PadStore::read_header(*m), vault);
    }
    void check_all_slots_readable() {
        auto s = store();
        SecureBuf buf(SLOT_SIZE);
        for (int half = 0; half < 2; half++)
            for (uint64_t i = 0; i < h.slots(); i += 7) {
                s->read(half, i, 0, SLOT_SIZE, buf.data());
                CHECK(memcmp(buf.data(), raw.data() + half * h.half_len() + i * SLOT_SIZE, SLOT_SIZE) == 0);
            }
    }
};

TEST(import_binds_the_pad) {
    Imported p;
    p.run();
    // The media has no raw pad bytes, no check table and no pad hash.
    Bytes bound = read_at(p.media, p.h.data_off(), p.h.pad_len);
    for (uint64_t c = 0; c < p.h.n_chunks(); c++)
        CHECK(memcmp(bound.data() + c * CHUNK_SIZE, p.raw.data() + c * CHUNK_SIZE, 4096) != 0);
    Bytes table = read_at(p.media, p.h.table_off(), 32 * p.h.n_chunks());
    CHECK(sodium_is_zero(table.data(), table.size()));
    Media m(p.media);
    PadHeader bh = PadStore::read_header(m);
    CHECK(bh.state == PAD_BOUND);
    CHECK(sodium_is_zero(bh.pad_hash.data(), 32));
    p.check_all_slots_readable();
    // Reads that cross a chunk border and start inside a cipher block.
    auto s = p.store();
    uint64_t slot = CHUNK_SIZE / SLOT_SIZE;  // this slot crosses the first chunk border
    SecureBuf part(100);
    s->read(0, slot, 37, 100, part.data());
    CHECK(memcmp(part.data(), p.raw.data() + slot * SLOT_SIZE + 37, 100) == 0);
}

TEST(import_continues_after_cancel_and_torn_write) {
    Imported p(4);
    // Cancel after two chunks.
    CHECK_THROWS(p.run([](uint64_t done, uint64_t) { return done < 2 * CHUNK_SIZE; }));
    CHECK(p.vault.has_table(p.h.pad_id));
    // Simulate a write that a power loss stopped in chunk 2: the first
    // 300,000 bytes are bound, the others are raw.
    KeyTable t = p.vault.load_table(p.h.pad_id);
    CHECK(t.state == TABLE_IMPORTING);
    uint8_t nonce[24] = {0};
    put_le64(nonce, 2);
    // A border on a 512-byte sector limit of the media.
    uint64_t pos = p.h.data_off() + 2 * CHUNK_SIZE;
    size_t torn = size_t(512 - pos % 512) + 512 * 585;
    Bytes enc(torn);
    crypto_stream_xchacha20_xor_ic(enc.data(), p.raw.data() + 2 * CHUNK_SIZE, torn, nonce, 0, t.key(2));
    write_at(p.media, pos, enc.data(), torn);
    p.run();
    p.check_all_slots_readable();
    p.run();  // one more run changes nothing
    p.check_all_slots_readable();
}

TEST(import_rejects_a_corrupt_chunk) {
    Imported p;
    uint8_t x = p.raw[CHUNK_SIZE + 5] ^ 0x40;
    write_at(p.media, p.h.data_off() + CHUNK_SIZE + 5, &x, 1);
    CHECK_THROWS(p.run());
    CHECK(!p.vault.has_table(p.h.pad_id));  // no keys: the pad cannot be used
    CHECK_THROWS(p.store());
}

TEST(import_rejects_a_wrong_pad_hash) {
    Imported p;
    uint8_t x = 0xAA;
    write_at(p.media, 68, &x, 1);  // the pad hash in the header
    CHECK_THROWS(p.run());
    CHECK(!p.vault.has_table(p.h.pad_id));
}

TEST(import_rejects_a_bad_header) {
    Imported p;
    write_at(p.media, 0, reinterpret_cast<const uint8_t*>("NOPE"), 4);
    CHECK_THROWS(p.run());
    Bytes after = read_at(p.media, p.h.data_off(), p.h.pad_len);
    CHECK(after == p.raw);  // the media is not changed
    std::string small = p.dir + "/small";
    write_at(small, 0, reinterpret_cast<const uint8_t*>("OTP1"), 4);
    Media m(small);
    CHECK_THROWS(PadStore::read_header(m));
}

TEST(bound_media_cannot_be_read_on_a_second_computer) {
    Imported p;
    p.run();
    // A second computer: a different sealer state and vault.
    std::string d2 = temp_dir();
    auto sealer2 = test_sealer(d2);
    Vault vault2(*sealer2, d2);
    vault2.open();
    auto m = std::make_shared<Media>(p.media);
    PadHeader bh = PadStore::read_header(*m);
    CHECK_THROWS(PadStore(m, bh, vault2));          // no key table
    CHECK_THROWS(PadStore::import(*m, vault2, nullptr));  // and it cannot be imported again
    // The thief also copies the key table file. It is sealed to computer 1.
    copy_file(p.dir + "/pads/" + hex(p.h.pad_id) + ".keys", d2 + "/pads/" + hex(p.h.pad_id) + ".keys");
    CHECK_THROWS(PadStore(m, bh, vault2));
    // The first computer can still read it.
    p.check_all_slots_readable();
}

TEST(shredded_chunk_cannot_be_decrypted) {
    Imported p(3);
    p.run();
    std::string table_path = p.dir + "/pads/" + hex(p.h.pad_id) + ".keys";
    Bytes table_before = read_file(table_path);
    uint64_t slot_ct_off = p.h.data_off() + 5 * SLOT_SIZE;
    Bytes ct_before = read_at(p.media, slot_ct_off, SLOT_SIZE);
    {
        auto s = p.store();
        SecureBuf buf(SLOT_SIZE);
        // Half A, slots 0..253 cover all of chunk 0 (254 * 4144 > 1 MiB).
        uint64_t n = CHUNK_SIZE / SLOT_SIZE + 1;
        for (uint64_t i = 0; i + 1 < n; i++) s->shred(0, i);
        CHECK_THROWS(s->read(0, 5, 0, SLOT_SIZE, buf.data()));  // a shredded slot gives no bytes
        s->release(n - 1, 0);
        // Chunk 0 still has one unused slot: the key stays.
        s->read(0, n - 1, 0, SLOT_SIZE, buf.data());
        CHECK(memcmp(buf.data(), p.raw.data() + (n - 1) * SLOT_SIZE, SLOT_SIZE) == 0);
        s->shred(0, n - 1);
        s->release(n, 0);
        KeyTable t = p.vault.load_table(p.h.pad_id);
        CHECK(!t.has_key(0) && t.has_key(1));  // key deleted
        s->read(0, n, 0, SLOT_SIZE, buf.data());                // the next chunk is not affected
        CHECK(memcmp(buf.data(), p.raw.data() + n * SLOT_SIZE, SLOT_SIZE) == 0);
        s->read(1, 0, 0, SLOT_SIZE, buf.data());                // half B is not affected
    }
    // The used bytes on the media are zero.
    Bytes now = read_at(p.media, slot_ct_off, SLOT_SIZE);
    CHECK(sodium_is_zero(now.data(), now.size()));
    // After the master key rotation, an attacker who has an old copy of the
    // key table and the old ciphertext still cannot decrypt the chunk.
    p.vault.rotate();
    write_file_atomic(table_path, table_before.data(), table_before.size());
    write_at(p.media, slot_ct_off, ct_before.data(), ct_before.size());
    CHECK_THROWS(p.store());
}

TEST(release_at_the_end_of_the_pad) {
    Imported p(2);
    p.run();
    auto s = p.store();
    s->release(p.h.slots(), p.h.slots());  // all slots used: all keys go
    SecureBuf buf(16);
    CHECK_THROWS(s->read(0, 0, 0, 16, buf.data()));
    CHECK_THROWS(s->read(1, p.h.slots() - 1, 0, 16, buf.data()));
    KeyTable t = p.vault.load_table(p.h.pad_id);
    CHECK(sodium_is_zero(t.keys.data(), t.keys.size()));
}

// ---------------------------------------------------------------------------
// TPM 2.0 sealer, with the swtpm software TPM. Set DCYPHER_TEST_SWTPM to the
// swtpm program to run this test.
// ---------------------------------------------------------------------------

struct Swtpm {
    pid_t pid = -1;
    int port;
    std::string state = temp_dir();
    explicit Swtpm(int p) : port(p) {
        const char* bin = getenv("DCYPHER_TEST_SWTPM");
        pid = fork();
        if (pid == 0) {
            std::string server = "type=tcp,port=" + std::to_string(port);
            std::string ctrl = "type=tcp,port=" + std::to_string(port + 1);
            std::string st = "dir=" + state;
            execl(bin, bin, "socket", "--tpm2", "--server", server.c_str(), "--ctrl", ctrl.c_str(), "--tpmstate",
                  st.c_str(), "--flags", "not-need-init", static_cast<char*>(nullptr));
            _exit(127);
        }
        usleep(500000);
    }
    ~Swtpm() {
        if (pid > 0) {
            kill(pid, SIGTERM);
            waitpid(pid, nullptr, 0);
        }
    }
    std::string tcti() const { return "swtpm:host=127.0.0.1,port=" + std::to_string(port); }
};

TEST(tpm_sealer_with_software_tpm) {
    if (!getenv("DCYPHER_TEST_SWTPM") || !tpm_supported()) {
        std::cout << "      (skipped: set DCYPHER_TEST_SWTPM to run)" << std::endl;
        return;
    }
    int port = 23000 + int(getpid() % 2000) * 2;
    Swtpm tpm(port);
    uint8_t secret[44];
    randombytes_buf(secret, sizeof secret);
    {
        auto s = make_tpm_sealer(tpm.tcti(), SecureBuf());
        CHECK(!s->exists(0));
        s->store(0, secret, sizeof secret);
        CHECK(s->exists(0));
        CHECK_THROWS(s->store(0, secret, sizeof secret));  // the slot is in use
    }
    {
        auto s = make_tpm_sealer(tpm.tcti(), SecureBuf());  // a new connection: the secret is in the TPM
        SecureBuf got = s->load(0);
        CHECK(got.size() == sizeof secret && memcmp(got.data(), secret, sizeof secret) == 0);
        s->destroy(0);
        CHECK(!s->exists(0));
        CHECK_THROWS(s->load(0));
        s->destroy(0);  // ok if absent
    }
    // A passphrase as a second factor: the TPM refuses the wrong one.
    std::string d = temp_dir();
    {
        auto s = make_tpm_sealer(tpm.tcti(), derive_passphrase_key(d, "right one", PwParams::test()));
        s->store(1, secret, 32);
    }
    {
        auto s = make_tpm_sealer(tpm.tcti(), derive_passphrase_key(d, "wrong one", PwParams::test()));
        CHECK_THROWS(s->load(1));
    }
    {
        auto s = make_tpm_sealer(tpm.tcti(), derive_passphrase_key(d, "right one", PwParams::test()));
        CHECK(s->load(1).size() == 32);
        s->destroy(1);
    }
    // The full vault on the TPM, then the same files with a different TPM.
    Id16 pad = random_id();
    KeyTable t0 = random_table(4);
    {
        auto s = make_tpm_sealer(tpm.tcti(), SecureBuf());
        Vault v(*s, d);
        v.open();
        v.save_table(pad, t0);
        v.rotate();
        KeyTable t = v.load_table(pad);
        CHECK(memcmp(t.keys.data(), t0.keys.data(), 128) == 0);
    }
    Swtpm other(port + 2);  // a second computer
    auto s2 = make_tpm_sealer(other.tcti(), SecureBuf());
    Vault v2(*s2, d);
    v2.open();  // no master key in this TPM: a new one is made
    CHECK_THROWS(v2.load_table(pad));
}

// The basic test-pad generator must give exactly the ChaCha20 keystream, also
// when it is read in odd-sized pieces across block edges.
TEST(prng_is_the_chacha20_keystream) {
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = uint8_t(i * 7 + 1);
    const size_t n = (1u << 20) + 77;
    Bytes want(n), got(n);
    uint8_t nonce[crypto_stream_chacha20_NONCEBYTES] = {};
    crypto_stream_chacha20(want.data(), n, nonce, seed);
    ChaChaPrng g(seed);
    size_t off = 0, step = 1;
    while (off < n) {
        size_t take = std::min(step, n - off);
        g.fill(got.data() + off, take);
        off += take;
        step = step * 3 % 1000 + 1;
    }
    CHECK(want == got);
    seed[31] ^= 1;  // a one-bit change in the seed gives a different stream
    ChaChaPrng h(seed);
    Bytes other(64);
    h.fill(other.data(), 64);
    CHECK(memcmp(other.data(), want.data(), 64) != 0);
}
