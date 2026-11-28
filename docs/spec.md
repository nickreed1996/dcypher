# Design Spec: Secure 1-to-1 Text Messenger

Nov 24, 2026 · @User

## 1. Purpose and scope

This system sends encrypted text messages between two computers with a one-time pad (OTP). Each pad is a 64 to 128 GB block of true random bytes on a USB flash drive or microSD card. The users exchange the pad media in person. The sender XORs each message with unused pad bytes. Only the two computers that hold the pad can read a message.

This spec uses Simplified Technical English (ASD-STE100) style where possible. "Must" is a requirement. "Should" is a recommendation.

### In scope

- Linux desktop and laptop computers only. All encryption and decryption happens on a computer.
- An optional mobile companion: a small dedicated device (Raspberry Pi Zero 2 W first; later boards based on CM4 or CM5) that does the encryption. A phone may give it network access only (Section 3.2).
- 1-to-1 conversations only.
- Plain text messages only (UTF-8). Every message is a fixed 4,096 bytes on the wire.
- One pad per contact, held by the desktop. A companion uses only a desktop-companion pad (Section 3.3).
- Pad import from removable media, pad tracking, and erasure of used pad bytes.
- A one-time authenticator on each message, with its key taken from the pad.
- Delivery receipts (sent, delivered). Read receipts are optional and off by default.
- Disappearing messages (a timer per conversation).
- A pad-remaining display.

### Not in scope (non-goals)

- Pad generation. The user's dedicated hardware makes the pads. This spec defines only the pad media format that the client reads (Section 4.2).
- Encryption or decryption on a phone (iPhone or Android).
- Group messages.
- Photos, video, audio, files, stickers, or link previews.
- Voice or video calls.
- Remote pairing. Users cannot share a pad over the network.
- Message backup to a cloud service.

### Design rules

1. **Never use a pad byte twice.** The full design protects this rule.
2. Each feature that we remove also removes attack surface. Do not add a feature unless it has a clear security review.

## 2. Threat model and security goals

If the pad is truly random, secret, and used once, no attacker can read a message, even with unlimited computing power. The main risks move from the network to the pad itself: how you make it, move it, store it, and erase it.

### Attackers

| Attacker | Capability | Defense |
| --- | --- | --- |
| Network observer | Reads and records all traffic | OTP ciphertext gives no information about content; padding hides length |
| Malicious or hacked server | Reads stored data; drops, delays, changes, or replays messages | One-time MAC detects changes; used address tags are deleted, so replays fail |
| Harvest-now, decrypt-later (quantum) | Records traffic now; uses a quantum computer later | OTP security does not depend on any hard math problem |
| Pad-exchange interceptor | Watches or taps the pad transfer | Hand over the pad media in person; never send a pad over a network |
| Device thief | Has the computer, the companion device, or the pad media | Used pad bytes are shredded (past messages safe); pad media is bound to one computer (Section 8); app lock; panic wipe |
| Impostor | Tries to act as a contact | Cannot make a valid MAC without the pad |
| Weak random source | A biased or predictable generator | Out of scope: the user's dedicated pad hardware must give true random bytes |

### Security goals

1. **Confidentiality (perfect secrecy).** The ciphertext gives no information about the plaintext, if the four pad conditions in Section 4.1 are true.
2. **Integrity and authenticity.** The recipient detects any change. Only the pad holder can make a valid tag.
3. **Forward secrecy.** The app erases each pad byte after use. A later theft of the computer or pad media does not expose past messages.
4. **No post-compromise recovery.** If an attacker copies the unused pad, the attacker can read and forge all future messages on that pad. The only fix is a new pad, exchanged in person.
5. **Post-quantum protection.** Yes, without conditions on computing power.
6. **Metadata minimization.** The server knows as little as possible about who talks to whom, and when.

### Out of scope

- Malware with full control of an unlocked device.
- A user who shows a screen to another person or takes a screenshot.
- Traffic analysis by a global passive attacker. Section 7 reduces this risk but does not remove it.

## 3. System architecture

The system has three parts: two desktop clients and one relay server. The pad travels on removable media, handed over in person. The server only queues ciphertext. It never sees a pad or a key.

&#91;embedded content: system architecture · 2 clients, 1 relay server\]

Each user inserts the pad media into the computer. Computer A XORs a message with unused pad bytes, adds a one-time tag, and sends it to the queue. The server sends it on Computer B's open connection. Computer B checks the tag, decrypts, and shreds the used pad bytes.

### 3.1 Components

| Component | Responsibility |
| --- | --- |
| Pad generator (user's dedicated hardware) | Makes the pad and writes it to two media (out of scope; format in Section 4.2) |
| Desktop UI | Screens and input only; no cryptography |
| XOR + MAC engine | Pad offsets, XOR, Poly1305 tags, padding, parsing |
| Pad media (USB flash drive or microSD) | The pad, bound to one computer (Section 8.1) |
| TPM 2.0 | Seals the master key for the chunk key table |
| SQLCipher database | Messages, contacts, offsets (encrypted) |
| Relay server | Message queue, address-tag check, rate limits |

### 3.2 Mobile companion device (optional)

A small dedicated device runs the same XOR + MAC engine for mobile use. A phone gives it network access only.

- **Board:** Raspberry Pi Zero 2 W for version 1: quad-core Cortex-A53 at 1 GHz, 512 MB RAM, 2.4 GHz Wi-Fi, Bluetooth 4.2, one USB 2.0 OTG port, and one microSD slot ([Raspberry Pi](https://www.raspberrypi.com/news/new-raspberry-pi-zero-2-w-2/)). Later versions can use a custom carrier board for a Compute Module 4 or 5, and then a fully dedicated design.
- **Pad storage:** The Zero 2 W has one data USB port. Put the pad on the microSD card in a partition apart from the OS, or put it on a USB drive and use Wi-Fi for the network.
- **Network:** Connect through the phone's Wi-Fi hotspot or Bluetooth PAN. The phone sees only TLS traffic.
- **Display and keyboard:** The companion must have its own small display and keyboard. If the phone shows the messages, the phone sees plaintext and the design fails.
- **Binding:** The Pi has no TPM. Bind the pad with a passphrase (Argon2id), or add an external secure element. Do not use swap.
- **Pads:** The companion holds only the desktop-companion pad (Section 3.3).

### 3.3 Desktop plus companion (relay mode)

The desktop is the user's primary client and holds all contact pads. The companion holds one pad only: the desktop-companion pad. Contacts do not need pads for the companion.

**Inbound message:**

1. A contact's message arrives at the desktop. The desktop decrypts it with the contact pad.
2. The desktop encrypts the text again with the desktop-companion pad and sends it to the companion.
3. The companion decrypts and shows it.

**Outbound message:**

1. The companion encrypts the reply with the desktop-companion pad. The payload includes the local contact ID. The companion sends it to the desktop.
2. The desktop decrypts it, encrypts it again with that contact's pad, and sends it to the server.

**Rules:**

- The desktop-companion pad follows all rules in Section 4 (halves, fixed size, one-time tags).
- The user sets up the desktop-companion link (for example, WireGuard to the home network, or the same relay server). The OTP and tag protect the content on any link. The link protects only metadata.
- Add a payload type RELAY with a `contact_id` field (Section 6.1).
- The desktop must stay online for the companion to work.
- The desktop sends "delivered" when it receives a message. Read receipts, if on, go when the companion shows the message.
- **Benefit:** If the companion is lost, only the desktop-companion pad is exposed. The user destroys that pad on the desktop. All contact pads stay safe.
- **Cost:** Each relayed message uses bytes from two pads. The desktop sees all plaintext, which is acceptable because it is the user's own computer.

## 4. One-time pad design

The sender XORs each message with unused pad bytes and adds a one-time Poly1305 tag. The tag key also comes from the pad. No pad byte is used twice.

### 4.1 Conditions for perfect secrecy

The OTP is secure only when all four conditions are true:

1. The pad bytes are truly random (from a physical entropy source).
2. The pad is at least as long as all the data that it encrypts.
3. No pad byte is used twice, in either direction.
4. Only the two users have the pad.

If one condition fails, the security fails. For example, if two messages use the same pad bytes, an attacker XORs the two ciphertexts and gets m1 XOR m2. This often shows both messages.

### 4.2 Pad media format (interface to the pad generator)

The user's dedicated hardware makes the pads; this spec does not cover generation. The generator must write the same pad to two media and keep no copy. The client reads the media in this layout:

| Region | Size | Contents |
| --- | --- | --- |
| Header | 4,096 bytes | Magic `OTP1`; format version; pad ID (16 bytes); pad data length; account IDs of user A and user B (16 bytes each); chunk size (1 MiB); SHA-256 of the full pad data |
| Chunk check table | 32 bytes per 1 MiB chunk (about 3.9 MB for 128 GB) | SHA-256 of each pad chunk, to find media corruption |
| Pad data, half A | Half of pad data | User A sends with these bytes |
| Pad data, half B | Half of pad data | User B sends with these bytes |

- The generator should write the media as a raw block device, with no file system. A file system adds metadata and journal copies.
- The check table is a computational hash of the pad. It does not give a practical attack, but the client must delete it after import (Section 8.1).

### 4.3 Pad layout and size

The user with the lower account ID is user A. Each user sends only from its own half. Thus the two users never use the same bytes, even when they send at the same time.

Each half is a row of fixed 4,144-byte slots. Slot i starts at byte i × 4,144 of the half. One message uses one slot:

| Bytes in slot | Size | Use |
| --- | --- | --- |
| 0 to 15 | 16 bytes | Address tag (Section 7.4) |
| 16 to 47 | 32 bytes | Poly1305 tag key |
| 48 to 4,143 | 4,096 bytes | XOR key for the ciphertext |

With pads this large, fixed-size messages cost little and hide all length information.

| Pad size | Each direction | Slots (messages) per direction | Years at 1,000 messages per day per direction |
| --- | --- | --- | --- |
| 64 GB | 32 GB | 7,722,007 | About 21 |
| 128 GB | 64 GB | 15,444,015 | About 42 |

Sizes are decimal gigabytes (10^9 bytes). A "128 GB" card holds a little less in practice; the header gives the exact pad length.

### 4.4 Encrypt (sender)

1. Pad the encoded payload to exactly 4,096 bytes.
2. Read the next send slot index i. Take the address tag a = slot\[0, 16), k\_mac = slot\[16, 48), and k\_enc = slot\[48, 4144).
3. Write i + 1 to storage and flush it (fsync) **before** you send. A crash can then skip a slot but can never reuse one.
4. Compute c = p XOR k\_enc.
5. Compute tag = Poly1305(k\_mac, a || c).
6. Shred the slot (Section 8.1).
7. Send recipient\_id || a || c || tag.

### 4.5 Decrypt (receiver)

1. Look up the address tag a in the receive table (Section 7.4). If it is not there, reject the message. The table entry gives the contact and the slot index i.
2. Verify the tag with k\_mac from slot i, in constant time. If the tag is bad, reject the message and **do not** shred the slot. (A forger must not be able to burn the pad.)
3. XOR to decrypt, remove the padding, and parse.
4. Shred slot i and remove a from the table. Add the address tag of the next slot past the window to the table and to the server set.
5. Messages can arrive out of order. The window holds the next 64 slots for each contact. Shred a skipped slot after 30 days (the server queue limit).

### 4.6 Why Poly1305

XOR alone gives no integrity. If an attacker flips a ciphertext bit, the same plaintext bit flips. Poly1305 with a fresh random key for each message is a one-time authenticator. Its security does not depend on attacker computing power; only the number of forgery attempts and the message length count ([Bernstein, lib1305 security notes](https://lib1305.cr.yp.to/security.html)). For an L-byte message, one forgery attempt succeeds with probability at most 8⌈L/16⌉ / 2^106. For a 4,096-byte message, this is 2^-95. The guarantee fails if a key is used for two messages, so each tag key comes from unused pad bytes.

Use libsodium `crypto_onetimeauth` (Poly1305, 32-byte key, 16-byte tag). libsodium has the ISC license and a C API, so the C/C++ core calls it directly.

### 4.7 Primitives

| Function | Primitive |
| --- | --- |
| Message encryption | XOR with pad bytes |
| Message authentication | Poly1305 one-time authenticator, key from pad |
| Pad at rest | XChaCha20 per 1 MiB chunk; chunk keys sealed to the computer's TPM 2.0 (Section 8) |
| Local database | SQLCipher (AES-256) |
| Transport to server | TLS 1.3 |

## 5. Identity, pairing, and pad exchange

Two users can talk only after they hand over pad media in person. The pad is also the identity: only a pad holder can make a valid tag. Thus there are no safety numbers and no key-change warnings.

### 5.1 Account creation

1. The client makes a random 128-bit account ID and registers it with the server.
2. The user picks a display name. The name stays on the computer. It goes to contacts only inside encrypted messages.
3. The server rate-limits new accounts (for example, a proof-of-work) to stop spam.

### 5.2 Pairing (in person)

1. The two users give their account IDs to the pad generator. It writes the same pad to two media (Section 4.2).
2. Each user takes one medium. Each user reads the 6-word check code from the generator display or label. (The code is the first 6 words of the header pad hash.)
3. At home, the user inserts the medium. The client reads the header and shows the same 6-word code. If it is different, the user must not use the pad.
4. The client imports and binds the pad to that computer (Section 8.1). Then it uploads the first 64 incoming address tags to the server. Import reads every byte. At 90 MB/s, a 128 GB pad takes about 24 minutes.

### 5.3 Pad renewal

A 64 to 128 GB pad lasts decades for text (Section 4.3), so renewal is rare. The client still shows a warning at 10% remaining and stops sending at 0%.

### 5.4 Lost or stolen computer or media

- A user who loses a computer or bound media must tell each affected contact by another channel (for example, a call).
- Each contact clicks **Destroy pad**. The client shreds all unused pad bytes for that contact.
- Bound media alone is useless to a thief (Section 8.1). A thief who has the unlocked computer and the media can read future messages until the contact destroys the pad. Past messages stay safe because their pad bytes are shredded.

## 6. Message format and transport

All content goes inside the XOR-encrypted payload. The server sees only the recipient ID, a one-time address tag, the ciphertext, and the tag.

### 6.1 Inner payload (encrypted)

Encode with Protocol Buffers, then pad to exactly 4,096 bytes (Section 4.4). Fields:

| Field | Type | Notes |
| --- | --- | --- |
| `type` | enum | TEXT, DELIVERY\_RECEIPT, READ\_RECEIPT, TIMER\_UPDATE, PROFILE\_UPDATE, RELAY (desktop-companion only; adds \`contact\_id\`) |
| `message_id` | 16 bytes | Random; used for receipts and duplicate detection |
| `sent_at` | uint64 | Sender clock, milliseconds (display only; not trusted) |
| `body` | string | UTF-8 text; 4,000 bytes maximum, so the encoded payload fits in 4,096 bytes |
| `expire_seconds` | uint32 | Disappearing-message timer; 0 = off |

The client must reject a payload that has an unknown `type` or a `body` that is not valid UTF-8. The client must show text as plain text only. No Markdown, HTML, or link rendering.

### 6.2 Wire format (visible to server)

| Field | Size | Notes |
| --- | --- | --- |
| `recipient_id` | 16 bytes | Routing only |
| `address_tag` | 16 bytes | One-time value from the slot; server delivery check and receiver lookup (Section 7.4) |
| `ciphertext` | 4,096 bytes (fixed) | p XOR k\_enc |
| `tag` | 16 bytes | Poly1305 over address\_tag and ciphertext |

### 6.3 Transport

- Client to server: WebSocket over TLS 1.3 only. Pin the server certificate public key in the app.
- The server queues each message until the recipient fetches it. Then the server deletes it.
- Undelivered messages expire on the server after 30 days.
- The client keeps one WebSocket open while it runs. The server sends new messages on that connection. There are no phone push notifications.

## 7. Server design and metadata minimization

The server is a simple relay. It holds no keys and no pads. It must keep the minimum data for the minimum time.

### 7.1 Server functions

1. Queue messages until the recipient fetches them.
2. Check each address tag against the recipient's pending set, and rate-limit senders.
3. Send queued messages to connected clients.

### 7.2 Data the server keeps

| Data | Kept? | Retention |
| --- | --- | --- |
| Account ID; pending address tags (about 64 per contact, mixed together) | Yes | Life of account |
| Queued messages | Yes | Until fetched, maximum 30 days |
| Sender of a message | No | Not stored |
| IP addresses | No | Do not log |
| Contact lists, pads, keys | No | Never on server |

### 7.3 Sealed sender and spam control

The envelope has no sender field and no fixed token. The receiver learns the sender from the address tag lookup, and the Poly1305 tag proves it. For spam control, the server accepts a message only if its address tag is in the recipient's pending set (Section 7.4). The server does not learn which contact a tag belongs to.

### 7.4 Header protection: one-time address tags

Version 1 uses one-time address tags instead of a clear-text header. A clear-text header would need pad ID, direction, and offset, so that the receiver can find the tag key. The table shows what those fields would leak:

| Clear-text field | What the server learns |
| --- | --- |
| `pad_id` | Which messages belong to the same conversation, for its full life |
| `direction` | Which side sent each message |
| `offset` | Message count and order in each direction |
| `delivery_token` (a fixed spam-control token) | A fixed value per sender, so it also links that sender's messages |

The server still cannot read content or see the sender account. But a server that links messages and watches timing and IP addresses can often find who talks to whom.

**Design**

1. Each message slot in a pad half becomes 4,144 bytes: a 16-byte address tag, the 32-byte tag key, and the 4,096-byte ciphertext. Slot i starts at byte i × 4,144.
2. The sender puts the slot's address tag in the envelope. No pad ID, direction, offset, or fixed token goes on the wire.
3. The receiver keeps a table of the address tags for the next 64 incoming slots of each contact. One lookup gives the contact and the slot index.
4. The receiver uploads its pending address tags to the server, mixed together for all contacts. The server delivers a message only if its address tag is in that set, then deletes the tag. This gives spam control without a fixed token.
5. After each valid message, the receiver adds the next slot's address tag to its table and to the server set.

New wire format: `recipient_id` (16) | `address_tag` (16) | `ciphertext` (4,096) | `tag` (16). The Poly1305 tag covers the address tag and the ciphertext.

- **Why it works:** Each address tag is 16 fresh random pad bytes, used once. Two address tags from the same pad are independent random values, so the server cannot link them. Like the pad, this does not depend on computing power.
- **Cost:** 16 pad bytes per message (0.4%). A 128 GB pad gives 15,444,015 messages per direction instead of 15,503,875.
- **Lost and replayed messages:** The 64-slot window covers gaps. A replayed message has an address tag that is already deleted, so the server and the receiver reject it.
- **What the server still learns:** The recipient account, the arrival time, the sender IP address (Tor can hide it), and the total messages each recipient gets. It cannot tell how they divide among contacts.
- **Rejected alternative:** Trial decryption. The envelope has no address tag, and the receiver tries the tag key of the next expected slots for every contact. It needs no tables, but it costs (contacts × window) tag checks per message, multiplies the forgery bound by the same factor, and still needs separate spam control.

### 7.5 Optional hardening

- Accept connections over Tor (onion service).
- Cover traffic (dummy messages at random intervals): not in version 1. With a 64 to 128 GB pad, one dummy message per minute costs less than 6 MB of pad per day (Section 4.3).
- Let users run their own server (self-hosting).

## 8. Client storage and device security

The pad stays on the removable media, bound to one computer. The media alone and the computer alone cannot read messages. The client works only while the pad media is inserted.

### 8.1 Pad import and binding

1. Read the header and check each chunk against the chunk check table.
2. For each 1 MiB chunk, make a random 256-bit chunk key. Encrypt the chunk with XChaCha20 and write it back to the same place on the media.
3. Store the chunk keys in a key table on the computer (about 122,000 entries for 128 GB; under 7 MB). Encrypt the key table with a master key sealed to the computer's TPM 2.0. An optional passphrase (Argon2id) can be a second factor.
4. Overwrite the chunk check table on the media.
5. **Shred used pad:** When all bytes in a chunk are used, delete its key from the table. Also overwrite the used bytes on the media with zeros (best effort).
6. **Rotate:** Every day, make a new master key, rewrite the key table, and delete the old master key from the TPM. Old copies of the table on the SSD then cannot be decrypted.

**Limits:**

- Flash media and SSDs keep old data in spare blocks (wear leveling). After binding, parts of the raw pad can stay in spare blocks on the media. A lab attacker with chip-level access could recover them. Keep the media in your physical control, and physically destroy it when the pad ends.
- Bytes in a partly used chunk stay readable through the chunk key until the chunk is fully used (about 250 messages).
- Binding uses normal (computational) encryption. Perfect secrecy covers messages on the network, not the stored pad.

### 8.2 Other device rules

- **Memory:** Lock pad buffers in RAM with `mlock`. Zero them after use (`sodium_memzero`). Disable core dumps (`prctl(PR_SET_DUMPABLE, 0)` and `RLIMIT_CORE` = 0).
- **Disk:** LUKS full-disk encryption with encrypted swap, or no swap.
- **TPM:** Seal the master key with the `tpm2-tss` library.
- **Database:** SQLCipher, with its key sealed to the TPM.
- **App lock:** Optional passphrase unlock. Lock after a user-set idle time.
- **Disappearing messages:** The timer starts when the recipient reads the message. Both clients delete the message row and run secure-delete on SQLCipher pages.
- **Screen capture:** Linux has no reliable way for an app to block screen capture. This is out of scope.
- **Notifications:** Desktop notifications show "New message" only. No sender and no text.
- **Clipboard:** Clear copied text after 60 seconds.
- **No backups:** Exclude the key table and database from backup tools.
- **Panic wipe:** Delete the key table, master key, and database at once. Without the chunk keys, the bound media is useless.

## 9. User interface

The desktop client has one main window and two dialogs. The main window has a contact list on the left and the open conversation on the right.

| View | Contents | Actions |
| --- | --- | --- |
| Main window, left | Contacts, newest first; last-message time; pad status icon | Select a contact; import a pad (+) |
| Main window, right | Text bubbles; status per message (sent, delivered); pad remaining; timer icon | Type and send; set timer; open contact details |
| Import pad dialog | Media selector; 6-word check code; import progress and time left | Confirm code matches; cancel |
| Settings dialog | App lock; default timer; read receipts on/off; Destroy pad (per contact); panic wipe | Change settings |

### UI rules

1. One text field and one Send button. No attach button. Enter sends; Shift+Enter adds a new line.
2. Show a byte counter near the limit (4,000 bytes).
3. If the pad media for a contact is not inserted, show "Insert pad media" and disable Send for that contact.
4. Show pad remaining as a percentage and as approximate messages left.
5. Full keyboard control and screen-reader labels on all controls (WCAG 2.2 AA).
6. Show a clear error if a message does not send. A retry resends the same ciphertext. The client must never encrypt different text with the same pad bytes.

## 10. Testing, open decisions, and references

### 10.1 Testing and assurance

- [ ] Pad-reuse test: kill the client at every step of Section 4.4. Confirm that no pad byte is ever used for two different messages.
- [ ] Both users send at the same time. Confirm that each uses only its own half.
- [ ] Tamper test: flip each bit of a test message. Confirm that the tag check rejects every change and that no pad bytes are shredded.
- [ ] Replay and reorder tests by a hostile server.
- [ ] Media tests: corrupt a chunk, remove the media during a send, and import a media with a bad header. Confirm safe failure.
- [ ] Binding test: confirm that bound media cannot be read on a second computer.
- [ ] Shredding test: confirm that a used chunk cannot be decrypted after its key is deleted and the master key is rotated.
- [ ] Memory test: confirm that no pad bytes or plaintext go to swap, crash dumps, or logs.
- [ ] Fuzz the media header, wire-format, and payload parsers.
- [ ] Independent security review before public release.

### 10.2 Open decisions

Decided for version 1:

| Topic | Decision |
| --- | --- |
| Operating system | Linux only |
| Client stack | C, C++, and C# |
| Companion device | Raspberry Pi Zero 2 W; later CM4 or CM5 carrier boards; maybe a fully dedicated design |
| Desktop plus companion | Relay mode through the desktop (Section 3.3) |
| Cover traffic | Not in version 1 |
| Header protection | One-time address tags (Section 7.4) |

Still open:

- [ ] **Language split:** Core engine in C or C++ (calls libsodium directly); UI in C++ (for example, Qt) or C# (for example, Avalonia on .NET)?
- [ ] **Desktop-companion link:** WireGuard to the home network, or through the relay server?

### 10.3 References

- C. E. Shannon, "Communication Theory of Secrecy Systems," *Bell System Technical Journal*, 1949 (proof of perfect secrecy for the one-time pad).
- [Poly1305 security notes](https://lib1305.cr.yp.to/security.html), D. J. Bernstein (lib1305).
- [The Poly1305-AES message-authentication code](https://cr.yp.to/mac.html), D. J. Bernstein, 2005.
- [libsodium: One-time authentication](https://doc.libsodium.org/advanced/poly1305).
- [Raspberry Pi Zero 2 W announcement and specifications](https://www.raspberrypi.com/news/new-raspberry-pi-zero-2-w-2/), Raspberry Pi, 2021.
