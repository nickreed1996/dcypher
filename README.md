# DCypher

A 1-to-1 text messenger for Linux that encrypts with a one-time pad. This is the implementation of
the design spec "Secure 1-to-1 Text Messenger" (Nov 24, 2026). Section numbers in this file and in
the source code refer to that spec.

**Status: not reviewed.** The spec requires an independent security review before public release
(Section 10.1). Do not use this for real secrets before that review.

## Parts

| Part | Directory | Program |
|---|---|---|
| Core engine (C++17, libsodium): pad format, binding, XOR + Poly1305, receive window, database | `core/` | library |
| TLS 1.3 + WebSocket transport, relay client | `net/` | library |
| Profile and session setup shared by both clients | `app/` | library |
| Relay server | `server/` | `dcypher-server` |
| Desktop GUI (Qt 6 Widgets, Section 9) | `gui/` | `dcypher-gui` |
| Terminal client for the desktop and the companion | `client/` | `dcypher` |
| Test pad writer (not a pad generator) | `tools/` | `dcypher-mkpad` |
| Tests (Section 10.1) | `tests/` | `dcypher-tests` |
| GUI smoke test | `gui/smoke_test.cpp` | `dcypher-gui-smoke` |

`proto/payload.proto` is the reference for the inner payload. `net/proto.h` defines the
client-server frames. `core/pad_format.h` defines the byte layout of the pad media header.

## Build

```sh
sudo apt install build-essential cmake ninja-build libsodium-dev libsqlcipher-dev libssl-dev libtss2-dev \
                 qt6-base-dev libgl-dev swtpm swtpm-tools
cmake -S . -B build -G Ninja
ninja -C build
```

If tpm2-tss is not found, the build has no TPM sealer and CMake prints a warning. That build is
correct only for the companion device. If Qt 6 is not found, the build has no GUI (`dcypher-gui`) and
CMake prints a warning.

## Test

```sh
build/dcypher-tests                # all 52 tests, about 1 minute
build/dcypher-tests tamper         # tests whose name contains "tamper"
build/dcypher-tests "" 0/4         # shard 0 of 4, to run shards in parallel
DCYPHER_TEST_SWTPM=/usr/bin/swtpm build/dcypher-tests tpm   # TPM sealer with a software TPM
QT_QPA_PLATFORM=offscreen build/dcypher-gui-smoke [DIR]     # the GUI end to end; DIR gets screenshots
```

The GUI smoke test runs a relay server and two GUI clients in one process. It makes a profile in
the setup dialog, tries a wrong passphrase, imports pads through the import dialog (with the check
code confirmation), sends messages with the keyboard, and checks delivery, plain-text display, the
byte counter and the "Insert pad media" state.

The tests skip the flush-to-disk calls (fsync) so that the run time does not depend on the disk.
They stop processes; they do not cut the power. `DCYPHER_TEST_FSYNC=1` keeps the calls.

Section 10.1 item | Test
---|---
Pad reuse, kill at every step of 4.4 | `pad_reuse_kill_at_every_step`, `database_rollback_does_not_reuse_pad_bytes`
Both users send at the same time | `both_users_send_at_the_same_time`
Tamper, each bit | `tamper_flip_each_bit`, `forged_message_does_not_block_the_true_message`
Replay and reorder by a hostile server | `replay_is_rejected`, `reordered_messages_are_accepted`, `window_of_64_and_retry_with_the_same_ciphertext`, `skipped_slot_is_shredded_after_30_days`
Media: corrupt chunk, removal, bad header | `import_rejects_*`, `import_continues_after_cancel_and_torn_write`, `media_removed_fails_safe`
Binding | `bound_media_cannot_be_read_on_a_second_computer`, `tpm_sealer_with_software_tpm`
Shredding | `shredded_chunk_cannot_be_decrypted`, `chunk_key_is_deleted_when_the_chunk_is_used`, `vault_tables_and_rotation`
Memory | `process_is_hardened` (partial: see below)
Parsers | `header_rejects_bad_input`, `payload_fuzz`, `delivery_fuzz`, `net_server_survives_garbage` (random mutation, not coverage-guided)
Independent security review | not done

## Run

Server (self-hosted, Section 7.5):

```sh
dcypher-server --gen-cert relay.example.org --cert cert.pem --key key.pem   # prints the key pin
dcypher-server --cert cert.pem --key key.pem --db relay.db --port 8443
```

Desktop GUI. The first start shows a setup dialog: device role, key storage (TPM, TPM and a
passphrase, or a passphrase only), and the server and pin. Later starts ask for the passphrase, if
the profile has one:

```sh
dcypher-gui                         # profile in ~/.dcypher
dcypher-gui --profile DIR --tcti device:/dev/tpmrm0
```

Use **+** (Ctrl+N) to import a pad. The import dialog shows the 6-word check code and imports only
after you confirm that it matches. Settings (Ctrl+,) has the display name, the account ID, read
receipts, the default timer, the idle lock, the server, Destroy pad and the panic wipe. Help >
Keyboard shortcuts lists all keys.

Terminal client. The first start makes the account and stores the server and the pin:

```sh
dcypher --profile ~/.dcypher --server relay.example.org:8443 --pin <64 hex characters>
dcypher --profile ~/.dcypher --app-lock ...     # TPM and a passphrase (second factor, app lock)
dcypher --profile ~/.dcypher --socks 127.0.0.1:9050 ...   # through Tor
```

`/status` shows the account ID. Give the two account IDs to the pad generator, exchange the media
in person, then use `/import /dev/disk/by-id/usb-... NAME`. The client shows the 6-word check
code and binds the pad only after you confirm it. `/help` lists all commands.

Companion device (Section 3.2, 3.3): `dcypher --profile DIR --companion ...` on the device, and
`/import-link PATH` on both the desktop and the companion for the desktop-companion pad.

To try the system with no pad hardware: `dcypher-mkpad ID_1 ID_2 SIZE_MIB out1.img out2.img`
writes two pad images. This tool uses the operating system random generator. It is for tests only.

The client needs read and write access to the pad device, and enough locked memory for the key
tables (about 4 MB for each 128 GB pad): raise `RLIMIT_MEMLOCK` or give `CAP_IPC_LOCK`.

## Decisions that the spec left open

These are the decisions in this implementation. Each one is in one place and can change.

| Topic | Decision | Reason |
|---|---|---|
| Language split (10.2) | Core, transport, server and GUI in C++17. GUI in Qt 6 Widgets. | Qt links the engine directly with no extra layer or runtime, and has mature keyboard and AT-SPI screen-reader support on Linux. The engine (`Messenger`) has no UI code; the GUI and the terminal client are two front ends on it. |
| Device role | Stored in the profile (`role` file) when the profile is made. | Before, the role came only from the `--companion` start option, so a companion profile could be opened as a desktop by mistake. |
| Server queue full | The server keeps the address tag and answers "queue full". | The sender retries the same ciphertext later. If the server deleted the tag, every retry would fail and the message would be lost. |
| Desktop-companion link (10.2) | Through the relay server. | It needs no extra network setup. A WireGuard link to a self-hosted relay also works with no code change. |
| Media header byte layout (4.2) | See `core/pad_format.h`. Adds a 1-byte state field (raw / bound). | The spec lists the fields but not the offsets. The generator must write state 0. |
| 6-word check code (5.2) | First 66 bits of the pad hash, 11 bits for each word, BIP-0039 English list. | The spec does not name a word list. The generator must use the same list. |
| Padding (4.4) | 2-byte big-endian length, payload, zero bytes. | Needed to remove the padding with no ambiguity. |
| Account token (5.1) | The client makes a random 256-bit token at registration; the server stores its hash and requires it at login. | Without it, any person who knows an account ID could fetch and delete that account's queue. |
| Fetch (6.3) | The server deletes a queued message when the client acknowledges it. | A crash between delivery and storage must not lose a message. |
| Pad hash after import (8.1) | The client also sets the pad hash in the header to zero. | It is a hash of the pad, like the check table. |
| Sender's disappearing timer (8.2) | Starts at send time; starts again at the read time if a read receipt comes. | Read receipts are off by default, so the sender usually cannot know the read time. |
| Master key in the TPM (8.1) | A TPM NV index, removed with `NV_UndefineSpace` at rotation. | "Delete the old master key from the TPM" needs the TPM to forget the key. A sealed blob on disk cannot give that. |

## Not done, or different from the spec

- **Accessibility (Section 9 rule 5).** The GUI has keyboard control for all functions, accessible
  names on all controls, and status in text as well as color. It was not tested with a screen
  reader (Orca), and there is no WCAG 2.2 AA audit.
- **Terminal client.** Shift+Enter is not available in a line terminal: end a line with `\` to add
  a new line.
- **Plaintext in GUI memory.** Message text in the GUI is in Qt strings in normal memory (see
  Memory below). Passphrase fields are cleared after use, but Qt can keep copies.
- **Database rollback.** If the user restores an old copy of the profile (against the "no backups"
  rule), the client skips each send slot that is already zero on the media, so no pad byte is used
  again. The receive window of that pad is not repaired: exchange a new pad. The profile directory
  has a `CACHEDIR.TAG` file so that backup tools that follow that convention skip it.
- **Clipboard (8.2).** The GUI clears text that it put on the clipboard (and the X11 primary
  selection) after 60 seconds, and at lock and quit. The terminal client has no copy function.
- **Certificate pin (6.3).** The pin is a start option that is stored in the encrypted profile. It
  is not compiled into the program, because the server is self-hosted.
- **LUKS and swap (8.2).** These are system settings. The client does not check them.
- **TPM sessions.** The TPM sealer uses password sessions and no PCR policy. A probe on the TPM bus
  of an unlocked computer can read the master key. Review this before release.
- **Memory test (10.1).** The tests check that core dumps are off and that the process is not
  dumpable. They do not prove that no plaintext reaches swap: message text is in normal memory
  unless `RLIMIT_MEMLOCK` is unlimited (then the client locks all memory).
- **Fuzzing (10.1).** The tests run random-mutation loops on the header, payload, delivery and
  server frame parsers. This is not coverage-guided fuzzing.
- **Relay mode limits.** The companion gets incoming texts, receipts for its own messages, contact
  names and timers. It does not get a copy of texts that the user sends from the desktop. A message
  that arrives while the companion pad media is not in the desktop is not relayed later.
- **Companion on a Raspberry Pi.** The companion role is tested on x86-64 only.
