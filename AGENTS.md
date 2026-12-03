# friend-link-kit

Rust crate `decented-invite`: friend links for decentralised games and the two-layer encrypted hello packet that goes with them. A link carries a recipient runtime key, a random secret and one to three inbox relays; the secret derives a mailbox key (HKDF-SHA256), and hellos are kind 1059 gift-wrap events with a NIP-44 sealed payload. The crate is pure: no networking, no clock, no storage. The caller passes in time, keys and the attestation verifier, and publishes or subscribes itself. Needs: Rust, as a git dependency. No network of its own: the caller publishes and subscribes through Nostr relays. Nostr keys for links and hellos. No money.

## Build & Test

| Command | Purpose |
|---------|---------|
| `cargo test` | Run the tests, including the conformance vectors (`tests/invite.rs`) |

No CI workflow exists. The README documents no separate build, lint or typecheck command.

## Structure

```
src/       lib.rs (public items, constants), link.rs, hello.rs, packet.rs, mailbox.rs, error.rs
tests/     invite.rs (public API only)
vectors/   kit-mailbox-v1.json, signet-mailbox-v1.json, NOTICE
```

## Conventions

- British English in prose and comments.
- Keep the crate pure: no I/O, no system clock, no global state. Time and randomness sources are passed in or explicit.
- The app id is a parameter everywhere; never name a game or application in code.
- Hostile input returns an `InviteError`. Nothing may panic on it.
- Tests use the public API only.
- `nostr` is pinned with `=`; keep it exact.

## Key Files

| File | Purpose |
|------|---------|
| `src/lib.rs` | `FriendLink`, `Hello`, `Reply`, `seal_hello`, `open_hello`, `derive_mailbox`, `sanitise_name`, size and lifetime constants |
| `src/mailbox.rs` | HKDF mailbox derivation (kit salt, app id as `info`) |
| `src/packet.rs` | Gift-wrap packet layer |
| `tests/invite.rs` | Behaviour tests and vector checks |
| `vectors/NOTICE` | Licence text for vectors reproduced from another repository |

## Common Pitfalls

- The Cargo package name is `decented-invite`, not `friend-link-kit`. Dependants use `decented-invite = { git = "...", rev = "<full commit hash>" }`.
- Vector files are frozen. Do not change expected values to make a change pass; `kit-mailbox-v1.json` was computed independently of the Rust code.
- Changing the salt, HKDF inputs, tag layout or timestamp randomisation breaks every existing link.
- Holding a link must not be enough to read who wrote or to see their attestation; do not weaken the seal.
- Do not add networking or relay code; that belongs to the caller.
