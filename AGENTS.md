# AGENTS.md

Maintainer and coding-agent reference for `catmos-cli/`.

## Overview

`catmos-cli` is a Rust CLI + TUI end-to-end encrypted MLS chat client for the Catbird / AT Protocol messaging stack. It consumes the unified `CatbirdMlsClient` SDK in `catbird-mls` **directly** via a Cargo path dependency (no UniFFI or WASM bridge) on OpenMLS `0.10.0-rc.1` (`0x0010` `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`). Fresh OAuth profiles authenticate through the Petrel Rust SDK (`petrel`, `petrel-core`, `petrel-api`, `petrel-catbird`) and the Catmos client assertion backend (CAB) for direct PDS access; existing `--nest` profiles restore their gateway session. Encrypted history backups and media use Partridge (`blue.catbird.partridge.*`) over AT Protocol Spaces (`com.atproto.space.*`), and live MLS sequencing targets `chat.catbird.blue` (`mls-ds`).

> **Name collision warning:** the binary crate in `catmos-cli/catmos/` produces an executable named `catmos`. Do **not** confuse it with the sibling `../catmos/` Tauri 2 + SvelteKit desktop/web app.

## Workspace Layout

A Cargo workspace (`resolver = "2"`) with three crates, all enforcing `#![forbid(unsafe_code)]` at their crate roots (`catmos/src/main.rs`, `catmos-core/src/lib.rs`, `catmos-tui/src/lib.rs`):

| Crate | Dir | Kind | Owns |
|-------|-----|------|------|
| `catmos` | `catmos/` | bin (`[[bin]] name = "catmos"`) | Entrypoint, `clap` CLI parsing, subcommand dispatch, `tracing` initialization, hidden `rpassword` prompts. Delegates to `catmos-core` and `catmos-tui`. |
| `catmos-core` | `catmos-core/` | lib | `CliUnifiedMlsClient` over `catbird-mls`, `ChatService`, Petrel CAB OAuth / Nest OAuth / app-password auth, post-OAuth hybrid-PQ QR Partridge handoff (`qr.rs`, `qr_login.rs`), cross-process OTC & recovery, SQLCipher storage (`catmos.db`), OS keyring integration (`native_keyring.rs`), WebSocket + invite-link sync, blocks, and aliases. |
| `catmos-tui` | `catmos-tui/` | lib | `ratatui` + `crossterm` terminal UI: draw/event loop, keybinds, persistent P0 S4 device-security banner (`widgets/security_banner.rs`), sidebar, messages, members, input, status-bar, and optional inline avatar widgets. Entered via `catmos_tui::run()`. |

Sibling path dependencies (declared in workspace [Cargo.toml](Cargo.toml) and verified against [scripts/canonical-sibling-provenance.env](scripts/canonical-sibling-provenance.env)):
- `catbird-mls = { path = "../catbird-mls", package = "catbird_mls" }`
- `../Petrel/rust/{petrel,petrel-api,petrel-core}` (plus dev-deps `petrel-server`, `petrel-e2e`) — confidential OAuth/DPoP, app-password sessions, identity resolution, generated ATProto lexicons, and XRPC framing
- `../PetrelCatbird/rust/petrel-catbird` — generated `blue.catbird.*` chat and Partridge types
- `../catbird-atproto/atproto-spaces` and `../labyrinth/labyrinth-protocol` — ATProto Spaces client primitives and Partridge (Labyrinth 1.1) archive cryptography

`catmos-core` top-level modules: `auth/`, `chat/`, `mls/`, `recovery/`, `storage/`, `qr`, `qr_login`, `unified_client`, `types`, `error`.

## Build & Run

### CMake 4.x compatibility floor (REQUIRED)

`catmos-cli` transitively builds `audiopus_sys` via `catbird-mls`, which triggers CMake 4.x policy errors (`CMP0114/0115/0116`) unless `CMAKE_POLICY_VERSION_MINIMUM=3.5` is set in the environment (`.cargo/config.toml` only configures the macOS test/run wrapper, while CI sets this variable in `.github/workflows/native-packages.yml`):

```bash
export CMAKE_POLICY_VERSION_MINIMUM=3.5
```

Verify sibling repository SHAs before building; on the shared development machine, wrap Cargo invocations in `ctl run --slot cargo -- ...`:

```bash
cd catmos-cli
export CMAKE_POLICY_VERSION_MINIMUM=3.5

scripts/check-canonical-sibling-deps.sh
scripts/check-canonical-sibling-provenance.sh

ctl run --slot cargo -- cargo build --workspace --locked
ctl run --slot cargo -- cargo build --locked --release -p catmos
ctl run --slot cargo -- cargo check -p catmos-core --locked
ctl run --slot cargo -- cargo test --workspace --locked
ctl run --slot cargo -- cargo fmt --check
ctl run --slot cargo -- cargo clippy --all-targets --locked

# Run CLI or TUI:
cargo run -p catmos -- login <handle>                  # Petrel CAB OAuth loopback flow (default)
cargo run -p catmos -- login <handle> --qr             # OAuth + hybrid-PQ QR Partridge handoff
cargo run -p catmos -- login <handle> --app-password   # Direct PDS app-password flow
cargo run -p catmos -- convos                          # List conversations
cargo run -p catmos -- send <convo> "<msg>"
cargo run -p catmos                                    # Launch TUI (no subcommand == `chat`)
cargo run -p catmos -- chat                            # Launch TUI explicitly
```

Optional TUI feature: `--features catmos-tui/terminal-images` enables kitty/sixel inline avatar escape sequences (off by default). Packaged release builds enable `--features catmos-core/vendored-openssl`.

### Subcommands (verify before scripting)

Confirm flags in `catmos/src/main.rs` before scripting sweeps. Top-level subcommands on `main`:
- `chat`, `send`, `convos`, `members`, `messages`
- `login` (supports `--qr`, `--nest`, `--app-password`), `logout`, `accounts`, `switch`
- `convo {create,join,accept,decline,fulfill,join-welcome,request-recovery,leave,info,update,add-member,remove-member,promote,create-invite,redeem-invite}`
- `react`, `unreact`
- `key-package {status,replenish}` (initial replenishment target: 16 key packages)
- `device {list,register,approve,remove,retire}`
- `reset-group`, `debug {epoch,group-state,tree-hash}`
- `blob {upload,download,usage}`, `alias {set,list,remove}`, `block {add,remove,list}`
- `partridge {enable,status,recovery-setup,recovery-restore,otc-initiate,otc-start,otc-list,otc-poll,otc-complete,otc-respond,otc-cancel,peer-repin,set-witness,check-witness,link,reindex,read-state,revoke-device}`

## Architecture

```
catmos (bin: clap dispatch, tracing, prompts)
  ├─ catmos-tui  (ratatui TUI, P0 S4 security banner: catmos_tui::run())
  └─ catmos-core (ChatService, CliUnifiedMlsClient, auth, QR/OTC handoff, storage)
        ├─ catbird-mls  (CatbirdMlsClient, OpenMLS 0.10.0-rc.1 0x0010, Partridge — direct Rust, no FFI)
        └─ Petrel / PetrelCatbird  (ATProto OAuth/DPoP, generated blue.catbird.* & blue.catbird.partridge.* types)
              ↓ XRPC / Spaces
        Petrel OAuth + Catmos CAB (or saved Nest session), ATProto Spaces, mls-ds
```

Startup path (`init_service()` in `catmos/src/main.rs`; mirrored in `catmos_tui::run()`):
1. `Config::load()` resolves `default_account` DID (errors if none — run `catmos login`).
2. Opens per-account SQLCipher DB (`catmos.db`) using the per-DID key in the OS keyring (`mls::context::get_or_create_db_key(did)`).
3. `restore_saved_auth(&db, did)` restores and validates the saved session.
4. Constructs `ChatService` with restored auth, account DB, and `AliasStore`.
5. If opted in (`CliUnifiedMlsClient::is_opted_in`), opens `CliUnifiedMlsClient` under `native-chat/`, attaches it to `ChatService`, syncs conversations, reconciles blocks, and (in TUI mode) hydrates initial device inventory + `PlatformChangeEvent` subscriptions for persistent P0 S4 security banners.

Auth & Partridge QR handoff (`catmos-core/src/auth/`, `qr.rs`, `qr_login.rs`):
- **Direct OAuth (default):** Petrel exchanges client assertions via `https://api.catbird.blue/cab/catmos` with loopback callback delivery, persists DPoP-bound tokens in the profile, signs PDS requests directly, and mints method-scoped service auth tokens for `mls-ds`. Required OAuth scopes target the `blue.catbird.partridge.*` lexicon/Spaces namespace (`#23`).
- **Post-OAuth QR Partridge handoff (`login --qr` / `partridge link`):** Secondary devices complete standard AT Protocol OAuth (the experimental AS device-delegation extension is stripped) and pair via stateless hybrid-PQ QR rendezvous. The approving device must explicitly verify the displayed QR check code before delegating/signing archive material (no implicit `pending[0]` fallback). Pairing commands (`partridge link`, `partridge otc-{start,poll,complete,respond}`) read secrets via hidden `/dev/tty` prompts by default or `--stdin` for scripted runs rather than CLI arguments.
- **Nest OAuth (`--nest`)** and **App-password (`--app-password`)**: Supported for legacy gateway renewals and direct PDS testing.

Default endpoints (`storage/config.rs`, overridable via `config.toml` or `CATMOS_MLS_DS_URL` / `CATMOS_MLS_DS_DID`):
- `nest_url = "https://api.catbird.blue"`
- `mls_url  = "https://chat.catbird.blue"` (`did:web:chat.catbird.blue`)

## Storage & Logs

On **macOS**, `dirs::config_dir()` and `dirs::data_dir()` both resolve to `~/Library/Application Support/catmos-cli/`; on **Linux/XDG**, they split across `~/.config/catmos-cli` and `~/.local/share/catmos-cli`:

```
~/Library/Application Support/catmos-cli/        (macOS)
  ├─ config.toml                                 # server URLs, UI prefs, default_account DID
  ├─ catmos.log                                  # TUI log file (CLI logs to stderr)
  ├─ aliases.json
  ├─ native-chat/                                # CatbirdMlsClient SQLCipher state, enrollment & OTC state
  └─ accounts/<sha256(did)[..16]>/catmos.db      # per-account SQLCipher DB (key in OS keyring)
```

Named profiles isolate under `profiles/<name>/` via `--profile <name>` or `CATMOS_PROFILE`. Native profiles refuse to overwrite legacy pre-cutover storage; see [README.md](README.md#move-an-existing-account-to-a-separate-native-device).

## Known Invariants & Coding Style

- **`#![forbid(unsafe_code)]` is mandatory** across `catmos`, `catmos-core`, and `catmos-tui`. Do not remove or weaken crate-level unsafe blocks.
- **Welcome-only group join:** `CatbirdMlsClient` joins existing groups strictly via server-delivered MLS Welcomes (`convo join` / `convo join-welcome`) or redeemed invite links that issue a Welcome; unsolicited External Commits are disabled (`I3`).
- **Cross-process OTC & TUI projection:** Independent CLI invocations (`catmos partridge ...`) can mutate local SQLCipher state while the TUI runs; `catmos-tui` refreshes visible timelines from disk on idle ticks without emitting spurious network read receipts.
- **Provenance & lockfile:** `Cargo.lock` and `scripts/canonical-sibling-provenance.env` are tracked and enforced by `scripts/check-canonical-sibling-deps.sh` and `scripts/check-canonical-sibling-provenance.sh`.
- **Formatting & VCS:** Run `cargo fmt --check` and `cargo clippy --all-targets --locked` before committing. Use scoped imperative messages (`catmos-cli: <summary>`). Use `jj` as the sole VCS writer in this colocated repository.
