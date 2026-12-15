# AGENTS.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in the `catmos-cli/` project.

## Overview

`catmos-cli` is a Rust CLI + TUI MLS group-chat client for the Catbird/Bluesky messaging stack. It consumes the unified `CatbirdMlsClient` SDK in `catbird-mls` **directly** (no UniFFI/WASM layer — unlike iOS, Android, desktop, or web), via a Cargo path dependency. Fresh OAuth profiles use the Catmos client assertion backend (CAB) and Petrel for direct PDS access. Existing Nest sessions use their saved OAuth gateway. Both use ATProto Spaces (`com.atproto.space.*`) for Labyrinth 1.1 backup + encrypted attachments, and `chat.catbird.blue` (mls-ds) for the MLS delivery service.

> **Name collision warning:** the binary crate here is named `catmos` and lives in `catmos-cli/catmos/`. This is **not** the same as the top-level `catmos/` Tauri desktop app (Svelte). When in this workspace, `catmos` = the CLI/TUI binary.

## Workspace Layout

A Cargo workspace (`resolver = "2"`) with three members:

| Crate | Dir | Kind | Owns |
|-------|-----|------|------|
| `catmos` | `catmos/` | bin (`[[bin]] name = "catmos"`) | Entrypoint, `clap` arg parsing, subcommand dispatch, `tracing` setup, interactive prompts (`rpassword`). Delegates to `catmos-core` + `catmos-tui`. |
| `catmos-core` | `catmos-core/` | lib | Shared logic: MLS wiring (`CliUnifiedMlsClient` over `catbird-mls`), `ChatService`, auth (OAuth loopback + app-password), encrypted SQLite/SQLCipher storage, config, key packages, device onboarding, recovery, WebSocket sync, blocks/aliases. |
| `catmos-tui` | `catmos-tui/` | lib | `ratatui` + `crossterm` terminal UI: app/event loop, keybinds, sidebar/messages/members/input/status-bar/avatar widgets. Entered via `catmos_tui::run()`. |

Path deps to sibling repos (declared in workspace `Cargo.toml`):
- `catbird-mls = { path = "../catbird-mls", package = "catbird_mls" }`
- `../Petrel/rust` supplies app-password sessions, identity resolution, generated AT Protocol types and subscription framing.
- `../PetrelCatbird/rust/petrel-catbird` supplies the generated Catbird chat types.
- `../catbird-atproto/atproto-spaces` and `../labyrinth/labyrinth-protocol` supply Spaces and encrypted archive support.

`catmos-core` module roots: `auth/`, `chat/`, `mls/`, `recovery/`, `storage/`, `types`, `error`.

## Build & Run

### CMake workaround (REQUIRED)

This workspace transitively depends on `audiopus_sys` (via `catbird-mls`), which hits a CMake 4.x policy regression (`CMP0114/0115/0116`). Set the compatibility floor before building with CMake 4.x. The local Cargo configuration sets only the macOS runner.

```bash
export CMAKE_POLICY_VERSION_MINIMUM=3.5    # set once per shell; workspace backlog item N2
```

Run the [sibling provenance check](scripts/check-canonical-sibling-provenance.sh) from the repository root before building. Cargo resolves path dependencies through the adjacent repositories.

### Commands

```bash
cd catmos-cli
export CMAKE_POLICY_VERSION_MINIMUM=3.5

cargo build --workspace                       # debug build
cargo build --workspace --release             # release
cargo check -p catmos-core                    # single-crate check
cargo test --workspace                        # tests
cargo fmt --check && cargo clippy --all-targets   # lint

# Run the binary (CLI or TUI):
cargo run -p catmos -- login <handle>         # OAuth loopback flow (default)
cargo run -p catmos -- login <handle> --app-password   # app-password flow
cargo run -p catmos -- convos                 # list conversations
cargo run -p catmos -- send <convo> "<msg>"
cargo run -p catmos                           # launch TUI (no subcommand == `chat`)
cargo run -p catmos -- chat                   # launch TUI explicitly
```

Optional TUI feature: `--features catmos-tui/terminal-images` enables inline kitty/sixel avatar rendering (off by default; avatar bytes are persisted regardless).

### Subcommands (verify before scripting)

Per the workspace smoke-test discipline, confirm a flag/subcommand exists before scripting a sweep against it. Current top-level subcommands (see `catmos/src/main.rs`): `chat`, `send`, `convos`, `members`, `messages`, `login` (including `--qr`), `logout`, `accounts`, `switch`, `convo {create,join,accept,decline,fulfill,join-welcome,request-recovery,leave,info,update,add-member,remove-member,promote,create-invite,redeem-invite}`, `react`/`unreact`, `key-package {status,replenish}`, `device {list,register,approve,remove,retire}`, `reset-group`, `debug {epoch,group-state,tree-hash}`, `blob {upload,download,usage}`, `alias {set,list,remove}`, `block {add,remove,list}`, `partridge {enable,status,recovery-setup,recovery-restore,otc-initiate,otc-start,otc-list,otc-poll,otc-complete,otc-respond,otc-cancel,peer-repin,set-witness,check-witness,link,reindex,read-state,revoke-device}`.

## Architecture

```
catmos (bin: clap dispatch, tracing)
  ├─ catmos-tui  (ratatui TUI: catmos_tui::run())
  └─ catmos-core (ChatService, CliUnifiedMlsClient, auth, storage)
        └─ catbird-mls  (CatbirdMlsClient + Labyrinth 1.1 — used DIRECTLY, no FFI)
        └─ Petrel / PetrelCatbird  (ATProto types + identity)
              ↓ XRPC
        Petrel OAuth + Catmos CAB (or saved Nest session), ATProto Spaces, mls-ds
```

Startup path (`init_service()` in `main.rs`; mirrored in `catmos_tui::run()`):
1. `Config::load()` → resolve `default_account` DID (errors if none — run `catmos login`).
2. Open per-account encrypted SQLite (`catmos.db`) with a per-DID key from `mls::context::get_or_create_db_key(did)`.
3. `restore_saved_auth(&db, did)` → restore + validate the saved session.
4. Build `ChatService` with the restored authentication, account database and aliases.
5. If this device has enrolled, open `CliUnifiedMlsClient` in the profile’s `native-chat` directory. Attach it to the service, fetch the conversations and reconcile group membership with the account’s block list.

Auth (`catmos-core/src/auth/`):
- **Direct OAuth (default):** Petrel obtains client assertions from `https://api.catbird.blue/cab/catmos`. The registered desktop callback forwards the browser to the CLI’s loopback listener. Petrel stores the session and proof-of-possession key in the active profile, signs PDS requests, and obtains a service token scoped to each MLS method. Labyrinth uses the permissions granted to the account.
- **Nest OAuth (`--nest`):** restores existing gateway sessions from the encrypted account database. Use `catmos login <handle> --nest` to renew one through the gateway.
- **App-password (`--app-password`):** direct ATProto session via handle + app password (read with `rpassword`).

Default endpoints (`storage/config.rs`, overridable via `config.toml`):
- `nest_url = "https://api.catbird.blue"`
- `mls_url  = "https://chat.catbird.blue"`

## Relationship to catbird-mls

- The CLI calls `CatbirdMlsClient` directly through its Rust path dependency on `catbird-mls`.
- Changes to the sibling Petrel checkout or its generated overlay affect the CLI immediately. Run the CLI workspace tests after changing either.
- OpenMLS crypto / Labyrinth 1.1 Spaces backup / recovery policy / sync logic live in `catbird-mls`; this workspace owns CLI/TUI UX, storage coordination, auth, and config.

## Storage & Logs

On **macOS**, `dirs::config_dir()` and `dirs::data_dir()` both resolve to `~/Library/Application Support/`, so everything lives under one tree (the in-code comments saying `~/.config` / `~/.local/share` are the Linux/XDG case — accurate only on Linux):

```
~/Library/Application Support/catmos-cli/        (macOS)   |  ~/.config/catmos-cli + ~/.local/share/catmos-cli (Linux/XDG)
  ├─ config.toml                  # server URLs, UI prefs, default_account DID
  ├─ catmos.log                   # TUI log file (CLI logs to stderr instead)
  ├─ aliases.json
  ├─ native-chat/                 # native SDK storage and enrollment state
  └─ accounts/<sha256(did)[..16]>/catmos.db   # per-account SQLCipher DB
```

- Named profiles nest under `profiles/<name>/` in the configuration and data directories. Select one with `--profile` or `CATMOS_PROFILE`. The CLI checks for legacy storage before opening a native profile. See the [device migration guide](README.md#move-an-existing-account-to-a-separate-native-device).
- Per-account isolation: DB dir name is the first 16 hex chars of `sha256(did)`. The DB is SQLCipher-encrypted (`libsqlite3-sys` with `bundled-sqlcipher`); the CLI generates a random database key and keeps it in the OS keyring for the profile and DID.
- **Logging:** default filter is `warn,catmos=info,catmos_core=info,catmos_core::chat=debug,catmos_tui=info,openmls=off,...`. Override with `RUST_LOG`. In **TUI mode** logs go to `catmos.log` (terminal is owned by ratatui); in **CLI mode** logs go to **stderr**. The `log` crate (openmls internals) is bridged into `tracing` via `tracing_log`.

## Known Issues / Gotchas

- **Group joining is Welcome-only.** `CatbirdMlsClient` joins existing groups strictly via server-delivered MLS Welcomes (`convo join` / `convo join-welcome`); unsolicited External Commits are disabled.
- **`catmos` vs top-level `catmos/`** — don't confuse the bin crate (`catmos-cli/catmos/`) with the desktop Tauri app (`../catmos/`).
- **Tracked `Cargo.lock` & sibling provenance** — `Cargo.lock` and `scripts/canonical-sibling-provenance.env` are tracked and verified by `scripts/check-canonical-sibling-deps.sh` and `scripts/check-canonical-sibling-provenance.sh`.
- **Blocking a user leaves shared MLS groups** (`block add` prompts first); **unblocking does not rejoin** — MLS requires a fresh invite.
- Strip ANSI from captured TUI output before analysis: `sed 's/\x1b\[[0-9;]*[mGKH]//g'`.

## Coding Style

- Standard Rust: run `cargo fmt` + `cargo clippy --all-targets` before committing.
- Commit prefix convention (workspace-wide): scoped imperative, e.g. `catmos-cli: Fix convo create after CreateConvo regen`.
- Update the source lexicons and regenerate the Petrel overlay before reconciling CLI consumers.
- This is a jj-colocated git repo (`cd catmos-cli` before any VCS op); use `jj` for history changes and Git for read-only inspection.
