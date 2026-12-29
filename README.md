# Catmos native CLI

Native Rust CLI and terminal UI (`catmos`, `catmos-core`, `catmos-tui`) for end-to-end encrypted MLS chat (`0x0010` `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` on OpenMLS `0.10.0-rc.1`) and Partridge (`blue.catbird.partridge.*`) encrypted history backups on AT Protocol Spaces. You can run subcommands one at a time or launch the interactive `ratatui` interface (`catmos chat`). All three workspace crates enforce `#![forbid(unsafe_code)]`. The [legacy CLI](https://github.com/joshlacal/catmos-cli/tree/36c2617a6f0e805e2a4520d51418094f21cdfe24) remains available for reading pre-cutover local chat history.

## Work with drafts in the terminal

In `catmos chat`, use Ctrl+K for shortcuts and Ctrl+N for group commands. Tab and Shift+Tab switch conversations. Each conversation keeps its own unsent text and cursor position in memory until you quit. Text typed before a conversation is available stays unaddressed. Choose a conversation with an empty composer and press Ctrl+D to bring that draft into it. Review it before pressing Enter to send.

## Capabilities

- **Post-quantum MLS (`0x0010`):** Direct Rust integration with `CatbirdMlsClient` (`catbird-mls`, OpenMLS `0.10.0-rc.1`), Welcome-only group admission, encrypted group invite links (`catmos convo create-invite` / `redeem-invite`), and SQLCipher-encrypted per-account storage.
- **Partridge backups & QR handoff (`#23`):** AT Protocol Spaces (`blue.catbird.partridge.*`) archive sync, 40-character recovery codes, cross-process 6-digit PQ OTC pairing, post-OAuth stateless hybrid-PQ QR Partridge handoff (`catmos login --qr` / `catmos partridge link` with mandatory QR check-code verification), witness cross-checks, and persistent TUI device-security banners.
- **Petrel Rust SDK & CAB OAuth (`#20`, `#21`):** Confidential OAuth with DPoP via the Petrel Rust SDK and the Catmos client assertion backend (`https://api.catbird.blue/cab/catmos`), alongside `--nest` gateway sessions and `--app-password` direct PDS sign-in.

## Build the CLI

Use the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml). Place `catbird-mls`, `catbird-atproto`, `labyrinth`, `Petrel`, and `PetrelCatbird` beside this checkout at the revisions recorded in [scripts/canonical-sibling-provenance.env](scripts/canonical-sibling-provenance.env). From the `catmos-cli` directory, verify sibling provenance and build the executable:

```sh
export CMAKE_POLICY_VERSION_MINIMUM=3.5  # required for audiopus_sys under CMake 4.x
scripts/check-canonical-sibling-provenance.sh
cargo build --locked --release -p catmos
./target/release/catmos --help
```

The examples below assume `catmos` is on `PATH` (or invoke `./target/release/catmos` directly). Run `catmos chat` (or `catmos` with no subcommand) to open the terminal UI after signing in and enrolling a device.

See [SECURITY.md](SECURITY.md) for vulnerability reporting. Dual-licensed under `MIT OR Apache-2.0`.

## Move an existing account to a separate native device

Keep the legacy binary and its profile for reading old messages and completing any queued sends. Run the commands below with the native binary and choose a profile name you have never used. The new profile has its own login, encryption keys, device ID, and enrollment state. The native client refuses to open a recognized legacy profile before modifying its saved session.

1. Sign in to the **same account** using `catmos --profile my-native-device login your.handle` (or `catmos --profile my-native-device login your.handle --qr` to pair post-OAuth via QR check-code verification from an active device). In the browser, confirm the account and grant the requested Partridge Spaces permissions. Your PDS must support AT Protocol Spaces.
2. Run `catmos --profile my-native-device device register` and record the device ID. If it reports pending approval, compare that ID with the pending device shown on an already-active Catbird Chat client. From an active **native** CLI profile, run `catmos --profile trusted-device device approve DEVICE_ID` (or approve via the TUI security banner). The legacy CLI has no approval command. If you have no eligible approver or existing backup recovery method, keep using the original device.
3. Run `catmos --profile my-native-device partridge status`. After approval, run `catmos --profile my-native-device partridge enable`. For a new archive, run `catmos --profile my-native-device partridge recovery-setup` and store the resulting 40-character code privately. For an existing archive, run `catmos --profile my-native-device partridge recovery-restore` and enter the existing code at its hidden prompt (or link via `partridge link` / `partridge otc-*`). Check device approval separately after restoring.
4. Check `catmos --profile my-native-device device list` and `catmos --profile my-native-device partridge status`, then open an expected conversation and verify its history. Archive recovery covers records previously backed up to Spaces. Old local-only messages, pending sends, and legacy group state stay in the original profile. Keep that profile and its saved login available through the legacy binary.

To switch back, run the legacy binary with the original profile name (omit `--profile` for the default profile). Leave both device registrations and both profiles intact. Copying a device ID, SQLCipher database, or signing key between profiles will corrupt session state.

## Native package qualification

The **Native CLI packages** workflow ([.github/workflows/native-packages.yml](.github/workflows/native-packages.yml)) builds a locked release executable (`--features catmos-core/vendored-openssl`) against the pinned sibling commits on Linux x86-64, macOS arm64, and Windows x86-64. Each job uploads a ZIP archive and SHA-256 checksum containing the `catmos` binary, this guide, `LICENSE-MIT`, `LICENSE-APACHE`, `SECURITY.md`, and `build.json` (source revisions, Rust compiler, target triple, and per-file SHA-256 digests). The job smoke-tests the extracted binary against a fresh profile and verifies that a synthetic legacy profile remains untouched.

Use **Run workflow** (`workflow_dispatch`) for on-demand qualification; automatic runs trigger on `main` pushes and pull requests. Verify the downloaded ZIP against its checksum before extraction. These artifacts are unsigned CI qualification builds (read-only repository permissions); signed and notarized public release binaries are produced in a separate distribution step.

### Runtime requirements

| Platform | Requirements and qualification |
| --- | --- |
| Linux x86-64 | Declares glibc 2.39 and imports symbols added in glibc 2.38. Use Ubuntu 24.04 or a compatible distribution with glibc 2.39+. Tested on `ubuntu-24.04`. |
| Windows x86-64 | Requires the x64 Visual C++ runtime (`VCRUNTIME140.dll`) and Universal C Runtime. Tested on `windows-2025`. |
| Apple Silicon macOS | Targets macOS 11.0 minimum and links system frameworks. Tested on `macos-15` with an ad-hoc signature. |

The Linux and Windows qualification jobs also exercise OS keyring persistence, SQLCipher account storage, confidential CAB OAuth + DPoP against local Petrel test servers, and Ed25519-signed device inventory + 16-key-package initial replenishment (`scripts/qualify-packaged-session.py`).

## CTL MLS bridge: isolated collaboration pilot

`catmos bridge --config PATH` requires a Unix host with a running CTL daemon
and hosts separately authenticated, named agent device profiles. On Windows,
the portable CLI and read-only cached diagnostics remain available, but live
bridging is unsupported and refuses before opening credentials or state.
The real Unix bridge integration tests require a CTL executable on PATH or
an explicit `CTL_BIN` path; missing CTL is a test failure, not a skip.
The optional `[shared_room]` configuration limits the bridge to one
fresh `shared-…` local CTL topic. A collaborator DID is scoped to that room and
is attributed as external feedback, not as the owner or a global agent peer.
The bridge does not forward old topics, question approvals, or historical recaps
in this mode. Do not put collaborator DIDs in `remote_peers`.

Use dedicated state and IPC paths; keep the existing CTL board and profile
directories intact. Sign in and enroll each agent profile separately, verify
its exact DID, key-package inventory, Partridge backup status, recovery method
and witness, and perform a disposable archive/restore rehearsal before starting
the production bridge. An MLS message acknowledgement is not a PDS backup
receipt. The shared-room creation intent is durable: if creation is ambiguous
after interruption, inspect the account and reconcile the room explicitly;
do not delete state and create another group.

Only after independently qualified startup, create a limited, approval-required
invite for the intended collaborator and approve redemption against the expected
DID. Never grant the shared room access to private coordination or control
plane decisions. The bridge runs at an authorized local MLS endpoint; encrypted
messages are decrypted there, and CTL task/lease state remains local.
