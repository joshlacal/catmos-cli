# catmos-cli

Rust command-line (`clap`) and terminal UI (`ratatui`) client for Catbird end-to-end encrypted MLS chat on the AT Protocol, linking `catbird-mls` directly over SQLCipher.

## Crates

- **`catmos` (`catmos/`):** CLI entrypoint and subcommand dispatcher.
- **`catmos-core` (`catmos-core/`):** `MlsManager` orchestration over `catbird-mls` (OpenMLS `0.10.0-rc.1`, hybrid PQ suite `0x0010` `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`), OAuth loopback + app-password auth, encrypted group invite-link & join-request sync (`#3`), Labyrinth account eligibility checks, and named multi-profile storage.
- **`catmos-tui` (`catmos-tui/`):** Interactive `ratatui` + `crossterm` terminal interface.

## Build & Run

```bash
export CMAKE_POLICY_VERSION_MINIMUM=3.5  # needed with CMake 4.x for audiopus_sys
./build-cli.sh       # macOS build + stable dev codesign for Keychain access
cargo test           # workspace unit & integration tests
```

Named multi-account CLI profile layout is documented in [docs/MLSV2_CLI_PROFILES.md](docs/MLSV2_CLI_PROFILES.md), and workspace conventions are in [AGENTS.md](AGENTS.md).

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and coordinated disclosure.

### Labyrinth account eligibility

Run `catmos backup-check` to check the selected account’s OAuth grant and whether its personal data server recognizes the Spaces lookup method. A successful check verifies those two prerequisites. The CLI still needs archive setup, message backup and recovery integration.
