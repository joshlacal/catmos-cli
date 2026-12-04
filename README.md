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

### Fresh profiles with native Labyrinth support

The [native CLI release branch](https://github.com/joshlacal/catmos-cli/tree/codex/petrel-catmos-cli-provenance-recovered) shares its messaging and archive implementation with Catmos desktop. Build that branch against the sibling revisions in its `scripts/canonical-sibling-provenance.env`. Start with a new profile name to keep the device identity and encrypted store separate from existing CLI profiles.

```bash
catmos --profile my-native-device login your.handle
catmos --profile my-native-device labyrinth enable
catmos --profile my-native-device labyrinth recovery-setup
```

Login opens the Catmos authorization flow in a browser. Archive enrollment requires a Spaces-capable personal data server and the requested OAuth permissions. Keep the generated recovery code private. Existing profiles on the default branch can continue to use their saved account and messaging state. Use the [native CLI’s profile transition guide](https://github.com/joshlacal/catmos-cli/blob/codex/petrel-catmos-cli-provenance-recovered/README.md#move-an-existing-account-to-a-separate-native-device) for device approval, recovery, and returning to this binary. Keep the original profile for local-only history and unfinished sends.
