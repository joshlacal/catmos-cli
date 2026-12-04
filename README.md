# Catmos native CLI

This branch is the native Catmos CLI for encrypted chat and Labyrinth backups. Build against the exact sibling revisions in `scripts/canonical-sibling-provenance.env` and run `scripts/check-canonical-sibling-provenance.sh` before building. The [legacy CLI](https://github.com/joshlacal/catmos-cli/tree/main) remains available for existing local chat history.

## Move an existing account to a separate native device

Keep the legacy binary and its profile for reading old messages and completing any queued sends. Run the commands below with the native binary and choose a profile name you have never used. The new profile has its own login, encryption keys, device ID and opt-in state. The native client refuses to open a recognized legacy profile before changing its saved session.

1. Sign in to the **same account** using `catmos --profile my-native-device login your.handle`. In the browser, check the account and grant the requested Spaces permissions. The personal data server must support Spaces.
2. Run `catmos --profile my-native-device device register` and record the device ID. If it reports pending approval, compare that ID with the pending device on an already-active Catmos client. From an active **native** CLI profile, run `catmos --profile trusted-device device approve DEVICE_ID`. The legacy CLI on main has no approval command. If you have no eligible approver or existing backup recovery method, keep using the original device.
3. Run `catmos --profile my-native-device labyrinth status`. After approval, run `catmos --profile my-native-device labyrinth enable`. For a new archive, run `catmos --profile my-native-device labyrinth recovery-setup` and store the resulting code privately. For an existing archive, run `catmos --profile my-native-device labyrinth recovery-restore` and enter the existing code at its hidden prompt. Check device approval separately after restoring.
4. Check `catmos --profile my-native-device device list` and `catmos --profile my-native-device labyrinth status`, then open an expected conversation and verify its history. Archive recovery covers records previously backed up. Old local-only messages, pending sends and legacy group state stay in the original profile. Keep that profile and its saved login available through the legacy binary.

To go back, run the legacy binary with the original profile name (omit `--profile` for the original default profile). Leave both device registrations and both profiles intact. Copying a device ID, SQLCipher database or signing key between profiles can break access.

## Native package qualification

The **Native CLI packages** workflow builds a release executable against the pinned sibling commits and locked dependency graph on Linux x86-64, macOS arm64 and Windows x86-64. Each successful job uploads a ZIP and its SHA-256 checksum. The archive includes the executable, this profile transition guide and `build.json` with the precise source revisions, Rust compiler, target and executable checksum. The job runs the extracted binary, opens a new uniquely named profile and verifies that a separate synthetic legacy profile remains intact.

Download the artifact for the platform from a successful workflow run and verify the ZIP against its accompanying checksum before extracting it. These are CI qualification artifacts. The workflow has read-only repository access. Public distribution of a signed or notarized executable is a separate release step.
