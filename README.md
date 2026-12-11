# Catmos native CLI

This is the native Catmos CLI for encrypted chat and Labyrinth backups. You can run commands one at a time or open the interactive terminal interface. The [legacy CLI](https://github.com/joshlacal/catmos-cli/tree/36c2617a6f0e805e2a4520d51418094f21cdfe24) remains available for existing local chat history.

## Build the CLI

Use the Rust toolchain in [rust-toolchain.toml](rust-toolchain.toml). Place `catbird-mls`, `catbird-atproto`, `labyrinth`, `Petrel` and `PetrelCatbird` beside this checkout at the revisions in [the sibling manifest](scripts/canonical-sibling-provenance.env). From the CLI repository, check the dependencies and build the executable.

```sh
export CMAKE_POLICY_VERSION_MINIMUM=3.5  # for audiopus_sys with CMake 4.x
scripts/check-canonical-sibling-provenance.sh
cargo build --locked --release -p catmos
./target/release/catmos --help
```

The examples below use `catmos` on your command path. You can also use `./target/release/catmos` directly. Run `catmos chat` to open the terminal interface after signing in and enrolling a device.

See the [security policy](SECURITY.md) for vulnerability reporting. The project is dual-licensed under MIT or Apache-2.0.

## Move an existing account to a separate native device

Keep the legacy binary and its profile for reading old messages and completing any queued sends. Run the commands below with the native binary and choose a profile name you have never used. The new profile has its own login, encryption keys, device ID and opt-in state. The native client refuses to open a recognized legacy profile before changing its saved session.

1. Sign in to the **same account** using `catmos --profile my-native-device login your.handle`. In the browser, check the account and grant the requested Spaces permissions. The personal data server must support Spaces.
2. Run `catmos --profile my-native-device device register` and record the device ID. If it reports pending approval, compare that ID with the pending device on an already-active Catmos client. From an active **native** CLI profile, run `catmos --profile trusted-device device approve DEVICE_ID`. The legacy CLI has no approval command. If you have no eligible approver or existing backup recovery method, keep using the original device.
3. Run `catmos --profile my-native-device labyrinth status`. After approval, run `catmos --profile my-native-device labyrinth enable`. For a new archive, run `catmos --profile my-native-device labyrinth recovery-setup` and store the resulting code privately. For an existing archive, run `catmos --profile my-native-device labyrinth recovery-restore` and enter the existing code at its hidden prompt. Check device approval separately after restoring.
4. Check `catmos --profile my-native-device device list` and `catmos --profile my-native-device labyrinth status`, then open an expected conversation and verify its history. Archive recovery covers records previously backed up. Old local-only messages, pending sends and legacy group state stay in the original profile. Keep that profile and its saved login available through the legacy binary.

To go back, run the legacy binary with the original profile name (omit `--profile` for the original default profile). Leave both device registrations and both profiles intact. Copying a device ID, SQLCipher database or signing key between profiles can break access.

## Native package qualification

The **Native CLI packages** workflow builds a release executable against the pinned sibling commits and locked dependency graph on Linux x86-64, macOS arm64 and Windows x86-64. Each successful job uploads a ZIP and its SHA-256 checksum. The archive includes the executable, this guide, both project license files, the security reporting policy and `build.json`. The manifest records the source revisions, Rust compiler, target, and SHA-256 checksums for the executable and documents. The job runs the extracted binary, opens a new uniquely named profile and verifies that a separate synthetic legacy profile remains intact.

Use the **Run workflow** action for the revision you want to qualify. Automatic runs are limited to the branch filters in the workflow. Download your platform’s artifact from a successful run and verify the ZIP against its accompanying checksum before extracting it. These are CI qualification artifacts. The workflow has read-only repository access. Public distribution of a signed or notarized executable is a separate release step.

### Runtime requirements

| Platform | Requirements and qualification |
| --- | --- |
| Linux x86-64 | The qualified binary declares glibc 2.39 and imports functions added in glibc 2.38. Use Ubuntu 24.04 or a compatible system with glibc 2.39 or later. The package was tested on Ubuntu 24.04. |
| Windows x86-64 | The executable needs the x64 Visual C++ runtime (`VCRUNTIME140.dll`) and the Universal C Runtime. The Windows Server 2025 qualification runner supplied both. |
| Apple Silicon macOS | The executable declares macOS 11.0 as its minimum and links system frameworks. It was tested on macOS 15. The CI build has an ad hoc signature. |

The Linux and Windows jobs also exercise the system keyring and SQLCipher account store through separate invocations of the extracted CLI. A local Nest-compatible test gateway accepts the browser login, device enrollment and key publication, then verifies the Ed25519 signature on the reopened client's device inventory request. A separate integration test uses Petrel's confidential assertion backend, authorization server and DPoP-protected resource endpoint with a test-only identity directory. Public account interoperability is a separate qualification.
