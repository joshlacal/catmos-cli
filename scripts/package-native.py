"""Check out the pinned public sources and package a native Catmos CLI on a CI runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import urllib.request
import uuid
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_DOCS = ("README.md", "LICENSE-APACHE", "LICENSE-MIT", "SECURITY.md")
PINS = ROOT / "scripts/canonical-sibling-provenance.env"
REPOS = {"catbird-mls": "CATBIRD_MLS", "catbird-atproto": "CATBIRD_ATPROTO",
         "Petrel": "PETREL", "PetrelCatbird": "PETREL_CATBIRD", "labyrinth": "LABYRINTH"}
WEB_PROVENANCE_URL = (
    "https://raw.githubusercontent.com/joshlacal/catbird-mls-web/main/"
    "tests/fixtures/chat-artifact-provenance.json"
)
WEB_PROVENANCE_FIELDS = (
    ("catbird-mls", "coreRevision"),
    ("catbird-atproto", "catbirdAtprotoRevision"),
    ("labyrinth", "labyrinthRevision"),
    ("Petrel", "petrelRevision"),
    ("PetrelCatbird", "petrelCatbirdRevision"),
)


def output(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pinned_sources(checkout=False):
    pins = dict(line.split("=", 1) for line in PINS.read_text().splitlines()
                if line.strip() and not line.startswith("#"))
    if digest(ROOT / "Cargo.lock") != pins["CATMOS_CLI_LOCK_SHA256"]:
        raise ValueError("Cargo.lock digest differs from the pinned graph")
    revisions = {}
    for name, key in REPOS.items():
        rev = pins[key + "_COMMIT"]
        directory = (ROOT / pins.get(key + "_SIBLING_DIR", "../" + name)).resolve()
        if directory != ROOT.parent / name or not re.fullmatch("[a-f0-9]{40}", rev):
            raise ValueError(f"Unexpected sibling path or revision for {name}")
        if checkout:
            # Runs in an empty GitHub Actions checkout, as a sibling of the CLI.
            directory.mkdir()
            subprocess.run(["git", "init", "--quiet", str(directory)], check=True)
            subprocess.run(["git", "fetch", "--quiet", "--depth", "1",
                            f"https://github.com/joshlacal/{name}.git", rev],
                           cwd=directory, check=True)
            subprocess.run(["git", "checkout", "--quiet", "--detach", rev],
                           cwd=directory, check=True)
        if output("git", "rev-parse", "HEAD", cwd=directory) != rev:
            raise ValueError(f"Wrong {name} revision")
        if output("git", "status", "--porcelain", cwd=directory):
            raise ValueError(f"Dirty sibling checkout: {name}")
        if key + "_TREE" in pins and output("git", "rev-parse", "HEAD^{tree}", cwd=directory) != pins[key + "_TREE"]:
            raise ValueError(f"Wrong {name} tree")
        revisions[name] = rev
    return revisions


def smoke(binary):
    # Use brand-new names even on systems whose data directory comes from an OS API.
    suffix = uuid.uuid4().hex
    fresh, old = f"package-new-{suffix}", f"package-legacy-{suffix}"
    if sys.platform == "darwin":
        base = Path.home() / "Library/Application Support"
    elif os.name == "nt":
        base = Path(os.environ["APPDATA"])
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    profiles = base / "catmos-cli/profiles"
    if (profiles / fresh).exists():
        raise FileExistsError(fresh)
    legacy = profiles / old
    legacy.mkdir(parents=True, exist_ok=False)
    for command in (["login", "--help"], ["partridge", "recovery-restore", "--help"],
                    ["device", "approve", "--help"]):
        output(str(binary), *command)
    if "No accounts found." not in output(str(binary), "--profile", fresh, "accounts"):
        raise ValueError("Fresh profile could not list accounts")
    if not (profiles / fresh / "native-chat").is_dir():
        raise ValueError("Package did not initialize isolated native storage")
    (legacy / "mls").mkdir()
    marker = legacy / "mls/fixture.sqlite"
    marker.write_bytes(b"designated legacy fixture")
    refusal = subprocess.run([binary, "--profile", old, "accounts"], text=True,
                             capture_output=True, check=False)
    if not refusal.returncode or "legacy CLI" not in refusal.stderr:
        raise ValueError("Packaged CLI did not refuse the legacy fixture")
    if (legacy / "native-chat").exists() or marker.read_bytes() != b"designated legacy fixture":
        raise ValueError("Legacy profile changed")
    if os.name == "nt":
        # The bridge requires CTL's Unix socket. The portable CLI must still
        # package, and an unsupported bridge must refuse without creating state.
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "missing-config.toml"
            socket = Path(directory) / "missing-ctl.sock"
            refusal = subprocess.run(
                [binary, "bridge", "--config", config, "--ctl-socket", socket],
                text=True, capture_output=True, check=False,
            )
            if not refusal.returncode or "catmos bridge requires a Unix host" not in refusal.stderr:
                raise ValueError("Windows bridge did not fail closed")
            if any(Path(directory).iterdir()):
                raise ValueError("Unsupported Windows bridge created state")


def package():
    revisions = pinned_sources()
    target = next(line.removeprefix("host: ") for line in output("rustc", "-vV").splitlines()
                  if line.startswith("host: "))
    commit = output("git", "rev-parse", "HEAD")
    executable = "catmos.exe" if os.name == "nt" else "catmos"
    binary = ROOT / "target/release" / executable
    metadata = {"cli": commit, "siblings": revisions, "target": target,
                "rustc": output("rustc", "--version"), "cargo_lock_sha256": digest(ROOT / "Cargo.lock"),
                "executable_sha256": digest(binary),
                "document_sha256": {name: digest(ROOT / name) for name in PACKAGE_DOCS}}
    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    archive = out / f"catmos-native-{target}-{commit[:12]}.zip"
    entries = [(executable, binary.read_bytes(), 0o755)]
    entries.extend((name, (ROOT / name).read_bytes(), 0o644) for name in PACKAGE_DOCS)
    entries.append(("build.json", (json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode(), 0o644))
    with ZipFile(archive, "w") as bundle:
        for name, contents, mode in entries:
            entry = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | mode) << 16
            bundle.writestr(entry, contents, compress_type=ZIP_DEFLATED)
    with tempfile.TemporaryDirectory() as work, ZipFile(archive) as bundle:
        if sorted(bundle.namelist()) != sorted((executable, "build.json", *PACKAGE_DOCS)):
            raise ValueError("Unexpected ZIP contents")
        if json.loads(bundle.read("build.json")) != metadata:
            raise ValueError("Packaged build manifest mismatch")
        for name in PACKAGE_DOCS:
            if hashlib.sha256(bundle.read(name)).hexdigest() != metadata["document_sha256"][name]:
                raise ValueError(f"Packaged document digest mismatch: {name}")
        extracted = Path(bundle.extract(executable, work))
        extracted.chmod(0o755)
        if digest(extracted) != metadata["executable_sha256"]:
            raise ValueError("Extracted binary digest mismatch")
        smoke(extracted)
    checksum = f"{digest(archive)}  {archive.name}\n"
    (out / (archive.name + ".sha256")).write_text(checksum, encoding="ascii")
    print(checksum, end="")


def load_pin_revisions():
    pins = dict(line.split("=", 1) for line in PINS.read_text().splitlines()
                if line.strip() and not line.startswith("#"))
    return {name: pins[key + "_COMMIT"] for name, key in REPOS.items()}


def _github_get_json(url):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "catmos-cli-drift-check"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _commit_lag(repo, local_rev, upstream_rev):
    if local_rev == upstream_rev:
        return "0 (in sync)"
    try:
        data = _github_get_json(
            f"https://api.github.com/repos/joshlacal/{repo}/compare/{local_rev}...{upstream_rev}"
        )
        ahead = data.get("ahead_by")
        behind = data.get("behind_by")
        if isinstance(ahead, int) and isinstance(behind, int):
            if ahead == 0 and behind > 0:
                return f"0 behind ({behind} ahead)"
            if behind == 0:
                return f"{ahead} behind"
            return f"{ahead} behind, {behind} ahead"
    except Exception:
        pass
    return "drift (unknown lag)"


def report_cross_repo_drift(revisions=None):
    """Best-effort comparison of local pins against catbird-mls-web provenance.

    Always fails open so transient GitHub/network outages never block PRs.
    """
    if revisions is None:
        revisions = load_pin_revisions()
    lines = [
        "",
        "### Cross-repo drift vs catbird-mls-web (main)",
        "",
    ]
    try:
        override = os.environ.get("CATBIRD_MLS_WEB_PROVENANCE_FILE")
        if override:
            provenance = json.loads(Path(override).read_text(encoding="utf-8"))
        else:
            url = os.environ.get("CATBIRD_MLS_WEB_PROVENANCE_URL", WEB_PROVENANCE_URL)
            provenance = _github_get_json(url)
        wasm_pkg = provenance.get("wasmPackage", {})
        if not isinstance(wasm_pkg, dict) or not wasm_pkg:
            raise ValueError("missing wasmPackage in provenance fixture")
        lines.append(
            "| Repository | catmos-cli canonical-sibling-provenance.env "
            "| catbird-mls-web provenance | Lag vs catbird-mls-web |"
        )
        lines.append("|---|---|---|---|")
        for repo, field in WEB_PROVENANCE_FIELDS:
            local_rev = revisions.get(repo, "")
            web_rev = wasm_pkg.get(field, "")
            if local_rev and web_rev:
                lag = _commit_lag(repo, local_rev, web_rev)
            else:
                lag = "unavailable"
            lines.append(f"| {repo} | `{local_rev[:12]}` | `{web_rev[:12]}` | {lag} |")
    except Exception as exc:
        lines.append(
            f"_Skipped: unable to fetch `catbird-mls-web/tests/fixtures/chat-artifact-provenance.json` ({exc})._"
        )

    markdown = "\n".join(lines) + "\n"
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write(markdown)
        except OSError as exc:
            print(f"warning: failed to write GITHUB_STEP_SUMMARY: {exc}", file=sys.stderr)
    else:
        print(markdown, file=sys.stderr, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["checkout", "package", "drift"])
    args = parser.parse_args()
    if args.step == "checkout":
        revs = pinned_sources(checkout=True)
        report_cross_repo_drift(revs)
    elif args.step == "drift":
        report_cross_repo_drift()
    else:
        package()
