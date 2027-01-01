"""Exercise an extracted CLI against an ephemeral Nest-compatible gateway on the runner."""
import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from threading import Thread
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen
import uuid
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ACTOR = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
HANDLE = "package-user.example"
AUDIENCE = "did:web:package-delivery.example"
# Matches catbird-mls INITIAL_ENROLLMENT_KEY_PACKAGE_REPLENISH_COUNT (plus 2 inline enrollDevice packages).
INITIAL_REPLENISH_COUNT = 16
SCOPES = ["atproto", "blob:*/*", "repo:blue.catbird.partridge.mailboxKeys",
          "repo:blue.catbird.chat.device?action=create", "repo:blue.catbird.chat.deviceRevocation?action=create",
          "space:blue.catbird.partridge.mailbox?collection=*&manage=create&manage=delete",
          "space:blue.catbird.partridge.conversation?authority=*&collection=*"]


def decode(value):
    if isinstance(value, dict):
        value = value["$bytes"]
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class Gateway(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server_port}"
        self.session = secrets.token_urlsafe(32)
        self.pending = None
        self.issued = {}
        self.device = None
        self.records = {}
        self.uploads = 0
        self.reads = 0
        self.error = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass  # Never log authentication or signed request material.

    def answer(self, code, value):
        data = json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def dispatch(self):
        try:
            self.route()
        except Exception as error:
            self.server.error = f"{type(error).__name__} at {urlsplit(self.path).path} (line {error.__traceback__.tb_next.tb_lineno})"
            self.answer(403, {"error": "InvalidRequest"})

    do_POST = do_GET = dispatch

    def route(self):
        server = self.server
        uri = urlsplit(self.path)
        query = parse_qs(uri.query)
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        bearer = self.headers.get("Authorization", "")
        if uri.path == "/auth/login":
            assert query["identifier"] == [HANDLE] and query["client"] == ["catmos"]
            callback = urlsplit(query["redirect_to"][0])
            assert callback.scheme == "http" and callback.hostname == "127.0.0.1" and callback.path == "/callback"
            code = secrets.token_urlsafe(32)
            server.pending = (code, query["browser_nonce"][0], f"http://{callback.netloc}")
            self.send_response(302)
            self.send_header("Location", callback.geturl() + "?" + urlencode({"code": code}))
            self.end_headers()
        elif uri.path == "/auth/exchange":
            assert server.pending and server.pending == (body["code"], body["browser_nonce"], self.headers["Origin"])
            server.pending = None
            self.answer(200, {"session_id": server.session})
        elif uri.path == "/auth/session":
            assert self.headers.get("Cookie") == "catbird_session=" + server.session
            self.answer(200, {"did": ACTOR, "handle": HANDLE, "granted_scopes": SCOPES})
        elif uri.path == "/xrpc/com.atproto.server.getServiceAuth":
            assert bearer == "Bearer " + server.session and query["aud"] == [AUDIENCE]
            token = secrets.token_urlsafe(32)
            server.issued[token] = query["lxm"][0]
            self.answer(200, {"token": token})
        elif uri.path == "/xrpc/com.atproto.space.getSpace":
            self.answer(400, {"error": "InvalidRequest"})
        elif uri.path == "/xrpc/com.atproto.repo.createRecord":
            assert bearer == "Bearer " + server.session and body["repo"] == ACTOR
            server.records[body["collection"]] = body["record"]
            self.answer(200, {"uri": f"at://{ACTOR}/{body['collection']}/{body['rkey']}"})
        elif uri.path.startswith("/xrpc/blue.catbird.chat."):
            nsid = uri.path.removeprefix("/xrpc/")
            assert bearer.startswith("Bearer ") and server.issued.pop(bearer[7:], None) == nsid
            if nsid.endswith(".enrollDevice"):
                dev = body["signedRequest"]["body"]
                assert dev["actorDid"] == ACTOR and len(dev["keyPackages"]) == 2
                key = decode(dev["signaturePublicKey"])
                assert len(key) == 32 and decode(dev["keyId"]) == hashlib.sha256(key).digest()
                server.device = {k: dev[k] for k in ("deviceId", "keyId", "signaturePublicKey")}
                server.device.update(status="active", authGeneration=1)
                self.answer(200, {"device": server.device})
            elif nsid.endswith(".replenishKeyPackages"):
                packages = body["signedRequest"]["body"]["keyPackages"]
                assert len(packages) == INITIAL_REPLENISH_COUNT and all(decode(p["keyPackageRef"]) for p in packages)
                server.uploads += len(packages)
                self.answer(200, {"acceptedCount": len(packages)})
            elif nsid.endswith(".publishDirectRequestKeys"):
                self.answer(200, {"ok": True})
            elif nsid.endswith(".getOwnDevices"):
                claim = decode(self.headers["catbird-chat-read"])
                proof = decode(self.headers["catbird-chat-read-signature"])
                fields = json.loads(claim)
                assert fields["did"] == ACTOR and fields["deviceId"] == server.device["deviceId"]
                assert fields["nsid"] == nsid and fields["query"] == uri.query
                assert abs(time.time() * 1000 - fields["issuedAt"]) < 120000
                key = Ed25519PublicKey.from_public_bytes(decode(server.device["signaturePublicKey"]))
                key.verify(proof, b"CATBIRD-CHAT-READ\0" + claim)
                server.reads += 1
                self.answer(200, {"items": [{"device": dict(server.device, availablePackageCount=server.uploads + 2)}], "hasMore": False})
            else:
                self.answer(404, {"error": "MethodNotFound"})
        else:
            self.answer(404, {"error": "MethodNotFound"})


def profile_config(profile):
    if sys.platform == "darwin":
        base = Path.home() / "Library/Application Support"
    elif os.name == "nt":
        base = Path(os.environ["APPDATA"])
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "catmos-cli/profiles" / profile / "config.toml"


def new_profile(binary, gateway):
    profile = "runtime-" + uuid.uuid4().hex
    config = profile_config(profile)
    config.parent.mkdir(parents=True, exist_ok=False)
    config.write_text(f'[server]\nnest_url="{gateway.origin}"\nmls_url="{gateway.origin}"\n'
                      '[ui]\nsidebar_visible=true\nmember_panel_visible=false\ntimestamp_format="%H:%M"\n')
    return [str(binary), "--profile", profile]


def sign_in(args, gateway, env):
    login = subprocess.Popen([*args, "login", "--nest", HANDLE], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
    # Headless runners may have no default browser. The CLI prints its consent URL on that path.
    def follow_printed_url():
        for line in login.stderr:
            url = line.strip()
            if url.startswith(gateway.origin + "/auth/login?"):
                with urlopen(url, timeout=15) as response:
                    response.read()
    stderr_reader = Thread(target=follow_printed_url, daemon=True)
    stderr_reader.start()
    try:
        code = login.wait(timeout=140)
        assert code == 0 and "Logged in as" in login.stdout.read(), f"Login exit {code}. Gateway: {gateway.error}"
    finally:
        if login.poll() is None:
            login.kill()
            login.wait()
        stderr_reader.join(2)


def run_session(binary, gateway, loopback_binary=None):
    args = new_profile(binary, gateway)
    env = dict(os.environ, CATMOS_MLS_DS_DID=AUDIENCE, CATMOS_MLS_DS_URL=gateway.origin)
    env.pop("CATMOS_TEST_KEYCHAIN_FALLBACK", None)
    loopback_args = args

    def command(cmd_args, *parts):
        result = subprocess.run([*cmd_args, *parts], env=env, capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise RuntimeError(f"{parts[0]} failed ({gateway.error}): {result.stderr.replace(gateway.session, '[fixture session]')[-1200:]}")
        assert gateway.error is None, gateway.error
        return result.stdout

    # A released CAB client must refuse a private issuer before launching a consent browser.
    cab = subprocess.run([*args, "login", "https://127.0.0.1:1"], env=env, capture_output=True, text=True, timeout=20)
    if not cab.returncode or "expected a canonical HTTPS or loopback HTTP origin" not in cab.stderr:
        raise RuntimeError(f"Expected direct CAB origin validation, got {cab.stderr[-300:]}")
    print("Direct CAB private issuer refusal:", cab.stderr.strip().splitlines()[-1])
    sign_in(args, gateway, env)
    assert HANDLE in command(args, "accounts")
    if loopback_binary is not None:
        # The shipped release binary must refuse plaintext loopback PDS endpoints (fixture-public-reads off).
        refusal = subprocess.run([*args, "device", "register"], env=env, capture_output=True, text=True, timeout=60)
        if not refusal.returncode or "invalid PDS endpoint URL" not in refusal.stderr:
            raise RuntimeError(f"Expected packaged binary to reject loopback PDS endpoint, got {refusal.stderr[-300:]}")
        if gateway.error or gateway.device is not None or gateway.uploads or gateway.records:
            raise RuntimeError("The packaged binary changed the fixture during registration refusal")
        print("Packaged binary loopback PDS refusal:", refusal.stderr.strip().splitlines()[-1])
        if sys.platform == "darwin":
            # Two ad-hoc signed executables have different Keychain identities on macOS.
            # Each binary must reopen its own profile across processes. Sharing a key
            # between them can block on a consent prompt on a headless runner.
            loopback_args = new_profile(loopback_binary, gateway)
            sign_in(loopback_args, gateway, env)
            assert HANDLE in command(loopback_args, "accounts")
        else:
            loopback_args = [str(loopback_binary), *args[1:]]
    registered = command(loopback_args, "device", "register")
    assert gateway.device["deviceId"] in registered and gateway.uploads == INITIAL_REPLENISH_COUNT
    assert set(gateway.records) == {"blue.catbird.chat.declaration", "blue.catbird.chat.device"}
    assert f"Key packages: {INITIAL_REPLENISH_COUNT + 2}/" in command(loopback_args, "key-package", "status") and gateway.reads > 0
    assert gateway.device["deviceId"] in command(loopback_args, "device", "register") and gateway.uploads == INITIAL_REPLENISH_COUNT
    print("Packaged CLI signed in and reopened its local session.")
    client = "Loopback fixture" if loopback_binary is not None else "Packaged CLI"
    print(f"{client} enrolled an active device, published both repository records, "
          "uploaded key packages, and signed its inventory request after restart.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zip", type=Path)
    parser.add_argument(
        "--loopback-binary",
        type=Path,
        default=None,
        help="Optional binary built with catmos-core/fixture-public-reads for loopback PDS enrollment checks.",
    )
    args = parser.parse_args()
    loopback_binary = args.loopback_binary
    if loopback_binary is not None:
        if os.name == "nt" and not loopback_binary.exists() and loopback_binary.with_suffix(".exe").exists():
            loopback_binary = loopback_binary.with_suffix(".exe")
        if not loopback_binary.is_file():
            raise FileNotFoundError(f"Loopback qualification binary not found: {loopback_binary}")
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(args.zip) as bundle, Gateway() as gateway:
        exe = "catmos.exe" if os.name == "nt" else "catmos"
        binary = Path(bundle.extract(exe, tmp))
        binary.chmod(0o755)
        packaged_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        assert packaged_sha == json.loads(bundle.read("build.json"))["executable_sha256"]
        if loopback_binary is not None:
            loopback_sha = hashlib.sha256(loopback_binary.read_bytes()).hexdigest()
            assert loopback_sha != packaged_sha, "Packaged archive must not ship the fixture-public-reads binary"
        Thread(target=gateway.serve_forever, daemon=True).start()
        try:
            run_session(binary, gateway, loopback_binary=loopback_binary)
        finally:
            gateway.shutdown()
