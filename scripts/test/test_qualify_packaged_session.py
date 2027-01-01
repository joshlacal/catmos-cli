"""Exercise the package check's profile boundaries without touching a real keychain."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = spec_from_file_location("qualification", Path(__file__).parents[1] / "qualify-packaged-session.py")
qualification = module_from_spec(spec)
spec.loader.exec_module(qualification)


class PackageSessionTest(unittest.TestCase):
    def test_release_refusal_must_leave_fixture_unchanged(self):
        gateway = SimpleNamespace(origin="http://127.0.0.1:1", error=None, device={"deviceId": "unexpected"},
                                  uploads=0, records={})
        results = [
            CompletedProcess([], 1, "", "expected a canonical HTTPS or loopback HTTP origin"),
            CompletedProcess([], 0, qualification.HANDLE, ""),
            CompletedProcess([], 1, "", "invalid PDS endpoint URL"),
        ]
        with (
            patch.object(qualification, "new_profile", return_value=["release", "--profile", "mock"]),
            patch.object(qualification, "sign_in"),
            patch.object(qualification.subprocess, "run", side_effect=results),
            self.assertRaisesRegex(RuntimeError, "changed the fixture"),
        ):
            qualification.run_session("release", gateway, "fixture")

    def test_each_binary_reuses_the_right_profile(self):
        for platform in ("darwin", "linux", "win32"):
            with self.subTest(platform=platform), TemporaryDirectory() as temp:
                gateway = SimpleNamespace(origin="http://127.0.0.1:1", error=None, reads=0, uploads=0,
                                          device=None, records={})
                logins = {}
                registrations = []

                def sign_in(args, _gateway, env):
                    self.assertNotIn("CATMOS_TEST_KEYCHAIN_FALLBACK", env)
                    logins[args[0]] = args[2]

                def run(args, **kwargs):
                    binary, flag, profile, *cmd = args
                    self.assertEqual(flag, "--profile")
                    if cmd[0] == "login":
                        self.assertEqual(binary, "release")
                        return CompletedProcess(args, 1, "", "expected a canonical HTTPS or loopback HTTP origin")
                    owner = binary if platform == "darwin" else "release"
                    self.assertEqual(profile, logins[owner])
                    if cmd == ["accounts"]:
                        return CompletedProcess(args, 0, qualification.HANDLE, "")
                    if cmd == ["device", "register"]:
                        registrations.append(binary)
                        if binary == "release":
                            return CompletedProcess(args, 1, "", "invalid PDS endpoint URL")
                        gateway.device = {"deviceId": "test-device"}
                        gateway.uploads = qualification.INITIAL_REPLENISH_COUNT
                        gateway.records = {"blue.catbird.chat.declaration", "blue.catbird.chat.device"}
                        return CompletedProcess(args, 0, "test-device", "")
                    self.assertEqual(cmd, ["key-package", "status"])
                    self.assertEqual(binary, "fixture")
                    gateway.reads += 1
                    return CompletedProcess(args, 0, f"Key packages: {gateway.uploads + 2}/100", "")

                with (
                    patch.dict(qualification.os.environ, {"CATMOS_TEST_KEYCHAIN_FALLBACK": "1"}),
                    patch.object(qualification.sys, "platform", platform),
                    patch.object(qualification, "profile_config", lambda p: Path(temp) / p / "config.toml"),
                    patch.object(qualification, "sign_in", sign_in),
                    patch.object(qualification.subprocess, "run", run),
                ):
                    qualification.run_session("release", gateway, "fixture")
                self.assertEqual(registrations, ["release", "fixture", "fixture"])
                self.assertEqual(len(logins), 2 if platform == "darwin" else 1)
                self.assertEqual(len(set(logins.values())), 2 if platform == "darwin" else 1)


if __name__ == "__main__":
    unittest.main()
