"""Exercise the release scripts and workflow without compiling Rust or using the network.

The scripts run in scratch Git repositories with stand-ins for cargo, readelf
and gh. Needs Python 3.11 or newer.
"""

import contextlib
import hashlib
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Optional
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import yaml


ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.2.3"
LINUX = {"linux-x64": "x86_64-unknown-linux-gnu", "linux-arm64": "aarch64-unknown-linux-gnu"}
CAUSES_NAME = "causes-engram.json"
CAUSES_BYTES = (ROOT / CAUSES_NAME).read_bytes()
CAUSES_PAIR = {
    CAUSES_NAME: CAUSES_BYTES,
    f"{CAUSES_NAME}.sha256": f"{hashlib.sha256(CAUSES_BYTES).hexdigest()}  {CAUSES_NAME}\n".encode("ascii"),
}


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts/release" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


assets = load("assets")
notices = load("third_party_notices")


def executable(path, script):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + script, encoding="utf-8")
    path.chmod(0o755)


def program(path, revision, version=VERSION, mark="", manifest_revision=None, store_schema: Optional[str] = "85",
            store_format: Optional[str] = "83", *, causes=CAUSES_BYTES):
    """Write a stand-in for ck-engram with its offline release commands."""
    provenance = {"build_git_sha": manifest_revision or revision}
    if mark:
        provenance = {"build_git_sha_absence_reason": "declined_dirty"}
    provenance |= {"store_schema_version": store_schema, "release_store_format": store_format}
    executable(path, f"""case "$1" in
  --version) echo 'ck-engram {version} ({revision[:12]}{mark})' ;;
  --manifest) echo '{json.dumps({"module": "engram", "provenance": provenance})}' ;;
  --causes) printf '%s' {shlex.quote(causes.decode('utf-8'))} ;;
  *) exit 90 ;;
esac
""")


class ScratchRepository(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        # macOS reaches its temporary folder through a symbolic link.
        self.base = Path(fixture.name).resolve()
        self.root = self.base / "engram"
        self.tools = self.base / "bin"
        self.tools.mkdir()
        shutil.copytree(ROOT / "scripts", self.root / "scripts",
                        ignore=shutil.ignore_patterns("__pycache__", "test_*"))
        (self.root / CAUSES_NAME).write_bytes(CAUSES_BYTES)
        (self.root / ".gitignore").write_text("/target\n", encoding="utf-8")
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("GITHUB_", "CK_REMOTE_", "CARGO_", "RELEASE_", "GIT_", "ENGRAM_"))}
        self.env.update(PATH=f"{self.tools}{os.pathsep}{os.environ['PATH']}", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.com",
                        GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.com")
        self.git("init", "--quiet", "--initial-branch", "master")
        self.revision = self.commit("release scripts")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, message):
        self.git("add", "--all")
        self.git("commit", "--quiet", "--allow-empty", "--message", message)
        return self.git("rev-parse", "HEAD")

    def run_script(self, *command, **env):
        return subprocess.run([str(part) for part in command], cwd=self.root, env={**self.env, **env},
                              capture_output=True, text=True, check=False, timeout=60)

    def assets(self, *arguments, **env):
        return self.run_script(sys.executable, "scripts/release/assets.py", *arguments, **env)

    def assertRefused(self, result, reason):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(reason, result.stderr + result.stdout)

    def assertCausesPair(self, directory):
        for name, content in CAUSES_PAIR.items():
            self.assertEqual((directory / name).read_bytes(), content, name)


class LinuxReleaseBuildTest(ScratchRepository):
    def setUp(self):
        super().setUp()
        executable(self.tools / "cargo", """printf '%s\\n' "$@" > "$CALLS"
[ "$1 $2 $3 $4 $5 $6" = "zigbuild --quiet --locked --release --target $RUST_TARGET.2.28" ] || exit 92
mkdir -p "target/$RUST_TARGET/release" && cp "$MOCK_PROGRAM" "target/$RUST_TARGET/release/ck-engram"
[ -z "$MOCK_EDIT" ] || echo edited > scripts/edited-during-the-build
""")
        executable(self.tools / "readelf", """[ "$1 $2 $3" = '--wide --version-info --' ] || exit 91
printf '%s\\n' '  000000: Rev: 1  Flags: none  Index: 2  Cnt: 1  Name: GLIBC_2.40'
printf '  0x0010: Name: GLIBC_%s  Flags: WEAK  Version: 2\\n' "$MOCK_GLIBC"
printf '%s\\n' '  0x0020: Name: GLIBC_2.9  Flags: none  Version: 3'
exit "$MOCK_READELF_STATUS"
""")
        self.program = self.base / "built"
        self.calls = self.base / "calls"

    def build(self, target=LINUX["linux-x64"], **env):
        if not self.program.exists():
            program(self.program, self.revision)
        return self.run_script("bash", "scripts/release-build.sh", **{
            "RUST_TARGET": target, "RELEASE_REVISION": self.revision, "RELEASE_VERSION": VERSION,
            "MOCK_PROGRAM": str(self.program), "MOCK_GLIBC": "2.28", "MOCK_READELF_STATUS": "0",
            "MOCK_EDIT": "", "CALLS": str(self.calls), **env})

    def assertBuildRefused(self, result, reason):
        self.assertRefused(result, reason)
        self.assertNotIn("sha256:", result.stdout)

    def test_builds_both_linux_targets_and_accepts_glibc_2_28(self):
        for target in LINUX.values():
            with self.subTest(target=target):
                result = self.build(target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("requires GLIBC_2.28 (limit GLIBC_2.28)", result.stdout)
                self.assertIn(f"ck-engram {VERSION} ({self.revision[:12]})", result.stdout)
                self.assertIn("sha256:", result.stdout)

    def test_source_folders_are_renamed_without_dropping_the_repository_flags(self):
        self.assertEqual(self.build(RUSTFLAGS="-Cdebuginfo=2").returncode, 0)
        arguments = self.calls.read_text(encoding="utf-8").splitlines()
        config = arguments[arguments.index("--config") + 1]
        self.assertTrue(config.startswith(f"target.{LINUX['linux-x64']}.rustflags=["), config)
        self.assertIn(f"--remap-path-prefix={self.root}=/engram", config)

    def test_cargos_home_is_renamed_before_cargo_has_created_it(self):
        cargo_home = self.base / "fresh" / "cargo"
        self.assertEqual(self.build(CARGO_HOME=str(cargo_home)).returncode, 0)
        renamed = f"--remap-path-prefix={cargo_home.resolve()}=/cargo"
        self.assertIn(renamed, self.calls.read_text(encoding="utf-8"))

    def test_rejects_weak_glibc_2_29_requirement(self):
        self.assertBuildRefused(self.build(MOCK_GLIBC="2.29"), "requires GLIBC_2.29, exceeds GLIBC_2.28")

    def test_rejects_failed_readelf_even_with_version_output(self):
        self.assertBuildRefused(self.build(MOCK_READELF_STATUS="1"), "readelf version inspection failed")

    def test_rejects_a_binary_stamped_dirty(self):
        program(self.program, self.revision, mark="-dirty")
        self.assertBuildRefused(self.build(), f"({self.revision[:12]}-dirty)")

    def test_rejects_a_binary_of_another_commit(self):
        program(self.program, "f" * 40)
        self.assertBuildRefused(self.build(), "(ffffffffffff)")

    def test_rejects_a_commit_that_only_shares_the_short_form(self):
        program(self.program, self.revision, manifest_revision=self.revision[:12] + "0" * 28)
        self.assertBuildRefused(self.build(), "--manifest names commit")

    def test_rejects_a_binary_of_another_version(self):
        program(self.program, self.revision, version="1.2.4")
        self.assertBuildRefused(self.build(), "ck-engram 1.2.4")

    def test_rejects_an_uncommitted_tree_and_edits_during_the_build(self):
        self.assertBuildRefused(self.build(MOCK_EDIT="1"), "checkout changed during the build")
        self.calls.unlink()
        self.assertBuildRefused(self.build(), "refusing to build a dirty tree")
        self.assertFalse(self.calls.exists(), "a dirty tree must be refused before the build")

    def test_rejects_another_revision(self):
        self.assertBuildRefused(self.build(RELEASE_REVISION="f" * 40), "expected " + "f" * 40)

    def test_a_copy_without_git_needs_the_servers_word_that_it_is_clean(self):
        shutil.rmtree(self.root / ".git")
        copy = {"CK_REMOTE_SOURCE_COMMIT": self.revision}
        self.assertBuildRefused(self.build(), "expected a full Git commit SHA")
        self.assertBuildRefused(self.build(**copy), "refusing to build a dirty tree")
        self.assertBuildRefused(self.build(**copy, CK_REMOTE_SOURCE_CLEAN="0"), "refusing to build a dirty tree")
        result = self.build(**copy, CK_REMOTE_SOURCE_CLEAN="1")
        self.assertEqual(result.returncode, 0, result.stderr)


class ArchiveTest(ScratchRepository):
    def setUp(self):
        super().setUp()
        executable(self.tools / "readelf", "echo '  0x0010: Name: GLIBC_2.17  Flags: none  Version: 2'\n")
        runner = self.tools / "run-fixture"
        # Skip the fixture's Mach-O header and run its body inside the extracted app.
        executable(runner, """case "$1" in
  */CortexKit.app/Contents/MacOS/ck-engram)
    script="$1.fixture"
    tail -c +33 "$1" > "$script"
    shift
    exec sh "$script" "$@" ;;
  *) exec "$@" ;;
esac
""")
        self.env["RELEASE_RUNNER"] = str(runner)
        self.source = self.base / "build"
        self.program = self.source / "ck-engram"
        program(self.program, self.revision)
        shutil.copyfile(self.program, self.source / "ck-engram.exe")
        self.notices = self.base / "notices.md"
        self.notices.write_text("license texts\n", encoding="utf-8")
        self.built = self.base / "built"
        self.output = self.base / "release"
        self.page = self.base / "page.md"
        self.page.write_text("# Backup and Restore\n", encoding="utf-8")

    def archive(self, target="linux-x64"):
        return self.built / f"ck-engram-{target}.zip"

    def pack(self, target="linux-x64"):
        return self.assets("pack", self.source, self.built, target, "--notices", self.notices)

    def pack_mac_app(self, target="darwin-arm64", *, notarized=True):
        # A signed executable that was detached from its app would not start on macOS.
        program = self.source / "app-program"
        _, _, script = self.program.read_text(encoding="utf-8").partition("\n")
        executable(program, 'test -f "$(dirname "$0")/../Info.plist" || exit 91\n' + script)
        cpu_type = {"darwin-arm64": 0x0100000C, "darwin-x64": 0x01000007}[target]
        header = struct.pack("<8I", 0xFEEDFACF, cpu_type, 0, 2, 0, 0, 0, 0)
        program.write_bytes(header + program.read_bytes())
        path = self.archive(target)
        path.parent.mkdir(exist_ok=True)
        with ZipFile(path, "x") as archive:
            archive.writestr("CortexKit.app/", "")
            archive.write(program, "CortexKit.app/Contents/MacOS/ck-engram")
            archive.writestr("CortexKit.app/Contents/Info.plist", "info plist")
            archive.write(self.notices, "CortexKit.app/Contents/Resources/THIRD-PARTY-NOTICES.md")
            archive.writestr("CortexKit.app/Contents/Resources/CortexKit.icns", "icon")
            archive.writestr("CortexKit.app/Contents/_CodeSignature/CodeResources", "signature")
            if notarized:
                archive.writestr("CortexKit.app/Contents/CodeResources", "ticket")
        path.with_suffix(".zip.sha256").write_bytes(assets.checksum(path))

    def verify(self, target="linux-x64", **env):
        return self.assets("verify-target", self.built, target, VERSION, self.revision, **env)

    def pack_all(self):
        for target in ("darwin-arm64", "darwin-x64"):
            self.pack_mac_app(target)
        # The plain archives get their checksum the way verify-target writes it.
        for target in assets.PLAIN_TARGETS:
            result = self.pack(target)
            self.assertEqual(result.returncode, 0, result.stderr)
            path = self.archive(target)
            path.with_suffix(".zip.sha256").write_bytes(assets.checksum(path))

    def assemble(self, *arguments, **env):
        shutil.rmtree(self.output, ignore_errors=True)
        return self.assets("assemble", self.built, self.output, self.revision, "--page", self.page, *arguments, **env)

    def test_archive_holds_the_program_and_its_license_texts(self):
        self.assertEqual(self.pack().returncode, 0)
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--causes stdout matches causes-engram.json byte for byte", result.stdout)
        with ZipFile(self.archive()) as archive:
            self.assertEqual(archive.namelist(), ["ck-engram", "THIRD-PARTY-NOTICES.md"])
        self.assertEqual(self.archive().with_suffix(".zip.sha256").read_bytes(), assets.checksum(self.archive()))

    def test_macos_program_is_verified_inside_its_app(self):
        for target in ("darwin-arm64", "darwin-x64"):
            for notarized in (True, False):
                with self.subTest(target=target, notarized=notarized):
                    self.pack_mac_app(target, notarized=notarized)
                    result = self.verify(target)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"full commit {self.revision}", result.stdout)
                    self.archive(target).unlink()

    def test_a_renamed_macos_zip_is_rejected_even_with_a_matching_checksum(self):
        self.pack_all()
        target = "darwin-x64"
        path = self.archive(target)
        shutil.copyfile(self.archive("darwin-arm64"), path)
        path.with_suffix(".zip.sha256").write_bytes(assets.checksum(path))
        self.assertRefused(self.verify(target), "not a Mach-O executable for darwin-x64")
        self.assertRefused(self.assemble("--dry-run"), "not a Mach-O executable for darwin-x64")

    def test_release_requires_the_intel_archive_and_checksum(self):
        self.pack_all()
        env = {"ENGRAM_REQUIRES_CORE": "0.25.0"}
        self.assertEqual(self.assemble(**env).returncode, 0)
        for name in ("ck-engram-darwin-x64.zip", "ck-engram-darwin-x64.zip.sha256"):
            with self.subTest(name=name):
                path = self.output / name
                data = path.read_bytes()
                path.unlink()
                self.assertRefused(self.assets("check-release", self.output, self.revision, "--page", self.page, **env),
                                   f"missing ['{name}']")
                path.write_bytes(data)
                built = self.built / name
                built.unlink()
                self.assertRefused(self.assets("assemble", self.built, self.base / "missing", self.revision,
                                               "--page", self.page, **env), f"missing ['{name}']")
                built.write_bytes(data)

    def test_macos_zip_cannot_hold_a_plain_program(self):
        self.pack_all()
        target = "darwin-arm64"
        path = self.archive(target)
        with ZipFile(path, "w") as archive:
            archive.write(self.program, "ck-engram")
            archive.write(self.notices, "THIRD-PARTY-NOTICES.md")
        path.with_suffix(".zip.sha256").write_bytes(assets.checksum(path))
        self.assertRefused(self.verify(target), "expected only CortexKit.app")
        self.assertRefused(self.assemble("--dry-run"), "expected only CortexKit.app")

    def test_macos_zip_rejects_an_extra_file_even_inside_the_app(self):
        self.pack_mac_app()
        path = self.archive("darwin-arm64")
        with ZipFile(path, "a") as archive:
            archive.writestr("CortexKit.app/Contents/Resources/extra.txt", "unexpected")
        path.with_suffix(".zip.sha256").write_bytes(assets.checksum(path))
        self.assertRefused(self.verify("darwin-arm64"), "unexpected or invalid entry")

    def test_macos_check_does_not_replace_an_incorrect_checksum(self):
        self.pack_mac_app()
        sidecar = self.archive("darwin-arm64").with_suffix(".zip.sha256")
        sidecar.write_bytes(b"incorrect\n")
        self.assertRefused(self.verify("darwin-arm64"), "checksum does not match the ZIP")
        self.assertEqual(sidecar.read_bytes(), b"incorrect\n")

    def test_macos_app_rejects_wrong_commit_and_leaked_paths(self):
        target = "darwin-arm64"
        other_commit = self.revision[:-1] + ("1" if self.revision[-1] == "0" else "0")
        program(self.program, self.revision, manifest_revision=other_commit)
        self.pack_mac_app()
        self.assertRefused(self.verify(target), "--manifest names commit")
        self.archive(target).unlink()
        program(self.program, self.revision)
        self.notices.write_text(f"license {self.root}/target/licenses.md", encoding="utf-8")
        self.pack_mac_app()
        self.assertRefused(self.verify(target), "contains a path under the source checkout")

    def test_missing_or_empty_license_texts_are_refused(self):
        self.notices.unlink()
        self.assertRefused(self.pack(), "notices.md is missing")
        self.assertFalse(self.archive().exists())
        self.notices.write_text("", encoding="utf-8")
        self.assertEqual(self.pack().returncode, 0)
        self.assertRefused(self.verify(), "THIRD-PARTY-NOTICES.md")
        self.archive().unlink()
        with ZipFile(self.archive(), "x") as archive:
            archive.write(self.program, arcname="ck-engram")
        self.assertRefused(self.verify(), "THIRD-PARTY-NOTICES.md")

    def test_any_other_file_in_the_archive_is_refused(self):
        for name, content in {"DESIGN.md": b"internal", **CAUSES_PAIR}.items():
            with self.subTest(name=name):
                self.pack()
                with ZipFile(self.archive(), "a") as archive:
                    archive.writestr(name, content)
                self.assertRefused(self.verify(), "expected only")
                self.archive().unlink()

    def test_verify_target_refuses_any_difference_in_raw_causes_stdout(self):
        self.assertTrue(CAUSES_BYTES.endswith(b"\n"))
        for actual in (b"", b"{}\n", CAUSES_BYTES[:-1], CAUSES_BYTES.replace(b"\n", b"\r\n")):
            with self.subTest(length=len(actual)):
                program(self.program, self.revision, causes=actual)
                self.pack()
                self.assertRefused(self.verify(), "--causes stdout differs from causes-engram.json")
                self.assertFalse(self.archive().with_suffix(".zip.sha256").exists())
                self.archive().unlink()

    def test_packaged_binaries_of_another_build_are_refused(self):
        for name, stamp in {
            "dirty": (self.revision, VERSION, "-dirty"),
            "version": (self.revision, "1.2.4", ""),
            "commit": ("f" * 40, VERSION, ""),
        }.items():
            with self.subTest(name):
                program(self.program, *stamp)
                self.pack()
                self.assertRefused(self.verify(), "--version reports")
                self.assertFalse(self.archive().with_suffix(".zip.sha256").exists())
                self.archive().unlink()

    def test_a_path_of_the_build_machine_is_refused_and_not_printed(self):
        home = self.base / "home-of-someone"
        with self.program.open("a", encoding="utf-8") as script:
            script.write(f"# {home}/.cargo/registry/src/lib.rs\n")
        self.pack()
        result = self.verify(HOME=str(home))
        self.assertRefused(result, "contains a path under the home folder: .../.cargo/registry/src/lib.rs")
        self.assertNotIn(str(home), result.stderr + result.stdout)

    def test_a_program_that_cannot_run_here_is_checked_by_its_bytes(self):
        cannot_run = {"RELEASE_RUNNER": assets.CANNOT_RUN}
        for content, reason in (
            (self.revision.encode() + CAUSES_BYTES, None),
            (self.revision[:12].encode() + CAUSES_BYTES, "does not contain commit"),
            (f"{self.revision} (%-dirty)".encode() + CAUSES_BYTES, "uncommitted tree"),
            (self.revision.encode(), "does not contain the exact causes-engram.json bytes"),
            (self.revision.encode() + CAUSES_BYTES[:-1], "does not contain the exact causes-engram.json bytes"),
        ):
            with self.subTest(reason=reason, length=len(content)):
                self.program.write_bytes(content)
                self.pack()
                result = self.verify(**cannot_run)
                if reason:
                    self.assertRefused(result, reason)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("--causes NOT RUN; the program contains the exact causes-engram.json bytes",
                                  result.stdout)
                self.assertRefused(self.verify(**cannot_run, GITHUB_ACTIONS="true"), "must be built where")
                self.archive().unlink()

    def test_windows_spellings_of_a_build_path_are_found(self):
        content = rb"panicked at c:\Users\Someone\.cargo\registry/src/lib.rs"
        with patch.object(assets.os.path, "abspath", str), patch.object(assets.os.path, "realpath", str):
            with self.assertRaisesRegex(ValueError, "Cargo's home"):
                assets.check_no_build_paths("ck-engram.exe", content, {"Cargo's home": r"C:\Users\Someone\.cargo"})
            assets.check_no_build_paths("ck-engram.exe", content, {"Cargo's home": r"C:\Users\Some"})
            # A build folder that is a link to a drive's root must not match every web address.
            assets.check_no_build_paths("ck-engram.exe", b"https://example.com", {"the build output folder": "S:\\"})

    def test_windows_paths_stored_as_utf_16_are_found(self):
        path = "C:\\Users\\JANE-D~1\\CARGO~1\\mem.c".encode("utf-16-le")
        for content in (path, b"\x01" + path):
            with self.subTest(content=content):
                with self.assertRaisesRegex(ValueError, "home folder"):
                    assets.check_no_home_folder("ck-engram.exe", content)

    def test_any_home_folder_in_the_program_is_refused(self):
        for path in ("/Users/jane-doe/src/lib.rs", "/home/jane-doe/src/lib.rs", r"c:\users\JANE-D~1\CARGO~1\rsa.c"):
            with self.subTest(path=path):
                program(self.program, self.revision)
                with self.program.open("a", encoding="utf-8") as script:
                    script.write(f"# {path}\n")
                self.pack()
                result = self.verify()
                self.assertRefused(result, "contains a path in someone's home folder")
                self.assertNotIn("jane-d", (result.stderr + result.stdout).lower())
                self.archive().unlink()
        assets.check_no_home_folder("ck-engram", b"https://example.com/users/someone/ and /cargo/registry/src/")

    def test_a_windows_program_without_a_name_is_refused(self):
        assets.check_windows_name("ck-engram.exe", b"MZ" + "Backup and Restore".encode("utf-16-le"))
        with self.assertRaisesRegex(ValueError, "would show no name"):
            assets.check_windows_name("ck-engram.exe", b"MZ Backup and Restore")

    def test_a_complete_release_is_assembled(self):
        self.pack_all()
        result = self.assemble(ENGRAM_REQUIRES_CORE="0.25.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((self.output / "release-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest, {"binaries": {"ck-engram": {"reports": self.revision[:12]}},
                                    "requires_core": "0.25.0", "restore": {"how": "nothing"},
                                    "stores": {"store.db": 83}})
        # The installer refuses a program whose --version lacks this text.
        version = subprocess.check_output([self.program, "--version"], text=True)
        self.assertIn(manifest["binaries"]["ck-engram"]["reports"], version)
        self.assertCausesPair(self.output)
        self.assertEqual(len(list(self.output.iterdir())), 2 * len(assets.TARGETS) + 5)

    def test_an_empty_core_floor_refuses_a_release_and_allows_a_rehearsal(self):
        self.pack_all()
        for floor in ("", "0.25", "v0.25.0"):
            with self.subTest(floor=floor):
                self.assertRefused(self.assemble(ENGRAM_REQUIRES_CORE=floor), "ENGRAM_REQUIRES_CORE must be set")
                self.assertRefused(self.assets("check-floor", ENGRAM_REQUIRES_CORE=floor), "ENGRAM_REQUIRES_CORE")
                self.assertFalse(self.output.exists())
        result = self.assemble("--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("requires_core", (self.output / "release-manifest.json").read_text(encoding="utf-8"))

    def test_a_missing_archive_is_refused(self):
        self.pack_all()
        self.archive("windows-arm64").unlink()
        self.archive("windows-arm64").with_suffix(".zip.sha256").unlink()
        missing = "missing ['ck-engram-windows-arm64.zip', 'ck-engram-windows-arm64.zip.sha256']"
        self.assertRefused(self.assemble(ENGRAM_REQUIRES_CORE="0.25.0"), missing)
        self.assertRefused(self.assemble("--dry-run"), missing)
        without = ("--without", "windows-arm64")
        self.assertRefused(self.assemble(*without, ENGRAM_REQUIRES_CORE="0.25.0"), "a release needs every archive")
        result = self.assemble("--dry-run", *without)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REHEARSAL: built without windows-arm64", result.stdout)

    def test_assemble_accepts_a_rehearsal_with_or_without_the_exact_pair(self):
        self.pack_all()
        excluded = "windows-arm64"
        self.archive(excluded).unlink()
        self.archive(excluded).with_suffix(".zip.sha256").unlink()
        for with_pair in (False, True):
            with self.subTest(with_pair=with_pair):
                if with_pair:
                    for name, content in CAUSES_PAIR.items():
                        (self.built / name).write_bytes(content)
                result = self.assemble("--dry-run", "--without", excluded)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertCausesPair(self.output)
                if with_pair:
                    self.assertCausesPair(self.built)
        result = self.assets("assemble", self.built, self.output, self.revision, "--page", self.page,
                             "--dry-run", "--without", excluded)
        self.assertRefused(result, "File exists")
        self.assertCausesPair(self.output)

    def test_assemble_refuses_an_incomplete_or_different_pair_without_overwriting(self):
        self.pack_all()
        for name, content in CAUSES_PAIR.items():
            with self.subTest(name=name):
                for member in CAUSES_PAIR:
                    (self.built / member).unlink(missing_ok=True)
                (self.built / name).write_bytes(content)
                self.assertRefused(self.assemble("--dry-run"), "causes pair is incomplete")
                self.assertFalse(self.output.exists())
                self.assertEqual((self.built / name).read_bytes(), content)
                other = next(iter(CAUSES_PAIR.keys() - {name}))
                self.assertFalse((self.built / other).exists())
                (self.built / other).write_bytes(CAUSES_PAIR[other])
                (self.built / name).write_bytes(b"different\n")
                self.assertRefused(self.assemble("--dry-run"), f"{name}: differs")
                self.assertFalse(self.output.exists())
                self.assertEqual((self.built / name).read_bytes(), b"different\n")
                self.assertEqual((self.built / other).read_bytes(), CAUSES_PAIR[other])

    def test_a_release_whose_store_format_is_unknown_is_refused(self):
        # Without the number the installer makes no copy of the store, and an
        # undone upgrade could leave a store that the old program can't use.
        own = assets.own_target()
        wrong = [({name: number}, message) for name, message in
                 (("store_format", "names no store format to declare"), ("store_schema", "names no store schema number"))
                 for number in (None, "", "0", "83-dirty")]
        for numbers, reason in (*wrong, ({"store_format": "86"}, "its newest schema is 85")):
            with self.subTest(numbers=numbers):
                program(self.program, self.revision, store_format=numbers.get("store_format", "83"),
                        store_schema=numbers.get("store_schema", "85"))
                self.pack_all()
                self.assertRefused(self.assemble(ENGRAM_REQUIRES_CORE="0.25.0"), reason)
                shutil.rmtree(self.built)
        program(self.program, self.revision)
        self.pack_all()
        self.archive(own).unlink()
        self.archive(own).with_suffix(".zip.sha256").unlink()
        self.assertRefused(self.assemble("--dry-run", "--without", own), f"assembling needs the {own} archive")

    def test_a_tag_publishes_only_the_finished_folder_of_its_own_commit(self):
        floor = {"ENGRAM_REQUIRES_CORE": "0.25.0"}
        self.pack_all()

        def check(revision=self.revision, **env):
            return self.assets("check-release", self.output, revision, "--page", self.page, **{**floor, **env})

        def changed(name, content):
            path = self.output / name
            original = path.read_bytes() if path.exists() else None
            path.write_bytes(content)
            result = check()
            path.unlink() if original is None else path.write_bytes(original)
            return result

        self.assertEqual(self.assemble(**floor).returncode, 0)
        result = check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(assets.checksum(self.output / "ck-engram-linux-x64.zip").decode(), result.stdout)
        self.assertRefused(check("f" * 40), "isn't the manifest of")
        self.assertRefused(check(ENGRAM_REQUIRES_CORE="0.25.1"), "isn't the manifest of")
        self.assertRefused(check(ENGRAM_REQUIRES_CORE=""), "ENGRAM_REQUIRES_CORE must be set")
        self.assertRefused(changed("ck-engram-linux-x64.zip", b"other"), "checksum does not match the ZIP")
        self.assertRefused(changed("module-engram.md", b"# Another page\n"), "module-engram.md: differs")
        self.assertRefused(changed("module-engram.md.sha256", b"other"), "checksum does not match the page")
        for name, content in CAUSES_PAIR.items():
            with self.subTest(name=name):
                self.assertRefused(changed(name, b"other\n"), f"{name}: differs")
                (self.output / name).unlink()
                self.assertRefused(check(), f"missing ['{name}']")
                (self.output / name).write_bytes(content)
        archive = self.output / self.archive().name
        original = archive.read_bytes()
        with ZipFile(archive, "a") as zipped:
            for name, content in CAUSES_PAIR.items():
                zipped.writestr(name, content)
        sidecar = archive.with_suffix(".zip.sha256")
        sidecar.write_bytes(assets.checksum(archive))
        self.assertRefused(check(), "expected only a nonempty ck-engram and THIRD-PARTY-NOTICES.md")
        archive.write_bytes(original)
        sidecar.write_bytes(assets.checksum(archive))
        self.assertRefused(changed("DESIGN.md", b"internal"), "unexpected ['DESIGN.md']")
        (self.output / "ck-engram-windows-x64.zip").unlink()
        self.assertRefused(check(), "missing ['ck-engram-windows-x64.zip']")

    def test_the_packages_come_from_the_one_run_by_hand_on_the_commit(self):
        executable(self.tools / "gh", """[ "$1" = api ] || exit 90
case "$2" in
  */artifacts*) cat "$MOCK/artifacts.json" ;;
  *) cat "$MOCK/${2##*/}.json" ;;
esac
""")

        def find(*runs):
            listed = []
            for number, change in enumerate(runs, 1):
                run = {"event": "workflow_dispatch", "conclusion": "success", "sha": self.revision, "expired": False,
                       "path": ".github/workflows/release.yml", **change}
                listed.append({"expired": run["expired"], "workflow_run": {"id": number, "head_sha": run["sha"]}})
                (self.base / f"{number}.json").write_text(json.dumps(run))
            (self.base / "artifacts.json").write_text(json.dumps({"artifacts": listed}))
            return self.assets("tested-run", self.revision, MOCK=str(self.base), GITHUB_REPOSITORY="cortexkit/engram")

        others = ({"sha": "f" * 40}, {"expired": True}, {"event": "push"}, {"conclusion": "failure"},
                  {"path": ".github/workflows/ci.yml"})
        result = find(*others, {})
        self.assertEqual((result.returncode, result.stdout), (0, f"{len(others) + 1}\n"), result.stderr)
        self.assertRefused(find(*others), "no finished run made packages")
        self.assertRefused(find({}, {}), "runs [1, 2] all made packages")

    def test_a_changed_byte_is_refused(self):
        self.pack_all()
        content = bytearray(self.archive().read_bytes())
        content[len(content) // 2] ^= 1
        self.archive().write_bytes(content)
        self.assertRefused(self.assemble(ENGRAM_REQUIRES_CORE="0.25.0"), "checksum does not match the ZIP")
        self.assertRefused(self.assemble("--dry-run"), "checksum does not match the ZIP")


class LinuxToolsTest(ScratchRepository):
    def test_a_download_with_another_checksum_is_refused(self):
        executable(self.tools / "uname", "echo x86_64\n")
        executable(self.tools / "curl", """while [ "$1" != -o ]; do shift; done
echo 'something else' > "$2"
""")
        if shutil.which("sha256sum") is None:
            executable(self.tools / "sha256sum", 'exec shasum -a 256 -c -s\n')
        tools = self.base / "tools"
        result = self.run_script("bash", "scripts/release/install-linux-tools.sh", tools, LINUX["linux-x64"])
        self.assertRefused(result, "wrong SHA-256 for zig-x86_64-linux-0.15.2.tar.xz")
        self.assertEqual(list(tools.glob("*.tar.xz")), [])


class RehearsalTest(ScratchRepository):
    def setUp(self):
        super().setUp()
        executable(self.tools / "cargo", f"""[ "$1" = metadata ] || exit 92
echo '{json.dumps({"packages": [{"name": "engram-module", "version": VERSION}]})}'
""")
        executable(self.tools / "rustup", """case "$*" in
  'show home') echo "$PWD" ;;
  'component add rust-src') ;;
  *) exit 92 ;;
esac
""")
        executable(self.tools / "readelf", "echo '  0x0010: Name: GLIBC_2.17  Flags: none  Version: 2'\n")
        (self.root / "scripts/release/install-linux-tools.sh").write_text(
            'mkdir -p "$1" && printf ":\\n" > "$1/env.sh"\n', encoding="utf-8")
        (self.root / "scripts/release/third_party_notices.py").write_text("""\
from pathlib import Path
import sys

if sys.argv[1] == "generate":
    Path(sys.argv[sys.argv.index("--output") + 1]).write_bytes(b"license texts\\n")
elif sys.argv[1] != "check":
    sys.exit(92)
""", encoding="utf-8")
        self.programs = self.base / "programs"
        for target in LINUX:
            program(self.programs / target / "ck-engram", self.revision)
        self.output = self.base / "rehearsal"

    def rehearse(self, *targets):
        return self.run_script("bash", "scripts/release/rehearse.sh", "--programs", self.programs, self.output,
                               *targets)

    def test_rehearsal_attaches_the_pair_and_can_add_a_different_target(self):
        result = self.rehearse("linux-x64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCausesPair(self.output)
        first = {path.name: path.read_bytes() for path in self.output.iterdir()}
        result = self.rehearse("linux-arm64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCausesPair(self.output)
        archive = self.output / "ck-engram-linux-arm64.zip"
        self.assertTrue(archive.is_file())
        self.assertTrue(archive.with_suffix(".zip.sha256").is_file())
        self.assertRefused(self.rehearse("linux-x64"), "File exists")
        self.assertEqual({name: (self.output / name).read_bytes() for name in first}, first)

    def test_rehearsal_accepts_a_folder_containing_only_the_exact_pair(self):
        self.output.mkdir()
        for name, content in CAUSES_PAIR.items():
            (self.output / name).write_bytes(content)
        result = self.rehearse("linux-x64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCausesPair(self.output)
        self.assertTrue((self.output / "ck-engram-linux-x64.zip").is_file())

    def test_rehearsal_refuses_an_incomplete_or_different_pair_without_overwriting(self):
        for name, content in CAUSES_PAIR.items():
            with self.subTest(name=name):
                shutil.rmtree(self.output, ignore_errors=True)
                self.output.mkdir()
                (self.output / name).write_bytes(content)
                self.assertRefused(self.rehearse("linux-x64"), "causes pair is incomplete")
                self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir()}, {name: content})
                different = {**CAUSES_PAIR, name: b"different\n"}
                for member, value in different.items():
                    (self.output / member).write_bytes(value)
                self.assertRefused(self.rehearse("linux-x64"), f"{name}: differs")
                self.assertEqual({path.name: path.read_bytes() for path in self.output.iterdir()}, different)

    def test_rehearsal_does_not_attach_the_pair_until_every_target_is_verified(self):
        program(self.programs / "linux-arm64/ck-engram", self.revision, causes=b"")
        result = self.rehearse("linux-x64", "linux-arm64")
        self.assertRefused(result, "--causes stdout differs")
        self.assertTrue((self.output / "ck-engram-linux-x64.zip.sha256").is_file())
        self.assertTrue(CAUSES_PAIR.keys().isdisjoint(path.name for path in self.output.iterdir()))


class NoticesTest(ScratchRepository):
    """Run the wrapper against a scratch copy of the shared step."""

    def setUp(self):
        super().setUp()
        self.commons = self.base / "commons"
        step = self.commons / notices.STEP
        step.mkdir(parents=True)
        (step / "notices.py").write_text(
            "import pathlib, sys\n"
            "pathlib.Path(sys.argv[sys.argv.index('--output') + 1]).write_text(' '.join(sys.argv[1:]))\n",
            encoding="utf-8")
        for command in (["init", "--quiet"], ["add", "--all"], ["commit", "--quiet", "--message", "step"]):
            subprocess.run(["git", *command], cwd=self.commons, env=self.env, check=True)
        self.pin = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.commons, env=self.env,
                                           text=True).strip()
        self.output = self.base / "notices.md"

    def generate(self, *flags, pin=None, target=LINUX["linux-arm64"], **env):
        stderr = io.StringIO()
        command = ["third_party_notices.py", "generate", "--target", target, "--output", str(self.output), *flags]
        env = {**self.env, "CORTEXKIT_COMMONS_REPOSITORY": str(self.commons), **env}
        with patch.object(notices, "PIN", pin or self.pin), patch.object(notices, "ROOT", self.root), \
                patch.object(sys, "argv", command), patch.dict(os.environ, env, clear=True), \
                contextlib.redirect_stderr(stderr):
            try:
                notices.main()
                return 0, stderr.getvalue()
            except SystemExit as stop:
                return stop.code, stderr.getvalue()

    def test_runs_the_step_at_the_pin(self):
        self.assertEqual(self.generate(), (0, ""))
        self.assertIn(f"--target {LINUX['linux-arm64']}.2.28 --linker zig --program-name Backup and Restore",
                      self.output.read_text(encoding="utf-8"))

    def test_only_linux_programs_are_described_as_linked_by_zig(self):
        for target in ("aarch64-apple-darwin", "x86_64-pc-windows-msvc"):
            with self.subTest(target=target):
                self.assertEqual(self.generate(target=target), (0, ""))
                self.assertIn(f"--target {target} --program-name", self.output.read_text(encoding="utf-8"))

    def test_a_source_without_the_pinned_commit_is_refused(self):
        code, _ = self.generate(pin="f" * 40)
        self.assertEqual(code, 1)
        self.assertFalse(self.output.exists())


class WorkflowTest(ScratchRepository):
    """Run the workflow's own tag checks, and compare it with the scripts and CI."""

    def setUp(self):
        super().setUp()
        self.text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.workflow = yaml.safe_load(self.text)
        self.steps = {step.get("name"): step for step in self.workflow["jobs"]["verify"]["steps"]}

    @staticmethod
    def ci_jobs():
        """Every job name GitHub shows for a ci.yml run, made the way GitHub makes it."""
        names = []
        for job, definition in yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"].items():
            matrix = definition["strategy"]["matrix"]
            rows = matrix["include"] if "include" in matrix else [
                dict(zip(matrix, values)) for values in itertools.product(*matrix.values())]
            names += [f"{job} ({', '.join(str(value) for value in row.values())})" for row in rows]
        return sorted(names)

    def run_step(self, name, **env):
        return self.run_script("bash", "-e", "-c", self.steps[name]["run"], **env)

    def test_release_targets_match_the_packaging_script(self):
        rows = self.workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
        self.assertEqual([row["target"] for row in rows], list(assets.TARGETS))
        intel = next(row for row in rows if row["target"] == "darwin-x64")
        self.assertEqual(intel, {"target": "darwin-x64", "runner": "macos-latest",
                                 "host": "aarch64-apple-darwin", "rust-target": "x86_64-apple-darwin"})

    def test_native_macos_host_check_refuses_wrong_or_translated_workers(self):
        executable(self.tools / "uname", 'test "$*" = -sm && printf "%s\\n" "$MACHINE"\n')
        executable(self.tools / "sysctl", '''test "$*" = '-in sysctl.proc_translated' || exit 92
printf '%s' "$TRANSLATED"
''')

        def verify(arch, machine, runner, translated=""):
            return self.run_script("bash", "scripts/check-macos-host.sh", arch, MACHINE=machine,
                                   RUNNER_ARCH=runner, TRANSLATED=translated, GITHUB_ACTIONS="true")

        for arch, machine, runner, translated in (("x86_64", "Darwin x86_64", "X64", ""),
                                                     ("arm64", "Darwin arm64", "ARM64", "0")):
            result = verify(arch, machine, runner, translated)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRefused(verify("x86_64", "Darwin arm64", "X64"), "expected native Darwin x86_64")
        self.assertRefused(verify("x86_64", "Darwin x86_64", "ARM64"), "expected native Darwin x86_64")
        self.assertRefused(verify("x86_64", "Darwin x86_64", "X64", "1"), "running under Rosetta")

    def test_both_macos_packages_must_start_on_native_macos_before_assembly(self):
        jobs = self.workflow["jobs"]
        self.assertIn("oldest-macos", jobs["assemble"]["needs"])
        startup = jobs["oldest-macos"]
        self.assertEqual(startup["runs-on"], "${{ matrix.runner }}")
        self.assertEqual(startup["strategy"]["matrix"]["include"], [
            {"target": "darwin-arm64", "runner": "macos-15", "arch": "arm64"},
            {"target": "darwin-x64", "runner": "macos-15-intel", "arch": "x86_64"},
        ])
        _, native, download, start = startup["steps"]
        self.assertEqual(native["run"], 'bash scripts/check-macos-host.sh "$MAC_ARCH"')
        self.assertEqual(native["env"]["MAC_ARCH"], "${{ matrix.arch }}")
        self.assertEqual(download["with"]["name"], "build-${{ matrix.target }}")
        self.assertEqual(start["working-directory"], download["with"]["path"])
        self.assertEqual(start["env"]["RELEASE_TARGET"], "${{ matrix.target }}")
        self.assertEqual(start["env"]["MAC_ARCH"], "${{ matrix.arch }}")

    def test_startup_checks_the_named_zip_and_native_executable_before_launching(self):
        start = self.workflow["jobs"]["oldest-macos"]["steps"][-1]["run"]
        path = self.root / "ck-engram-darwin-x64.zip"
        path.write_bytes(b"mock package")
        sidecar = path.with_suffix(".zip.sha256")
        sidecar.write_bytes(assets.checksum(path))
        executable(self.tools / "shasum", f'''test "$1:$2" = '-a:256' || exit 90
exec {shlex.quote(sys.executable)} -c 'import hashlib, pathlib, sys; p = pathlib.Path(sys.argv[1]); print(hashlib.sha256(p.read_bytes()).hexdigest(), "", p.name)' "$3"
''')
        executable(self.tools / "sw_vers", "exit 0\n")
        executable(self.tools / "otool", '''test "$*" = '-L CortexKit.app/Contents/MacOS/ck-engram' || exit 90
printf '%s:\\n\\t%s\\n' "$2" /usr/lib/libSystem.B.dylib
''')
        executable(self.tools / "ditto", '''test "$*" = '-x -k ck-engram-darwin-x64.zip .' || exit 90
mkdir -p CortexKit.app/Contents/MacOS
cp "$FIXTURE" CortexKit.app/Contents/MacOS/ck-engram
''')
        executable(self.tools / "lipo", '''test "$*" = '-archs CortexKit.app/Contents/MacOS/ck-engram' || exit 90
printf '%s\\n' "$MOCK_ARCH"
''')
        calls = self.base / "calls"
        for tool in ("xattr", "xcrun", "spctl"):
            executable(self.tools / tool, f'printf "%s\\n" "{tool} $*" >> "$CALLS"\n')
        fixture = self.base / "program"
        program(fixture, self.revision)

        def run(arch):
            return self.run_script("bash", "-c", start, MAC_ARCH="x86_64", MOCK_ARCH=arch, CALLS=str(calls),
                                   RELEASE_TARGET="darwin-x64", RELEASE_VERSION=VERSION,
                                   RELEASE_REVISION=self.revision, FIXTURE=str(fixture))

        self.assertRefused(run("arm64"), "expected only x86_64")
        self.assertFalse(calls.exists())
        otool = self.tools / "otool"
        original = otool.read_text()
        otool.write_text(original.replace("/usr/lib/", "/opt/homebrew/lib/"))
        self.assertRefused(run("x86_64"), "Unexpected dependency")
        self.assertFalse(calls.exists())
        otool.write_text(original)
        sidecar.write_bytes(assets.checksum(path).replace(b"darwin-x64", b"darwin-arm64"))
        self.assertNotEqual(run("x86_64").returncode, 0)
        self.assertFalse(calls.exists())
        sidecar.write_bytes(assets.checksum(path))
        result = run("x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        actions = calls.read_text().splitlines()
        self.assertTrue(actions[0].startswith("xattr -r -w com.apple.quarantine "))
        self.assertEqual(actions[1:], ["xcrun stapler validate CortexKit.app",
                                       "spctl --assess --type execute --verbose=2 CortexKit.app"])
        other_commit = self.revision[:-1] + ("1" if self.revision[-1] == "0" else "0")
        program(fixture, self.revision, manifest_revision=other_commit)
        self.assertRefused(run("x86_64"), "expected commit")

    def test_a_run_by_hand_builds_and_a_tag_publishes_without_building(self):
        jobs = self.workflow["jobs"]
        self.assertEqual(jobs["build"]["if"], "github.event_name == 'workflow_dispatch' && !inputs.rehearse_publishing")
        self.assertEqual(jobs["publish"]["if"],
                         "github.event_name == 'push' && github.ref_type == 'tag' || inputs.rehearse_publishing")
        self.assertEqual(jobs["publish"]["needs"], "verify")
        self.assertIs(self.workflow[True]["workflow_dispatch"]["inputs"]["rehearse_publishing"]["default"], False)
        self.assertRegex(self.workflow["env"]["ENGRAM_REQUIRES_CORE"], r"^\d+\.\d+\.\d+$")

    def test_macos_build_and_final_gate_use_the_same_pinned_shared_action(self):
        steps = self.workflow["jobs"]["build"]["steps"]
        action = "cortexkit/commons/.github/actions/macos-module-app@"
        app_steps = [step for step in steps if step.get("uses", "").startswith(action)]
        self.assertEqual([step["with"]["mode"] for step in app_steps], ["build", "check"])
        build, check = app_steps
        self.assertRegex(build["uses"].removeprefix(action), r"\A[0-9a-f]{40}\Z")
        self.assertEqual(check["uses"], build["uses"])
        self.assertEqual(steps[-2], check)
        self.assertTrue(steps[-1]["uses"].startswith("actions/upload-artifact@"))
        for step in app_steps:
            self.assertEqual(step["with"]["module-id"], "engram")
            self.assertEqual(step["if"], "runner.os == 'macOS'")
        self.assertEqual(check["with"]["archive"], "${{ steps.app.outputs.archive }}")
        self.assertEqual(check["with"]["notarized"], "true")
        self.assertEqual(check["with"]["team-id"], "5R5846NBPW")
        self.assertNotIn("identity", build["with"])
        rehearsal = (ROOT / "scripts/release/rehearse.sh").read_text(encoding="utf-8")
        self.assertIn(f"pin={build['uses'].removeprefix(action)}\n", rehearsal)

    def test_the_tag_must_equal_the_crate_version(self):
        executable(self.tools / "cargo", f"""echo '{json.dumps({"packages": [
            {"name": "engram-core", "version": "9.9.9"}, {"name": "engram-module", "version": VERSION}]})}'
""")
        step = "Compare the tag against the ck-engram crate version"
        output = self.base / "output"
        env = {"GITHUB_SHA": self.revision, "GITHUB_EVENT_NAME": "push", "GITHUB_OUTPUT": str(output)}
        for tag in ("v1.2.4", VERSION, "v9.9.9"):
            with self.subTest(tag=tag):
                self.assertRefused(self.run_step(step, GITHUB_REF_NAME=tag, **env), "does not match")
                self.assertFalse(output.exists())
        result = self.run_step(step, GITHUB_REF_NAME=f"v{VERSION}", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_text(), f"revision={self.revision}\nversion={VERSION}\n")

    def test_publishing_compares_what_github_stored_and_a_rehearsal_deletes_its_draft(self):
        executable(self.tools / "gh", """echo "$*" >> "$CALLS"
case "$1 $2" in
  'release view') [ -n "$MOCK_DRAFT" ] || exit 1; echo "$MOCK_DRAFT" ;;
  'release download') mkdir draft-assets && cp release-assets/* draft-assets/ && [ -z "$MOCK_DAMAGE" ] || echo x > draft-assets/a ;;
  'api '*) echo "$MOCK_TAG" ;;
esac
""")
        script = self.workflow["jobs"]["publish"]["steps"][-1]["run"]
        for folder, name in (("release-assets", "a"), ("release-text", "title.txt")):
            (self.root / folder).mkdir()
            (self.root / folder / name).write_text("text")
        for name, content in CAUSES_PAIR.items():
            (self.root / "release-assets" / name).write_bytes(content)
        calls = self.base / "calls"

        def publish(**env):
            calls.unlink(missing_ok=True)
            shutil.rmtree(self.root / "draft-assets", ignore_errors=True)
            result = self.run_script("bash", "-e", "-c", script, **{
                "GITHUB_REF_NAME": "v1.2.3", "GITHUB_RUN_ID": "7", "GITHUB_REPOSITORY": "cortexkit/engram",
                "GITHUB_STEP_SUMMARY": str(self.base / "summary"), "RELEASE_REVISION": self.revision,
                "REHEARSAL": "false", "MOCK_DRAFT": "", "MOCK_DAMAGE": "", "MOCK_TAG": self.revision,
                "CALLS": str(calls), **env})
            return result, calls.read_text()

        public = "release edit v1.2.3 --draft=false"
        result, made = publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        create = next(line.split() for line in made.splitlines() if line.startswith("release create "))
        draft = create.index("--draft")
        self.assertEqual(create[:3], ["release", "create", "v1.2.3"])
        self.assertCountEqual(create[3:draft], [f"release-assets/{name}" for name in ("a", *CAUSES_PAIR)])
        self.assertEqual(create[draft:draft + 2], ["--draft", "--verify-tag"])
        self.assertCausesPair(self.root / "draft-assets")
        self.assertIn(public, made)
        for env in ({"MOCK_DAMAGE": "1"}, {"MOCK_TAG": "f" * 40}, {"MOCK_DRAFT": "false"}):
            with self.subTest(env=env):
                result, made = publish(**env)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(public, made)
        result, made = publish(MOCK_DRAFT="true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertLess(made.index("release delete v1.2.3"), made.index("release create v1.2.3"))
        for damage, expected in (("", 0), ("1", 1)):
            with self.subTest(damage=damage):
                result, made = publish(REHEARSAL="true", MOCK_DAMAGE=damage)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertIn("release create rehearsal-7", made)
                self.assertTrue(made.endswith("release delete rehearsal-7 --yes\n"), made)
                self.assertNotIn("--draft=false", made)

    @unittest.skipUnless(shutil.which("jq"), "gh's --jq filters need jq to run here")
    def test_a_tag_needs_a_core_floor_the_main_branch_and_every_ci_job(self):
        executable(self.tools / "python3", f'exec {sys.executable} "$@"\n')
        executable(self.tools / "gh", """shift; command=$1
while [ "$1" != --jq ]; do shift; done
if [ "$command" = list ]; then file=$MOCK_RUNS; else file=$MOCK_JOBS; fi
jq -r "$2" "$file"
""")
        runs, jobs = self.base / "runs.json", self.base / "jobs.json"
        runs.write_text(json.dumps([{"databaseId": 7, "headBranch": "master"}]))
        green = [{"name": name, "conclusion": "success"} for name in self.ci_jobs()]

        def check(listed=green, floor="0.25.0"):
            jobs.write_text(json.dumps({"status": "completed", "conclusion": "success", "jobs": listed}))
            return self.run_step("Require a core floor and green push CI before publishing", REVISION=self.revision,
                                 ENGRAM_REQUIRES_CORE=floor, GITHUB_REPOSITORY="cortexkit/engram",
                                 MOCK_RUNS=str(runs), MOCK_JOBS=str(jobs))

        self.assertRefused(check(), "has not landed on origin/master")
        self.git("update-ref", "refs/remotes/origin/master", self.revision)
        result = check()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertRefused(check(floor=""), "ENGRAM_REQUIRES_CORE must be set")
        for index, job in enumerate(green):
            with self.subTest(job=job["name"]):
                skipped = [*green[:index], {**job, "conclusion": "skipped"}, *green[index + 1:]]
                self.assertRefused(check(skipped), "passed every job")
        runs.write_text(json.dumps([{"databaseId": 7, "headBranch": "train/next"}]))
        self.assertRefused(check(), "passed every job")


if __name__ == "__main__":
    unittest.main()
