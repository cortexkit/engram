"""Package and verify the archives the CortexKit installer downloads for engram."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile


ROOT = Path(__file__).resolve().parents[2]
BINARY = "ck-engram"
# License texts of everything in the ZIP, written by the shared release step.
NOTICES = "THIRD-PARTY-NOTICES.md"
MAC_TARGET = "darwin-arm64"
MAC_CONTENTS = "CortexKit.app/Contents"
MAC_PROGRAM = f"{MAC_CONTENTS}/MacOS/{BINARY}"
MAC_TICKET = f"{MAC_CONTENTS}/CodeResources"
MAC_FILES = {
    MAC_PROGRAM,
    f"{MAC_CONTENTS}/Info.plist",
    f"{MAC_CONTENTS}/Resources/CortexKit.icns",
    f"{MAC_CONTENTS}/Resources/{NOTICES}",
    f"{MAC_CONTENTS}/_CodeSignature/CodeResources",
}
PLAIN_TARGETS = ("linux-x64", "linux-arm64", "windows-x64", "windows-arm64")
TARGETS = (MAC_TARGET, *PLAIN_TARGETS)
TRIPLET = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
# The database below the module's data folder that nothing can rebuild. The
# installer copies it before an upgrade, so that an undo can put it back.
STORE = "store.db"
# The documentation site needs the page that matches the installed version.
PAGE = "module-engram.md"


def archive_path(directory, target):
    return directory / f"{BINARY}-{target}.zip"


def member_name(target):
    return f"{BINARY}.exe" if target.startswith("windows-") else BINARY


def pack(args):
    name = member_name(args.target)
    for path in (args.source / name, args.notices):
        if not path.is_file():
            raise ValueError(f"{path.name} is missing, so there is no complete archive to make")
    args.directory.mkdir(parents=True, exist_ok=True)
    with ZipFile(archive_path(args.directory, args.target), "x", ZIP_DEFLATED) as archive:
        archive.write(args.source / name, arcname=name)
        archive.write(args.notices, arcname=NOTICES)


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"{digest.hexdigest()}  {path.name}\n".encode("ascii")


def archive_member(archive, target):
    """Check the target's ZIP inventory before returning its program entry."""
    if target == MAC_TARGET:
        return app_member(archive)
    expected = member_name(target)
    entries = archive.infolist()
    names = [entry.filename for entry in entries]
    if names != [expected, NOTICES] or not all(entry.file_size for entry in entries):
        raise ValueError(f"{Path(archive.filename).name}: expected only a nonempty {expected} and {NOTICES} "
                         f"at the ZIP root; found {names}")
    if not target.startswith("windows-"):
        mode = entries[0].external_attr >> 16
        if not stat.S_ISREG(mode) or not mode & stat.S_IXUSR:
            raise ValueError(f"{Path(archive.filename).name}: {expected} must be a regular executable")
    return entries[0]


def app_member(archive):
    # Only the notarization ticket can be missing from an ad hoc rehearsal.
    allowed = MAC_FILES | {MAC_TICKET}
    directories = {f"{parent}/" for name in allowed for parent in PurePosixPath(name).parents if parent.name}
    seen = set()
    path = Path(archive.filename).name
    for entry in archive.infolist():
        name = entry.filename
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if name in seen:
            raise ValueError(f"{path}: {name} is in the ZIP twice")
        seen.add(name)
        if entry.is_dir():
            if name in directories and mode in (0, stat.S_IFDIR) and not entry.file_size:
                continue
        elif name in allowed and mode in (0, stat.S_IFREG) and entry.file_size:
            continue
        raise ValueError(f"{path}: expected only CortexKit.app with its nonempty files; unexpected or invalid entry {name!r}")
    if missing := MAC_FILES - seen:
        raise ValueError(f"{path}: CortexKit.app is missing {sorted(missing)}")
    program = archive.getinfo(MAC_PROGRAM)
    if (program.external_attr >> 16) & 0o111 != 0o111:
        raise ValueError(f"{path}: {MAC_PROGRAM} must be executable")
    return program


def program_scratch():
    # Gatekeeper can stall when a new program is run from macOS's default $TMPDIR.
    return tempfile.TemporaryDirectory(dir="/tmp" if sys.platform == "darwin" else None)


def extract_program(archive, member, folder):
    if member.filename == MAC_PROGRAM:
        # macOS won't run the signed program without its surrounding app bundle.
        # archive_member has already rejected extra paths and nonregular files.
        archive.extractall(folder)
        executable = Path(folder) / member.filename
    else:
        executable = Path(folder) / f"ckdev-{member.filename.removeprefix('ck-')}"
        with archive.open(member) as source, executable.open("xb") as destination:
            shutil.copyfileobj(source, destination)
    executable.chmod(0o755)
    return executable


def reported_commit(revision):
    """The part of the commit that `ck-engram --version` prints.

    The installer refuses a program whose --version does not contain the
    manifest's `reports` text, so the manifest must name this short form.
    """
    return revision[:12]


# RELEASE_RUNNER is empty when the build machine runs the program itself. For a
# program made for another processor it names an emulator, or is CANNOT_RUN when
# there is none (a windows-arm64 build on Windows x64).
CANNOT_RUN = "cannot-run"


def run_program(executable, argument):
    command = [*shlex.split(os.environ.get("RELEASE_RUNNER", "")), str(executable), argument]
    return subprocess.check_output(command, text=True, timeout=60).strip()


def check_identity(executable, version, revision):
    """Refuse a program that is not the clean build of `revision`."""
    if os.environ.get("RELEASE_RUNNER") == CANNOT_RUN:
        return check_stamp_without_running(executable, revision)
    reported = run_program(executable, "--version")
    expected = f"{BINARY} {version} ({reported_commit(revision)})"
    if reported != expected:
        raise ValueError(f"--version reports {reported!r}; expected {expected!r}")
    # --version shows only part of the commit. The module manifest carries all
    # of it, and leaves it out for a build from an uncommitted tree.
    provenance = json.loads(run_program(executable, "--manifest")).get("provenance") or {}
    if provenance.get("build_git_sha") != revision:
        raise ValueError(
            f"--manifest names commit {provenance.get('build_git_sha')!r}; expected {revision!r}"
        )
    return reported


def check_stamp_without_running(executable, revision):
    """Read the commit stamp from the program's bytes. Weaker than running it, so never on GitHub.

    The compiler keeps the text that --version prints for the stamped tree state
    only, so a clean build contains the full commit and no `-dirty`.
    """
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise ValueError("a release must be built where its program can run")
    content = executable.read_bytes()
    if revision.encode() not in content:
        raise ValueError(f"the program does not contain commit {revision}")
    if b"-dirty" in content:
        raise ValueError("the program is stamped as built from an uncommitted tree (-dirty)")
    return f"{BINARY} NOT RUN: this computer can't run it. Its bytes carry the clean commit stamp"


def build_machine_paths():
    """Name the folders of the build machine that must not show up in a release."""
    home = Path.home()
    return {
        "the source checkout": ROOT,
        "the home folder": home,
        "Cargo's home": os.environ.get("CARGO_HOME") or home / ".cargo",
        "rustup's home": os.environ.get("RUSTUP_HOME") or home / ".rustup",
        "the build output folder": os.environ.get("CARGO_TARGET_DIR") or ROOT / "target",
    }


# Anyone's home folder. This also finds what the exact folder names miss, such as
# Windows' short form of the same path (C:\\Users\\SOMEON~1\\CARGO~1).
HOME_FOLDER = re.compile(rb"(?:/Users|/home|[A-Za-z]:/(?i:users))/[^/\x00-\x1f]{1,64}/")


def path_texts(content):
    """The content with forward slashes, once as it is and twice for UTF-16 text.

    Windows programs also hold paths as UTF-16, where every second byte of an
    ASCII path is zero. Taking every second byte, from the first or from the
    second one, makes such a path readable.
    """
    for text in (content, content[::2], content[1::2]):
        yield text.replace(b"\\", b"/")


def check_no_home_folder(name, content):
    if any(HOME_FOLDER.search(text) for text in path_texts(content)):
        raise ValueError(f"{name}: contains a path in someone's home folder")


def check_no_build_paths(name, content, folders=None):
    texts = [text.lower() for text in path_texts(content)]
    for label, folder in (folders or build_machine_paths()).items():
        for spelling in {os.path.abspath(folder), os.path.realpath(folder)}:
            needle = spelling.replace("\\", "/").rstrip("/").lower()
            # A folder can be a link to the root of a drive. That names nothing
            # private, and "s:/" would be found in every "https://".
            if not needle or re.fullmatch("[a-z]:", needle):
                continue
            for text in texts:
                found = text.find(f"{needle}/".encode())
                if found < 0:
                    continue
                # Don't print the folder: it's what must not reach a log. The
                # rest of the path tells which part of the build put it there.
                start = found + len(needle) + 1
                rest = re.match(rb"[\x20-\x7e]{0,120}", text[start:])[0].decode()
                raise ValueError(f"{name}: contains a path under {label}: .../{rest}")


def check_windows_name(name, content):
    """The Task Manager and the firewall's question show this name of the program."""
    if "Backup and Restore".encode("utf-16-le") not in content:
        raise ValueError(f"{name}: Windows would show no name for this program")


def verify_target(args):
    validate_revision(args.revision)
    path = archive_path(args.directory, args.target)
    # Check the extracted release bytes rather than the build output, so that
    # signing and packaging are covered too.
    with ZipFile(path) as archive, program_scratch() as scratch:
        member = archive_member(archive, args.target)
        files = [entry for entry in archive.infolist() if not entry.is_dir()]
        for entry in files:
            content = archive.read(entry)
            check_no_build_paths(entry.filename, content)
            if entry == member:
                check_no_home_folder(entry.filename, content)
                if args.target.startswith("windows-"):
                    check_windows_name(entry.filename, content)
        executable = extract_program(archive, member, scratch)
        if args.target.startswith("linux-"):
            subprocess.run(["bash", str(ROOT / "scripts/check-release-binaries.sh"), str(executable)], check=True)
        elif args.target.startswith("windows-"):
            subprocess.run([sys.executable, str(ROOT / "scripts/check-windows-imports.py"), str(executable)], check=True)
        print(f"{path.name}: {check_identity(executable, args.version, args.revision)}, full commit {args.revision}")
    sidecar = path.with_suffix(".zip.sha256")
    expected = checksum(path)
    if args.target == MAC_TARGET:
        # The app action writes this sidecar. Don't hide a bad one by rewriting it.
        if sidecar.read_bytes() != expected:
            raise ValueError(f"{sidecar.name}: checksum does not match the ZIP")
    else:
        sidecar.write_bytes(expected)


def validate_revision(revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected a full 40-character Git commit SHA")


def core_floor(dry_run):
    floor = os.environ.get("ENGRAM_REQUIRES_CORE", "")
    if not floor and dry_run:
        return None
    if not re.fullmatch(TRIPLET, floor):
        raise ValueError("ENGRAM_REQUIRES_CORE must be set to the confirmed MAJOR.MINOR.PATCH floor before publishing")
    return floor


def own_target():
    """The target whose program this computer can run."""
    system = platform.system().lower()
    machine = {"aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(platform.machine().lower(), platform.machine())
    return f"{system}-{machine}"


def store_schema(directory, targets):
    """Ask the program for its newest store schema, so the number can't be forgotten here."""
    target = own_target()
    if target not in targets:
        raise ValueError(f"assembling needs the {target} archive: its program names the store's schema number")
    with ZipFile(archive_path(directory, target)) as archive, program_scratch() as scratch:
        member = archive_member(archive, target)
        manifest = json.loads(run_program(extract_program(archive, member, scratch), "--manifest"))
    schema = str((manifest.get("provenance") or {}).get("store_schema_version", ""))
    if not re.fullmatch(r"[1-9][0-9]*", schema):
        raise ValueError(f"--manifest names no store schema number: {schema!r}")
    return int(schema)


def assemble(args):
    validate_revision(args.revision)
    floor = core_floor(args.dry_run)
    if args.without and not args.dry_run:
        raise ValueError("--without is only for a rehearsal: a release needs every archive")
    targets = [target for target in TARGETS if target not in args.without]
    archives = [archive_path(args.directory, target) for target in targets]
    files = {path.name for path in archives} | {f"{path.name}.sha256" for path in archives}
    actual = {path.name for path in args.directory.iterdir()}
    if actual != files:
        raise ValueError(f"wrong asset inventory: missing {sorted(files - actual)}; unexpected {sorted(actual - files)}")
    args.output.mkdir(parents=True)
    for target, path in zip(targets, archives):
        sidecar = path.with_suffix(".zip.sha256")
        if sidecar.read_bytes() != checksum(path):
            raise ValueError(f"{sidecar.name}: checksum does not match the ZIP")
        with ZipFile(path) as archive:
            archive_member(archive, target)
            if archive.testzip() is not None:
                raise ValueError(f"{path.name}: ZIP integrity check failed")
        shutil.copyfile(path, args.output / path.name)
        shutil.copyfile(sidecar, args.output / sidecar.name)
    attach_page(args.page, args.output)

    manifest: dict[str, object] = {
        "binaries": {BINARY: {"reports": reported_commit(args.revision)}},
        "stores": {STORE: store_schema(args.directory, targets)},
    }
    if floor is not None:
        manifest["requires_core"] = floor
    (args.output / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    expected = files | {PAGE, f"{PAGE}.sha256", "release-manifest.json"}
    prepared = {path.name for path in args.output.iterdir()}
    if prepared != expected:
        raise ValueError(f"wrong release inventory: missing {sorted(expected - prepared)}; unexpected {sorted(prepared - expected)}")
    print(f"Verified {len(archives)} ZIPs and sidecars; prepared {len(prepared)} files in {args.output}")
    if args.without:
        print(f"REHEARSAL: built without {', '.join(args.without)}")


def attach_page(source, output):
    text = source.read_bytes()
    if not text.strip():
        raise ValueError(f"{source}: the module page is empty")
    text.decode("utf-8")
    page = output / PAGE
    page.write_bytes(text)
    (output / f"{PAGE}.sha256").write_bytes(checksum(page))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    identity = commands.add_parser("check-binary", help="check a build's commit stamp and paths before packaging it")
    identity.add_argument("binary", type=Path)
    identity.add_argument("version")
    identity.add_argument("revision")
    packaging = commands.add_parser("pack")
    packaging.add_argument("source", type=Path)
    packaging.add_argument("directory", type=Path)
    packaging.add_argument("target", choices=PLAIN_TARGETS)
    packaging.add_argument("--notices", type=Path, required=True, help="license texts to add as " + NOTICES)
    verification = commands.add_parser("verify-target")
    verification.add_argument("directory", type=Path)
    verification.add_argument("target", choices=TARGETS)
    verification.add_argument("version")
    verification.add_argument("revision")
    assembly = commands.add_parser("assemble")
    assembly.add_argument("directory", type=Path)
    assembly.add_argument("output", type=Path)
    assembly.add_argument("revision")
    assembly.add_argument("--page", type=Path, required=True, help="Markdown module page to attach as " + PAGE)
    assembly.add_argument("--dry-run", action="store_true")
    assembly.add_argument("--without", action="append", default=[], choices=TARGETS,
                          help="rehearse without this target's archive (needs --dry-run)")
    commands.add_parser("check-floor")
    args = parser.parse_args()
    try:
        if args.command == "check-binary":
            validate_revision(args.revision)
            # The exact folder names are known only on the machine that built it.
            check_no_build_paths(args.binary.name, args.binary.read_bytes())
            check_no_home_folder(args.binary.name, args.binary.read_bytes())
            print(check_identity(args.binary, args.version, args.revision))
        elif args.command == "pack":
            pack(args)
        elif args.command == "verify-target":
            verify_target(args)
        elif args.command == "assemble":
            assemble(args)
        elif args.command == "check-floor":
            print(f"requires_core: {core_floor(dry_run=False)}")
    except (BadZipFile, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"release assets: {error}\n")


if __name__ == "__main__":
    main()
