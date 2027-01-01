"""Check test selection and audits outside the train gate."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tarfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


def workflow(name):
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())


class CiTests(unittest.TestCase):
    def test_the_package_build_notarizes_and_cleans_up(self):
        release = workflow("release.yml")
        self.assertIn("workflow_dispatch", release.get(True, release.get("on")))
        jobs = release["jobs"]
        steps = jobs["build"]["steps"]
        app = next(step for step in steps if step.get("id") == "app")
        self.assertEqual(app["if"], "runner.os == 'macOS'")
        self.assertEqual(app["with"]["api-key-path"], "${{ runner.temp }}/notary-key.p8")
        self.assertEqual(app["with"]["api-key-id"], "${{ secrets.APP_STORE_CONNECT_API_KEY_ID }}")
        self.assertEqual(app["with"]["api-issuer-id"], "${{ secrets.APP_STORE_CONNECT_API_ISSUER_ID }}")
        cleanup = next(step for step in steps if step.get("name") == "Remove signing credentials")
        self.assertEqual(cleanup["if"], "always() && runner.os == 'macOS'")
        self.assertGreater(steps.index(cleanup), steps.index(app))

    def test_release_uploads_only_the_archive_and_checksum_for_each_target(self):
        steps = workflow("release.yml")["jobs"]["build"]["steps"]
        upload = next(step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@"))
        archive = "target/release-assets/ck-engram-${{ matrix.target }}.zip"
        self.assertEqual(upload["with"]["path"].splitlines(), [archive, f"{archive}.sha256"])

    def test_only_fast_workflow_gates_trains(self):
        ci = workflow("ci.yml")
        self.assertEqual(set(ci["jobs"]), {"preflight", "lint", "tests"})
        self.assertNotIn("--workspace --locked", json.dumps(ci))
        wrapper = (ROOT / "scripts/train.sh").read_text()
        self.assertIn("WATCH_CI_WORKFLOW=ci.yml", wrapper)
        full = workflow("full-tests.yml")
        events = full.get(True, full.get("on"))
        self.assertEqual(set(events), {"schedule", "workflow_dispatch"})
        fast_suites = {row["suite"] for row in ci["jobs"]["tests"]["strategy"]["matrix"]["include"]}
        self.assertEqual(fast_suites, set(full["jobs"]["tests"]["strategy"]["matrix"]["suite"]))
        self.assertIn('"$SUITE" full', json.dumps(full).replace('\\"', '"'))

    def test_matrix_has_every_part_once_for_each_split_suite(self):
        for filename in ("ci.yml", "macos-15.yml", "windows.yml"):
            matrix = workflow(filename)["jobs"]["tests"]["strategy"]["matrix"]
            rows = matrix["test"] if filename == "macos-15.yml" else matrix["include"]
            for suite in {row["suite"] for row in rows}:
                with self.subTest(filename=filename, suite=suite):
                    jobs = [row for row in rows if row["suite"] == suite]
                    if suite in ("module-unit", "module-it", "module-targets", "worker-targets"):
                        self.assertGreater(len(jobs), 1)
                        self.assertCountEqual([row["part"] for row in jobs],
                                              [f"{i}/{len(jobs)}" for i in range(1, len(jobs) + 1)])
                    else:
                        self.assertEqual(len(jobs), 1)
                        self.assertNotIn("part", jobs[0])

    def test_both_native_macs_run_the_same_suites(self):
        mac = workflow("macos-15.yml")
        self.assertEqual(set(mac.get(True, mac.get("on"))), {"schedule", "workflow_dispatch"})
        job = mac["jobs"]["tests"]
        self.assertEqual(job["runs-on"], "${{ matrix.mac.runner }}")
        matrix = job["strategy"]["matrix"]
        self.assertEqual(matrix["mac"], [{"runner": "macos-15", "arch": "arm64"},
                                         {"runner": "macos-15-intel", "arch": "x86_64"}])
        self.assertEqual({row["suite"] for row in matrix["test"]}, {"core", "store", "module-unit", "module-it"})
        for row in matrix["test"]:
            self.assertEqual(row["runtime"], "true" if row["suite"].startswith("module-") else "false")
        _, native, setup, tools, tests = job["steps"]
        self.assertEqual(native["run"], 'bash scripts/check-macos-host.sh "$MAC_ARCH"')
        self.assertEqual(native["env"]["MAC_ARCH"], "${{ matrix.mac.arch }}")
        self.assertEqual(setup["with"]["cache-key"], "${{ matrix.mac.runner }}-${{ matrix.test.suite }}")
        self.assertEqual(setup["with"]["runtime"], "${{ matrix.test.runtime }}")
        self.assertEqual(tools["uses"], "./engram/.github/actions/setup-worker-tools")
        self.assertEqual(tools["if"], "matrix.test.runtime == 'true'")
        self.assertIn("scripts/ci-tests.sh ${{ matrix.test.suite }} fast ${{ matrix.test.part }}", tests["run"])

    def test_windows_uses_same_run_worker_and_requires_native_runtime(self):
        windows = workflow("windows.yml")
        events = windows.get(True, windows.get("on"))
        self.assertEqual(set(events), {"schedule", "workflow_dispatch", "push"})
        self.assertEqual(events["push"]["branches"], ["train/windows-*"])
        self.assertEqual(windows["permissions"], {"contents": "read"})
        self.assertEqual(windows["env"]["ENGRAM_ALLOW_WORKER_RUNTIME_SKIP"], "0")
        jobs = windows["jobs"]
        self.assertEqual(jobs["worker"]["runs-on"], "ubuntu-24.04")
        self.assertEqual(jobs["tests"]["runs-on"], "windows-latest")
        self.assertEqual(jobs["tests"]["needs"], "worker")
        rows = jobs["tests"]["strategy"]["matrix"]["include"]
        self.assertEqual({row["suite"] for row in rows},
                         {"core", "store", "module-unit", "module-it", "module-targets"})
        for job in jobs.values():
            checkout, setup = job["steps"][:2]
            self.assertEqual(checkout["uses"], "actions/checkout@v7")
            self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
            self.assertFalse(checkout["with"]["persist-credentials"])
            self.assertEqual(setup["uses"], "./engram/.github/actions/setup-ci")
            self.assertEqual(setup["with"]["runtime"], "true")
        tools, prepare, upload = jobs["worker"]["steps"][2:]
        self.assertEqual(tools["uses"], "./engram/.github/actions/setup-worker-tools")
        self.assertIn("mktemp -d", prepare["run"])
        self.assertIn("ci-tests.sh worker-prep", prepare["run"])
        self.assertIn("ci-windows-worker.py stage", prepare["run"])
        self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/engram-worker-upload/")
        self.assertEqual(upload["with"]["if-no-files-found"], "error")
        download, restore, _, prepare_tests, run = jobs["tests"]["steps"][-5:]
        self.assertEqual(download["uses"], "actions/download-artifact@v4")
        self.assertEqual(download["with"]["name"], "${{ needs.worker.outputs.artifact }}")
        self.assertNotIn("run-id", download["with"])
        self.assertIn("ci-windows-worker.py restore", restore["run"])
        self.assertEqual(prepare_tests["shell"], "pwsh")
        self.assertIn("ci-windows-tests.py prepare $plan $env:SUITE --bash $bash --part $env:PART", prepare_tests["run"])
        self.assertEqual(run["shell"], "pwsh")
        self.assertIn("ci-windows-tests.py run (Join-Path $env:TEMP 'tests.json')", run["run"])

    def test_windows_ownership_tests_have_native_powershell_parent(self):
        steps = workflow("windows.yml")["jobs"]["tests"]["steps"]
        ownership, = [step for step in steps
                      if "engram-worker-harness --lib processes::windows::tests" in step.get("run", "")]
        self.assertEqual(ownership["if"], "matrix.suite == 'core'")
        self.assertEqual(ownership["shell"], "pwsh")
        self.assertEqual(ownership["run"], "cargo test --locked -p engram-worker-harness --lib processes::windows::tests")

    def test_every_build_job_has_rust_cache_and_runtime_has_npm_cache(self):
        for filename in ("ci.yml", "full-tests.yml"):
            for job in workflow(filename)["jobs"].values():
                self.assertIn(job["runs-on"], ("${{ matrix.runner }}", "${{ needs.preflight.outputs.runner }}"))
                setup = [step for step in job["steps"]
                         if step.get("uses") == "./engram/.github/actions/setup-ci"]
                self.assertEqual(len(setup), 1, (filename, job))
                self.assertIn("cache-key", setup[0]["with"])
            runners = [job["strategy"]["matrix"]["runner"]
                       for job in workflow(filename)["jobs"].values()
                       if "runner" in job.get("strategy", {}).get("matrix", {})]
            self.assertEqual(len(runners), 1)
            self.assertEqual(len(runners[0]), 1)
            self.assertIsInstance(runners[0][0], str)
            self.assertEqual((ROOT / ".github/workflows" / filename).read_text().count(runners[0][0]), 1)
        self.assertEqual(workflow("ci.yml")["jobs"]["preflight"]["outputs"]["runner"], "${{ matrix.runner }}")
        action = yaml.safe_load((ROOT / ".github/actions/setup-ci/action.yml").read_text())
        node = next(step for step in action["runs"]["steps"]
                    if step.get("uses", "").startswith("actions/setup-node@"))
        self.assertEqual(node["with"]["cache"], "npm")
        self.assertEqual(node["with"]["cache-dependency-path"], "engram/engram-worker/package-lock.json")

    def test_runtime_jobs_cache_worker_build_tools(self):
        for filename in ("ci.yml", "full-tests.yml"):
            steps = workflow(filename)["jobs"]["tests"]["steps"]
            tools = [step for step in steps
                     if step.get("uses") == "./engram/.github/actions/setup-worker-tools"]
            self.assertEqual(len(tools), 1, filename)
            self.assertEqual(tools[0]["if"], "matrix.runtime == 'true'")
            self.assertLess(steps.index(tools[0]), len(steps) - 1)
        action = yaml.safe_load((ROOT / ".github/actions/setup-worker-tools/action.yml").read_text())
        steps = action["runs"]["steps"]
        cache = next(step for step in steps if step.get("id") == "cache")
        self.assertEqual(cache["uses"], "actions/cache@v4")
        self.assertEqual(cache["with"]["path"], "${{ runner.temp }}/engram-worker-tools")
        for identity in ("runner.os", "runner.arch", "steps.versions.outputs.wasm_bindgen",
                         "steps.versions.outputs.binaryen", "hashFiles('engram/scripts/ci-worker-tools.sh')"):
            self.assertIn(identity, cache["with"]["key"])
        self.assertNotIn("restore-keys", cache["with"])
        installer = next(step for step in steps if " install " in step.get("run", ""))
        self.assertEqual(installer["if"], "steps.cache.outputs.cache-hit != 'true'")
        activation = next(step for step in steps if " activate " in step.get("run", ""))
        self.assertNotIn("if", activation)
        self.assertLess(steps.index(cache), steps.index(installer))
        self.assertLess(steps.index(installer), steps.index(activation))

    def test_full_restores_unit_scale_and_worker_coverage_and_it_is_always_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(ROOT / "scripts/ci-tests.sh", root / "scripts")
            (root / "scripts/release").mkdir()
            shutil.copy(ROOT / "scripts/release/crate-version.sh", root / "scripts/release")
            tools = root / "tools"
            tools.mkdir()
            cargo = tools / "cargo"
            cargo.write_text(f'''#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
with open(os.environ["CALLS"], "a") as stream: stream.write(json.dumps(args) + "\\n")
if "metadata" in args: print(json.dumps(dict(packages=[dict(name="engram-module", version="1.2.3")])))
if "run" in args: print("ck-engram 1.2.3 (0123456789ab)")
if "--exact" in args:
    name = args[args.index("--exact") + 1]
    print("test " + name + " ... ok")
    print("test result: ok. 1 passed; 0 failed; 0 ignored;")
''')
            cargo.chmod(0o755)
            calls = root / "calls.jsonl"
            # A named nats-server keeps the hub-test branch hermetic: without it the
            # script downloads nats-server on GitHub's Linux runners and skips the
            # hub tests elsewhere, so the result would depend on where it runs.
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"], CALLS=str(calls),
                       ENGRAM_NATS_SERVER=str(root / "nats-server"))

            def run(suite, mode):
                calls.write_text("")
                result = subprocess.run(["bash", "scripts/ci-tests.sh", suite, mode],
                                        cwd=root, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return [json.loads(line) for line in calls.read_text().splitlines()]

            fast = run("module-unit", "fast")
            self.assertIn("tests::fold_scale_worker::", fast[-1])
            self.assertNotIn("--skip", run("module-unit", "full")[-1])
            for mode in ("fast", "full"):
                tests = [args for args in run("module-it", mode) if args[0] == "test"]
                self.assertEqual(tests, [["test", "-p", "engram-module", "--test", "it",
                                          "--features", "doctor-conformance", "--locked",
                                          "--", "--test-threads=1"]])
            for mode in ("fast", "full"):
                real = run("worker-real", mode)[-1]
                self.assertNotIn("--skip", real)
                self.assertNotIn("--exact", real)
                self.assertIn("--test-threads=1", real)

    def test_every_test_file_runs_in_some_suite(self):
        script = (ROOT / "scripts/ci-tests.sh").read_text()
        for package in ("engram-module", "engram-worker"):
            self.assertIn(f"run_test_files {package}", script)
        self.assertIn("--test real_worker_e2e", script)
        for package in ("engram-core", "engram-store", "engram-worker-harness"):
            self.assertRegex(script, rf"(?m)^  \w+\) cargo test -p {package}( --features test-support)? --locked ;;$")

    def test_a_smoke_test_that_no_longer_exists_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            cargo = Path(tmp) / "cargo"
            cargo.write_text("#!/bin/sh\necho 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out'\n")
            cargo.chmod(0o755)
            cache = Path(tmp) / "cache"
            cache.mkdir()
            result = subprocess.run(["bash", str(ROOT / "scripts/ci-tests.sh"), "worker-prep"], capture_output=True, text=True,
                                    env=dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"],
                                             ENGRAM_ALLOW_WORKER_RUNTIME_SKIP="0", ENGRAM_TEST_WORKER_BUILD_CACHE=str(cache)))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("didn't run", result.stderr)


class WindowsWorkerArtifactTests(unittest.TestCase):
    commit = "1" * 40

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.built = self.root / "build-cache"
        self.artifact = self.root / "artifact"
        self.cache = self.root / "native-cache"
        self.ready = self.built / "ready"
        self.modules = {
            "worker/shim.mjs": b"import '../index.js';",
            "index.js": b"import './index_bg.wasm';",
            "index_bg.wasm": b"\x00asm\x01\x00\x00\x00",
        }
        for name, content in self.modules.items():
            path = self.ready / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        (self.ready / ".dev.vars").write_text("not a portable module\n")
        (self.ready / "package.json").write_text("{}\n")
        (self.built / "pending").mkdir()
        (self.built / "pending/old.wasm").write_bytes(b"not this build")

    def transfer(self, operation, commit=None, error=None):
        source, destination = {
            "stage": (self.built, self.artifact), "restore": (self.artifact, self.cache),
        }[operation]
        result = subprocess.run([sys.executable, str(ROOT / "scripts/ci-windows-worker.py"),
                                 operation, str(source), str(destination), commit or self.commit],
                                capture_output=True, text=True, timeout=30)
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)

    def test_only_completed_portable_modules_round_trip_into_ready(self):
        self.transfer("stage")
        self.assertEqual({entry.name for entry in self.artifact.iterdir()}, {"ready", "manifest.json"})
        self.transfer("restore")
        restored = self.cache / "ready"
        files = {path.relative_to(restored).as_posix(): path.read_bytes()
                 for path in restored.rglob("*") if path.is_file()}
        self.assertEqual(files, self.modules)
        self.transfer("restore", error="File exists")

    def test_commit_and_checksums_are_required_before_cache_is_created(self):
        self.transfer("stage")
        self.transfer("restore", commit="2" * 40, error="commit does not match")
        wasm = self.artifact / "ready/index_bg.wasm"
        wasm.write_bytes(b"a different build")
        self.transfer("restore", error="checksums or file list do not match")
        self.assertFalse(self.cache.exists())

    def test_missing_and_injected_modules_fail_closed(self):
        self.transfer("stage")
        injected = self.artifact / "ready/worker/injected.js"
        injected.write_text("export default 1;\n")
        self.transfer("restore", error="unexpected file in Worker artifact")
        injected.unlink()
        (self.artifact / "ready/index_bg.wasm").unlink()
        self.transfer("restore", error="must include its shim, index.js and Wasm")
        self.assertFalse(self.cache.exists())

    def test_links_are_refused_in_build_and_download(self):
        link = self.ready / "worker/link.js"
        link.symlink_to(self.ready / ".dev.vars")
        self.transfer("stage", error="links and reparse points are not allowed")
        self.assertFalse(self.artifact.exists())
        link.unlink()
        self.transfer("stage")
        (self.artifact / "ready/worker/link.js").symlink_to(self.ready / ".dev.vars")
        self.transfer("restore", error="links and reparse points are not allowed")
        self.assertFalse(self.cache.exists())


class WorkerToolsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/ci-worker-tools.sh", self.root / "scripts")
        self.lock("0.2.126")
        self.cache = self.root / "tool cache"
        self.bindgen = self.cache / "bin/wasm-bindgen"
        self.opt = self.cache / "binaryen/bin/wasm-opt"
        self.executable(self.bindgen, '#!/bin/sh\necho "wasm-bindgen 0.2.126"\n')
        self.executable(self.opt, '#!/bin/sh\necho "wasm-opt version 132 (version_132)"\n')
        self.env_file = self.root / "github-env"
        self.path_file = self.root / "github-path"
        self.calls = self.root / "calls.jsonl"
        self.commands = self.root / "commands"
        for command in ("cargo", "curl"):
            self.executable(self.commands / command, '#!/bin/sh\necho "unexpected install" >&2\nexit 99\n')
        self.executable(self.commands / "uname", '#!/bin/sh\ncase "$1" in -s) echo Linux ;; -m) echo x86_64 ;; *) exit 1 ;; esac\n')
        self.env = dict(os.environ, PATH=str(self.commands) + os.pathsep + os.environ["PATH"],
                        GITHUB_ENV=str(self.env_file), GITHUB_PATH=str(self.path_file),
                        WASM_BINDGEN_BIN="invalid-inherited-override", WASM_OPT_BIN="invalid-inherited-override",
                        CALLS=str(self.calls))

    def executable(self, path, content):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(0o755)

    def lock(self, *versions):
        (self.root / "Cargo.lock").write_text("".join(
            f'[[package]]\nname = "wasm-bindgen"\nversion = "{version}"\n' for version in versions))

    def run_tools(self, mode):
        return subprocess.run(["bash", "scripts/ci-worker-tools.sh", mode, str(self.cache)],
                              cwd=self.root, env=self.env, capture_output=True, text=True, timeout=60)

    def test_versions_follow_the_lockfile_and_reject_ambiguity(self):
        self.lock("0.2.127")
        result = self.run_tools("versions")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "wasm_bindgen=0.2.127\nbinaryen=132\n")
        for versions in ((), ("0.2.126", "0.2.127")):
            with self.subTest(versions=versions):
                self.lock(*versions)
                result = self.run_tools("versions")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("expected exactly one wasm-bindgen version", result.stderr)

    def test_cached_tools_export_overrides_without_downloads_or_installs(self):
        result = self.run_tools("activate")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.env_file.read_text(),
                         f"WASM_BINDGEN_BIN={self.bindgen}\nWASM_OPT_BIN={self.opt}\n")
        self.assertEqual(self.path_file.read_text(), f"{self.bindgen.parent}\n{self.opt.parent}\n")
        self.assertIn("Worker build overrides (no tool downloads)", result.stdout)

    def test_incompatible_or_missing_cached_tools_fail_before_export(self):
        for binary, output in ((self.bindgen, "wasm-bindgen 0.2.125"),
                               (self.opt, "wasm-opt version 131")):
            original = binary.read_text()
            for state in ("wrong-version", "missing", "failed-command"):
                with self.subTest(binary=binary.name, state=state):
                    if state == "missing":
                        binary.unlink()
                    else:
                        content = (f'#!/bin/sh\necho "{output}"\n' if state == "wrong-version"
                                   else original + "exit 1\n")
                        self.executable(binary, content)
                    result = self.run_tools("activate")
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertFalse(self.env_file.exists())
                    self.executable(binary, original)

    def mock_mac_downloads(self, arch):
        self.env["MOCK_MAC_ARCH"] = arch
        self.executable(self.commands / "uname", '''#!/bin/sh
case "$1" in -s) echo Darwin ;; -m) echo "$MOCK_MAC_ARCH" ;; *) exit 1 ;; esac
''')
        self.executable(self.commands / "lipo", '''#!/bin/sh
test "$1" = -archs && test -x "$2" || exit 1
if test "${2##*/}" = "$WRONG_ARCH_TOOL"; then echo 'arm64 x86_64'; else echo "$MOCK_MAC_ARCH"; fi
''')
        fixtures = self.root / "fixtures"
        fixtures.mkdir(exist_ok=True)
        self.env["FIXTURES"] = str(fixtures)
        for output, member, name in (("wasm-bindgen 0.2.126", "bindgen-release/wasm-bindgen", "bindgen"),
                                      ("wasm-opt version 132", "binaryen-release/bin/wasm-opt", "binaryen")):
            tool = fixtures / "program"
            self.executable(tool, f'#!/bin/sh\necho "{output}"\n')
            with tarfile.open(fixtures / name, "w:gz") as stream:
                stream.add(tool, arcname=member)
        shutil.rmtree(self.cache, ignore_errors=True)
        self.executable(self.commands / "curl", f'''#!{sys.executable}
import json, os, shutil, sys
args = sys.argv[1:]
url = args[args.index("--output") - 1]
archive = url.rsplit("/", 1)[-1]
name = "bindgen" if archive.startswith("wasm-bindgen-") else "binaryen"
with open(os.environ["CALLS"], "a") as calls: calls.write(json.dumps(["download", url]) + "\\n")
shutil.copy(os.path.join(os.environ["FIXTURES"], name), args[args.index("--output") + 1])
''')
        self.executable(self.commands / "shasum", f'''#!{sys.executable}
import json, os, sys
assert sys.argv[1:] == ["-a", "256", "-c"]
digest, path = sys.stdin.read().rstrip("\\n").split("  ", 1)
assert os.path.isfile(path)
name = os.path.basename(path)
with open(os.environ["CALLS"], "a") as calls: calls.write(json.dumps(["checksum", digest, name]) + "\\n")
if name.startswith(os.environ.get("BAD_CHECKSUM_PREFIX", "never")):
    sys.exit("checksum rejected")
''')

    def test_mac_install_uses_pinned_native_archives_and_checks_cached_architecture(self):
        for arch, rust, binaryen_arch, bindgen_sha, binaryen_sha in (
            ("arm64", "aarch64", "arm64", "7df536babe345deb68828148dbdc71179118afdab42d83547c7cebfbf1426bd5",
             "98aad827847af7ef990ed7098d885725c8e5b5aae75073403635617ae4e259aa"),
            ("x86_64", "x86_64", "x86_64", "6014dca993c8bf8a6ec10b6fccfbeabf599842d011f58a4abb7669afef784422",
             "40c3de90bb3766bd0282a895e139a6f50253dba49b4f5bb89e66faca162d832e"),
        ):
            with self.subTest(arch=arch):
                self.mock_mac_downloads(arch)
                self.calls.write_text("")
                result = self.run_tools("install")
                self.assertEqual(result.returncode, 0, result.stderr)
                bindgen = f"wasm-bindgen-0.2.126-{rust}-apple-darwin.tar.gz"
                binaryen = f"binaryen-version_132-{binaryen_arch}-macos.tar.gz"
                self.assertEqual([json.loads(line) for line in self.calls.read_text().splitlines()], [
                    ["download", f"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.126/{bindgen}"],
                    ["checksum", bindgen_sha, bindgen],
                    ["download", f"https://github.com/WebAssembly/binaryen/releases/download/version_132/{binaryen}"],
                    ["checksum", binaryen_sha, binaryen],
                ])
                for tool in ("wasm-bindgen", "wasm-opt"):
                    self.env["WRONG_ARCH_TOOL"] = tool
                    result = self.run_tools("activate")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"{tool} is 'arm64 x86_64'; expected only {arch}", result.stderr)
                    self.assertFalse(self.env_file.exists())
                self.env.pop("WRONG_ARCH_TOOL")
                result = self.run_tools("activate")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.env_file.unlink()

    def test_mac_install_refuses_unknown_and_bad_checksums_before_extraction(self):
        for arch in ("arm64", "x86_64"):
            self.mock_mac_downloads(arch)
            self.calls.write_text("")
            self.lock("0.2.127")
            result = self.run_tools("install")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("no pinned macOS CI tool checksums", result.stderr)
            self.assertEqual(self.calls.read_text(), "")
            self.lock("0.2.126")
            for prefix, skipped in (("wasm-bindgen-", self.bindgen), ("binaryen-", self.opt)):
                with self.subTest(arch=arch, prefix=prefix):
                    self.env["BAD_CHECKSUM_PREFIX"] = prefix
                    result = self.run_tools("install")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("checksum rejected", result.stderr)
                    self.assertFalse(skipped.exists())

    @unittest.skipUnless(sys.platform == "linux", "exercise the Linux installer with GNU tar")
    def test_cold_install_uses_locked_bindgen_and_pinned_binaryen(self):
        shutil.rmtree(self.cache)
        self.executable(self.commands / "cargo", f'''#!{sys.executable}
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ["CALLS"], "a") as stream: stream.write(json.dumps(["cargo"] + args) + "\\n")
binary = pathlib.Path(args[args.index("--root") + 1]) / "bin/wasm-bindgen"
binary.parent.mkdir(parents=True)
binary.write_text('#!/bin/sh\\necho "wasm-bindgen 0.2.126"\\n')
binary.chmod(0o755)
''')
        archive = self.root / "binaryen.tar.gz"
        fake_opt = self.root / "wasm-opt"
        self.executable(fake_opt, '#!/bin/sh\necho "wasm-opt version 132 (version_132)"\n')
        with tarfile.open(archive, "w:gz") as stream:
            stream.add(fake_opt, arcname="binaryen-version_132/bin/wasm-opt")
        self.env["BINARYEN_ARCHIVE"] = str(archive)
        self.executable(self.commands / "curl", f'''#!{sys.executable}
import json, os, shutil, sys
args = sys.argv[1:]
with open(os.environ["CALLS"], "a") as stream: stream.write(json.dumps(["curl"] + args) + "\\n")
shutil.copy(os.environ["BINARYEN_ARCHIVE"], args[args.index("--output") + 1])
''')
        result = self.run_tools("install")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual(calls[0], ["cargo", "install", "wasm-bindgen-cli", "--version", "0.2.126",
                                    "--locked", "--root", str(self.cache)])
        self.assertEqual(calls[1][0], "curl")
        self.assertIn("https://github.com/WebAssembly/binaryen/releases/download/version_132/"
                      "binaryen-version_132-x86_64-linux.tar.gz", calls[1])
        self.assertEqual(len(calls), 2)
        result = self.run_tools("activate")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.calls.read_text().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
