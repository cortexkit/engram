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
        for filename in ("ci.yml", "macos-15.yml"):
            rows = workflow(filename)["jobs"]["tests"]["strategy"]["matrix"]["include"]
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

    def test_the_oldest_macos_runs_the_parts_that_run_on_a_mac(self):
        mac = workflow("macos-15.yml")
        self.assertEqual(set(mac.get(True, mac.get("on"))), {"schedule", "workflow_dispatch"})
        job = mac["jobs"]["tests"]
        self.assertEqual(job["runs-on"], "macos-15")
        self.assertEqual({row["suite"] for row in job["strategy"]["matrix"]["include"]},
                         {"core", "store", "module-unit", "module-it"})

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
                self.assertEqual(tests, [["test", "-p", "engram-module", "--test", "it", "--locked",
                                          "--", "--test-threads=1"]])
            smoke = [args for args in run("worker-real", "fast") if "--exact" in args]
            self.assertEqual(len(smoke), 2)
            for args in smoke:
                self.assertIn("--test-threads=1", args)
            full = run("worker-real", "full")[-1]
            self.assertNotIn("--skip", full)
            self.assertNotIn("--exact", full)
            self.assertIn("--test-threads=1", full)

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
            result = subprocess.run(["bash", str(ROOT / "scripts/ci-tests.sh"), "worker-real"], capture_output=True, text=True,
                                    env=dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"]))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("didn't run", result.stderr)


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

    @unittest.skipUnless(sys.platform == "linux", "the installer targets Linux runners")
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
        self.executable(self.commands / "uname", '#!/bin/sh\ncase "$1" in -s) echo Linux ;; -m) echo x86_64 ;; *) exit 1 ;; esac\n')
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
