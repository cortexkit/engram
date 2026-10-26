"""Check test selection and audits outside the train gate."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


def workflow(name):
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())


class CiTests(unittest.TestCase):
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

    def test_smoke_is_exact_and_full_restores_scale_and_serial_worker_suites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(ROOT / "scripts/ci-tests.sh", root / "scripts")
            tools = root / "tools"
            tools.mkdir()
            cargo = tools / "cargo"
            cargo.write_text(f'''#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
with open(os.environ["CALLS"], "a") as stream: stream.write(json.dumps(args) + "\\n")
if "run" in args: print("ck-engram 0.1.0")
if "--exact" in args:
    name = args[args.index("--exact") + 1]
    print("test " + name + " ... ok")
    print("test result: ok. 1 passed; 0 failed; 0 ignored;")
''')
            cargo.chmod(0o755)
            calls = root / "calls.jsonl"
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"], CALLS=str(calls))

            def run(suite, mode):
                calls.write_text("")
                result = subprocess.run(["bash", "scripts/ci-tests.sh", suite, mode],
                                        cwd=root, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return [json.loads(line) for line in calls.read_text().splitlines()]

            fast = run("module-unit", "fast")
            self.assertIn("tests::fold_scale_worker::", fast[-1])
            self.assertNotIn("--skip", run("module-unit", "full")[-1])
            for suite, count in (("module-it", 4), ("worker-real", 3)):
                fast = run(suite, "fast")
                exact = [args for args in fast if "--exact" in args]
                self.assertEqual(len(exact), count)
                for args in exact:
                    self.assertIn("--test-threads=1", args)
                full = run(suite, "full")[-1]
                self.assertNotIn("--skip", full)
                self.assertNotIn("--exact", full)
                self.assertIn("--test-threads=1", full)

if __name__ == "__main__":
    unittest.main()
