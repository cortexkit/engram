#!/usr/bin/env python3
"""Behaviour tests for the repository's release and CI tooling: scripts/stage-binary.sh,
the .githooks pre-commit hook, scripts/check-train-preconditions.sh, the pinned
worker-build installs, CI step order and cache keys, and RETENTION_TRACEABILITY.md's
test references. They run the scripts against scratch copies and never build or
place a daemon binary."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def run(args, cwd, env=None):
    return subprocess.run(args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=60)


def executable(path, content):
    path.write_text(content)
    path.chmod(0o755)


class ToolingTests(unittest.TestCase):
    def test_stage_binary_uses_metadata_target_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(ROOT / "scripts/stage-binary.sh", root / "scripts")
            tools = root / "tools"
            tools.mkdir()
            target = root / "custom target"
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"],
                       CARGO_TARGET_DIR=str(target))
            executable(tools / "git", '#!/bin/sh\ncase "$1" in status) ;; rev-parse) echo cafef00d ;; *) exit 1 ;; esac\n')
            executable(tools / "ckdev-mutate", '#!/bin/sh\nif [ "$1" = --version ]; then echo "ckdev-mutate 0.12.0"; fi\n')
            executable(tools / "cargo", f'''#!{sys.executable}
import json,os,pathlib,sys
p=pathlib.Path(os.environ["CARGO_TARGET_DIR"])
if sys.argv[1] == "metadata": print(json.dumps({{"target_directory":str(p)}}))
elif sys.argv[1] == "build":
 p=p/"release"/"ck-engram"; p.parent.mkdir(parents=True); p.write_text("#!/bin/sh\\necho ck-engram 0.1.0\\n"); p.chmod(0o755)
else: sys.exit(1)
''')
            executable(tools / "codesign", '#!/bin/sh\ncase "$1" in -dvv) echo "CodeDirectory v=20500 flags=0x10000(runtime)" >&2 ;; esac\n')
            executable(tools / "nm", '#!/bin/sh\nexit 0\n')
            executable(tools / "dwarfdump", '#!/bin/sh\necho "mock UUID"\n')
            result = run(["bash", "scripts/stage-binary.sh", str(root / "staged")], root, env)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertTrue((root / "staged/ck-engram-cafef00d").is_file(), result.stdout)
            self.assertTrue((target / "release/ck-engram").is_file())
            self.assertFalse((root / "target/release/ck-engram").exists())

    def test_precommit_checks_staged_blobs_not_unstaged_fixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for args in [["git", "init", "-q"], ["git", "config", "user.name", "Fixture"],
                         ["git", "config", "user.email", "fixture@example.invalid"]]:
                self.assertEqual(run(args, root).returncode, 0)
            (root / "src").mkdir()
            (root / "Cargo.toml").write_text('[package]\nname="hook-fixture"\nversion="0.1.0"\nedition="2021"\n')
            source = root / "src/main.rs"
            source.write_text('fn main(){println!("staged bad");}\n')
            self.assertEqual(run(["git", "add", "Cargo.toml", "src/main.rs"], root).returncode, 0)
            source.write_text('fn main() {\n    println!("unstaged good");\n}\n')
            hook = ROOT / ".githooks/pre-commit"
            before = run(["git", "diff"], root).stdout
            rejected = run(["sh", str(hook)], root)
            self.assertNotEqual(rejected.returncode, 0, rejected.stdout)
            self.assertIn("rustfmt check failed", rejected.stdout)
            self.assertEqual(run(["git", "diff"], root).stdout, before)
            self.assertEqual(run(["git", "add", "src/main.rs"], root).returncode, 0)
            source.write_text('fn main(){println!("unstaged bad");}\n')
            before = run(["git", "diff"], root).stdout
            accepted = run(["sh", str(hook)], root)
            self.assertEqual(accepted.returncode, 0, accepted.stdout)
            self.assertEqual(run(["git", "diff"], root).stdout, before)

    def test_preconditions_names_missing_pyyaml(self):
        with tempfile.TemporaryDirectory() as tmp:
            shim = Path(tmp) / "python3"
            executable(shim, f'#!/bin/sh\nexec "{sys.executable}" -S "$@"\n')
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"])
            result = run(["bash", "scripts/check-train-preconditions.sh"], ROOT, env)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("PyYAML is required", result.stdout)
            self.assertNotIn("Traceback", result.stdout)

    def test_worker_build_installs_are_pinned(self):
        # Scan the actual install commands, not comments describing them.
        import re
        wrangler = (ROOT / "engram-worker/wrangler.toml").read_text()
        command = next(line for line in wrangler.splitlines() if line.startswith("command ="))
        self.assertIn("worker-build --version 0.8.7 --locked", command)
        harness = (ROOT / "engram-worker-harness/src/lib.rs").read_text()
        install_match = re.search(r'&\[\s*"install".*?\]', harness, re.S)
        assert install_match is not None, "harness install command not found"
        install = install_match.group()
        self.assertIn('"worker-build"', install)
        self.assertIn('"0.8.7"', install)
        self.assertIn('"--locked"', install)

    def test_ci_cheap_gates_precede_build_and_cache_names_inputs(self):
        import yaml
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        steps = workflow["jobs"]["preflight"]["steps"]
        setup = next(i for i, step in enumerate(steps) if step.get("uses") == "./engram/.github/actions/setup-ci")
        for name in ["Formatting", "No external Cargo path dependencies",
                      "Train-branch preconditions still hold"]:
            self.assertIn(name, [step.get("name") for step in steps])
        for name in ["No external Cargo path dependencies", "Train-branch preconditions still hold"]:
            self.assertLess(next(i for i, step in enumerate(steps) if step.get("name") == name), setup)
        for job in ["tests", "lint"]:
            self.assertEqual(workflow["jobs"][job]["needs"], "preflight")
        action = yaml.safe_load((ROOT / ".github/actions/setup-ci/action.yml").read_text())
        setup_steps = action["runs"]["steps"]
        cache = next(step for step in setup_steps if step.get("uses", "").startswith("Swatinem/rust-cache@"))
        self.assertIn("hashFiles('engram/Cargo.lock')", cache["with"]["key"])
        self.assertIn("steps.toolchain.outputs.version", cache["with"]["key"])
        self.assertIn("inputs.cache-key", cache["with"]["shared-key"])
        probe = next(step for step in setup_steps if step.get("id") == "toolchain")
        self.assertIn("rustc --version", probe["run"])

    def test_traceability_references_are_executable_tests(self):
        import re
        document = (ROOT / "RETENTION_TRACEABILITY.md").read_text()
        rows = re.findall(r'\| `(engram-[^`]+\.rs)` \| `([a-z_0-9]+)` \|', document)
        self.assertEqual(len(rows), 5, "traceability must enumerate its current evidence")
        for source, name in rows:
            code = (ROOT / source).read_text()
            self.assertRegex(code, rf'fn {name}\(', f"missing test {source}::{name}")
            if source.endswith("real_worker_e2e.rs"):
                self.assertIn(f'"{name}"', code.split("fn main(")[0])
            else:
                self.assertRegex(code, rf'#\[test\]\s*fn {name}\(')


if __name__ == "__main__":
    unittest.main(verbosity=2)
