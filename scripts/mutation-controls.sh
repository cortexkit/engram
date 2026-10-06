#!/usr/bin/env bash
# Standing mutation controls for engram's data-safety rules.
#
#   scripts/mutation-controls.sh [--rev REV] [--list] [ARM...]
#
# Every safety rule below was proved once by hand when it landed: break the
# rule, run the test that guards it, watch the test fail, restore. Nothing
# re-ran that proof, so a later edit could leave a test passing whatever the
# rule does and nobody would notice. This script keeps those proofs standing.
#
# Each arm names one rule whose failure loses or exposes backup data, an exact
# piece of source text to replace with a version that breaks the rule, and the
# test or tests that must then fail. One run:
#
#   1. checks out REV (default HEAD) into a throwaway git worktree. The
#      developer's own tree is never touched, and the cargo target directory
#      is a dedicated one, so no build of the developer's checkout can pick up
#      a planted break (cargo test also writes the ck-engram binary into its
#      target directory, and a shared one would hold a broken binary);
#   2. clean control: every arm's tests must pass on the unmodified source.
#      If they do not, a failure under the mutation would prove nothing, so
#      the arm is INCONCLUSIVE;
#   3. for each arm, plants the break, builds, runs each named test, reads
#      that test's own result line (not just cargo's exit code), and restores
#      the file.
#
# One line per arm:
#   CAUGHT           every named test failed under the break, on its own
#                    assertion about the rule (the arm's expected text)
#   SURVIVED         a named test passed under the break: it no longer guards
#                    the rule
#   ANCHOR MISSING   the source text to replace is not found exactly once:
#                    the code moved and the arm must be updated
#   DID NOT COMPILE  the broken source does not build, which proves nothing
#   NO TESTS RAN     a named test produced no result line (renamed, deleted,
#                    or ignored)
#   INCONCLUSIVE     the clean control did not pass, or a named test failed
#                    under the break without the arm's expected text
# The exit status is non-zero unless every selected arm is CAUGHT.
#
# Uncommitted changes are not tested: the controls run against a commit.
#
# Environment:
#   MUTATION_CONTROLS_TARGET_DIR  cargo target directory for the throwaway
#                                 worktree (default: target/mutation-controls
#                                 in this checkout, kept between runs so
#                                 dependencies are not rebuilt every time).
#
# Real-Worker arms need `npm ci` to be able to install engram-worker's
# Wrangler, plus worker-build (installed on demand) and the wasm32 target.
# They run with ENGRAM_REQUIRE_WORKER_RUNTIME=1, so a missing runtime fails
# the clean control instead of skipping it green.
set -euo pipefail
cd "$(dirname "$0")/.."

exec python3 - "$@" <<'PY'
import dataclasses
import fcntl
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time


@dataclasses.dataclass(frozen=True)
class Arm:
    name: str
    rule: str
    path: str
    old: str
    new: str
    package: str
    target: tuple
    tests: tuple
    # Text the failing test's output must contain: the test's own assertion
    # about the broken rule. A red run without it failed for some other
    # reason (the runtime did not start, a fixture broke) and proves nothing.
    expect: str
    worker: bool = False


ARMS = [
    Arm(
        name="publish-readback",
        rule="after a head commit whose reply is lost, the client reads the head "
        "back and resends only if the commit did not land",
        path="engram-module/src/cloud.rs",
        old="HeadReadbackClassification::Landed => Ok(Landing::Landed),",
        new="HeadReadbackClassification::Landed => Ok(Landing::NotLanded),",
        package="engram-module",
        target=("--bin", "ck-engram"),
        tests=("cloud::tests::publish_commit_lost_after_landing_is_read_back_not_resent",),
        expect="the lost commit is read back, never sent a second time",
    ),
    Arm(
        name="reclaim-recheck-before-delete",
        rule="the delete executor re-checks restore pins and session-root "
        "protection immediately before the R2 delete",
        path="engram-worker/src/reclamation_tasks.rs",
        old="    io.put(&intent_key(account, &token), body).await?;\n"
        "    if let Some(outcome) = settle_decision(io, rows, account, &token, now).await? {",
        new="    io.put(&intent_key(account, &token), body).await?;\n"
        "    if let Some(outcome) = None::<TokenOutcome> {",
        package="engram-worker",
        target=("--test", "it"),
        # The interleaving tests that inject a pin or an attestation through
        # the routes stay green under this break: admission already refuses
        # a claimed object, so they never reach the re-check.
        tests=("reclamation_scheduler::a_protection_written_during_the_intent_put_stops_the_delete",),
        expect="the token must be voided before the delete",
    ),
    Arm(
        name="declaration-commitment",
        rule="a paged publication commits only when the chained page hash "
        "matches the declared commitment",
        path="engram-worker/src/rows_sql.rs",
        old="let refusal = if staged.running_hash != staged.commitment {",
        new="let refusal = if false && staged.running_hash != staged.commitment {",
        package="engram-worker",
        target=("--test", "it"),
        tests=("publish_v2::one_altered_record_fails_the_commitment_and_aborts",),
        expect="left: Ok(HeadCasCommitted)",
    ),
    Arm(
        name="r2-head-before-admit",
        rule="an upload is admitted only after an R2 HEAD finds the object; a "
        "pending row is never evidence of a PUT",
        path="engram-worker/src/objects.rs",
        old="    let Some(object) = bucket(env)?.head(key).await? else {\n"
        "        return Ok(false);\n",
        new="    let Some(object) = bucket(env)?.head(key).await? else {\n"
        "        return Ok(true);\n",
        package="engram-worker",
        target=("--test", "real_worker_e2e"),
        tests=("publish_page_missing_upload_is_refused_and_all_heads_counted",),
        # The assertion now names the request route between label and status.
        expect="/publish: expected HTTP 409, got 200",
        worker=True,
    ),
    Arm(
        name="restore-symlink-refusal",
        rule="restore refuses a symlink planted on a path it creates or writes",
        path="engram-core/src/restore.rs",
        old="    let dest = root.join(item_path);\n"
        "    refuse_symlinks_beneath(root, &dest)?;\n",
        new="    let dest = root.join(item_path);\n",
        package="engram-core",
        target=("--lib",),
        tests=("restore::symlink_refusal_tests::prepare_refuses_file_link_at_item_file",),
        expect="expected SymlinkInPath at",
    ),
    Arm(
        name="retention-keeps-newest",
        rule="retention never demotes a device's newest generation",
        path="engram-worker/src/reclamation_tasks.rs",
        old="AND rank>=? AND rank<? AND published_at<=?",
        new="AND rank>=? AND rank<=? AND published_at<=?",
        package="engram-worker",
        target=("--test", "it"),
        # Older retention tests stay green under this break: an entry floor
        # held in their newest generation and hid the widened window.
        tests=("reclamation_scheduler::the_newest_generation_is_never_demoted_even_where_no_entry_floor_holds",),
        expect="the newest generation stays whole under keep_generations = 1",
    ),
    Arm(
        name="control-head-sync",
        rule="a successful signed lifecycle act leaves the persisted control "
        "head equal to the Worker's",
        path="engram-module/src/main.rs",
        old="                return match sync_cloud(state, target, kf) {\n"
        "                    Ok(_) => Ok(value),\n",
        new="                return match Ok::<(), (String, String)>(()) {\n"
        "                    Ok(_) => Ok(value),\n",
        package="engram-module",
        target=("--test", "it"),
        tests=("cloud_v2::a_retention_change_leaves_the_device_at_the_workers_new_control_head",),
        expect="a worker token must mint at the head the device persisted",
        worker=True,
    ),
]


def usage(message=None):
    if message:
        print(f"mutation-controls: {message}", file=sys.stderr)
    print("usage: scripts/mutation-controls.sh [--rev REV] [--list] [ARM...]", file=sys.stderr)
    sys.exit(2)


def git(*args, cwd, check=True):
    proc = subprocess.run(
        ["git", *args], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True
    )
    if check and proc.returncode != 0:
        raise SystemExit(f"mutation-controls: git {' '.join(args)} failed:\n{proc.stderr}")
    return proc


def run(command, cwd, env, log):
    """Run a command with its output in `log`; return (exit code, output, seconds)."""
    started = time.monotonic()
    with open(log, "w") as handle:
        handle.write("$ " + " ".join(command) + "\n")
        handle.flush()
        proc = subprocess.run(
            command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=handle, stderr=subprocess.STDOUT
        )
    with open(log, errors="replace") as handle:
        output = handle.read()
    return proc.returncode, output, time.monotonic() - started


def test_result(output, name):
    """The named test's own verdict from its libtest result line: 'ok',
    'FAILED', 'ignored', or None when no line names it. With --exact a test
    that was renamed or deleted runs nothing and cargo still exits 0, so the
    exit code alone cannot tell a pass from an empty run."""
    found = re.findall(r"^test " + re.escape(name) + r" \.\.\. (ok|FAILED|ignored)\b", output, re.M)
    return found[-1] if found else None


def tail(text, lines=25):
    return "\n".join("    " + line for line in text.rstrip().splitlines()[-lines:])


def remove_worktree(repo, path):
    git("worktree", "remove", "--force", path, cwd=repo, check=False)
    if os.path.exists(path):
        shutil.rmtree(path)
    git("worktree", "prune", cwd=repo, check=False)


def main(argv):
    rev = "HEAD"
    selected = []
    list_only = False
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--rev":
            if not args:
                usage("--rev needs a value")
            rev = args.pop(0)
        elif arg == "--list":
            list_only = True
        elif arg.startswith("-"):
            usage(f"unknown option {arg}")
        else:
            selected.append(arg)

    if list_only:
        for arm in ARMS:
            print(f"{arm.name}: {arm.rule}")
            print(f"    break: {arm.path}")
            for name in arm.tests:
                print(f"    must fail: {arm.package} {' '.join(arm.target)} {name}")
            print(f"    with: {arm.expect}")
        return 0

    by_name = {arm.name: arm for arm in ARMS}
    unknown = [name for name in selected if name not in by_name]
    if unknown:
        usage(f"unknown arm(s): {', '.join(unknown)}; see --list")
    arms = [by_name[name] for name in selected] if selected else list(ARMS)

    repo = git("rev-parse", "--show-toplevel", cwd=os.getcwd()).stdout.strip()
    sha = git("rev-parse", "--verify", f"{rev}^{{commit}}", cwd=repo).stdout.strip()
    target_dir = os.path.abspath(
        os.environ.get("MUTATION_CONTROLS_TARGET_DIR") or os.path.join(repo, "target", "mutation-controls")
    )
    logs = os.path.join(target_dir, "mutation-logs")
    # One stable worktree path per checkout, so cargo's artifacts for the
    # workspace crates keep the same names from run to run instead of piling
    # up in the target directory. The lock keeps two runs from sharing it.
    key = hashlib.sha256(repo.encode()).hexdigest()[:16]
    worktree = os.path.join(tempfile.gettempdir(), f"engram-mutation-controls-{key}")
    lock = open(os.path.join(tempfile.gettempdir(), f"engram-mutation-controls-{key}.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("mutation-controls: another run for this checkout holds the lock")

    os.makedirs(target_dir, exist_ok=True)
    shutil.rmtree(logs, ignore_errors=True)
    os.makedirs(logs)
    env = dict(os.environ)
    env.update(CARGO_TARGET_DIR=target_dir, ENGRAM_REQUIRE_WORKER_RUNTIME="1", CARGO_TERM_COLOR="never")

    started = time.monotonic()
    print(f"mutation-controls: {sha[:12]} ({rev}) in {worktree}")
    print(f"mutation-controls: target dir {target_dir}, logs {logs}")
    remove_worktree(repo, worktree)
    git("worktree", "add", "--detach", "--force", worktree, sha, cwd=repo)
    try:
        return run_arms(arms, worktree, env, logs, started, partial=bool(selected))
    finally:
        remove_worktree(repo, worktree)


def run_arms(arms, worktree, env, logs, started, partial):
    verdict = {}
    detail = {}
    seconds = {arm.name: 0.0 for arm in arms}

    # The anchor must match exactly once: zero means the code moved and the
    # arm would plant nothing; more than one means the break could land on
    # the wrong site.
    for arm in arms:
        path = os.path.join(worktree, arm.path)
        count = open(path).read().count(arm.old) if os.path.exists(path) else 0
        if count != 1:
            verdict[arm.name] = "ANCHOR MISSING"
            detail[arm.name] = f"{arm.path}: break text matched {count} times, need exactly 1"

    live = [arm for arm in arms if arm.name not in verdict]
    if any(arm.worker for arm in live):
        code, output, took = run(
            ["npm", "ci", "--prefix", "engram-worker", "--ignore-scripts"],
            worktree, env, os.path.join(logs, "npm-ci.log"),
        )
        print(f"npm ci: exit {code} ({took:.0f}s)")
        if code != 0:
            print(tail(output))
            for arm in live:
                if arm.worker:
                    verdict[arm.name] = "INCONCLUSIVE"
                    detail[arm.name] = "npm ci for the real-Worker runtime failed"

    # Clean control. A test that already fails on the unmodified source would
    # also fail under the break and read as CAUGHT, so it must pass first.
    clean_builds = {}
    for arm in [arm for arm in arms if arm.name not in verdict]:
        build_key = (arm.package, arm.target)
        if build_key not in clean_builds:
            log = os.path.join(logs, f"clean-build-{arm.package}-{'-'.join(arm.target).strip('-')}.log")
            code, output, took = run(
                ["cargo", "test", "--locked", "-p", arm.package, *arm.target, "--no-run"], worktree, env, log
            )
            clean_builds[build_key] = (code, output)
            print(f"clean build {arm.package} {' '.join(arm.target)}: exit {code} ({took:.0f}s)")
        code, output = clean_builds[build_key]
        if code != 0:
            verdict[arm.name] = "INCONCLUSIVE"
            detail[arm.name] = "the unmodified source does not build:\n" + tail(output)
            continue
        for index, name in enumerate(arm.tests):
            log = os.path.join(logs, f"clean-{arm.name}-{index}.log")
            code, output, took = run(
                ["cargo", "test", "--locked", "-p", arm.package, *arm.target, "--", "--exact", name],
                worktree, env, log,
            )
            seconds[arm.name] += took
            result = test_result(output, name)
            if result in (None, "ignored"):
                verdict[arm.name] = "NO TESTS RAN"
                detail[arm.name] = f"clean control: {name} gave {result or 'no result line'} (exit {code}), log {log}"
                break
            if result != "ok" or code != 0:
                verdict[arm.name] = "INCONCLUSIVE"
                detail[arm.name] = f"clean control: {name} gave {result or 'no result line'} (exit {code}), log {log}"
                break

    for arm in [arm for arm in arms if arm.name not in verdict]:
        path = os.path.join(worktree, arm.path)
        source = open(path).read()
        with open(path, "w") as handle:
            handle.write(source.replace(arm.old, arm.new, 1))
        try:
            verdict[arm.name], detail[arm.name], took = mutate(arm, worktree, env, logs)
            seconds[arm.name] += took
        finally:
            git("checkout", "--", arm.path, cwd=worktree)
            dirty = git("status", "--porcelain", "--untracked-files=no", cwd=worktree).stdout
            if dirty:
                raise SystemExit(f"mutation-controls: restore left the worktree dirty:\n{dirty}")

    print()
    for arm in arms:
        print(f"{verdict[arm.name]:<16} {arm.name:<32} {seconds[arm.name]:6.0f}s  {detail[arm.name]}")
    caught = sum(1 for arm in arms if verdict[arm.name] == "CAUGHT")
    scope = f"{len(arms)} of {len(ARMS)} arms" if partial else f"{len(arms)} arms"
    print(f"\nmutation-controls: {caught}/{scope} CAUGHT in {time.monotonic() - started:.0f}s")
    return 0 if caught == len(arms) else 1


def mutate(arm, worktree, env, logs):
    """Build and test one planted break; return (verdict, detail, seconds)."""
    log = os.path.join(logs, f"mutant-build-{arm.name}.log")
    code, output, total = run(
        ["cargo", "test", "--locked", "-p", arm.package, *arm.target, "--no-run"], worktree, env, log
    )
    if code != 0:
        return "DID NOT COMPILE", f"log {log}\n" + tail(output), total
    results = []
    for index, name in enumerate(arm.tests):
        log = os.path.join(logs, f"mutant-{arm.name}-{index}.log")
        code, output, took = run(
            ["cargo", "test", "--locked", "-p", arm.package, *arm.target, "--", "--exact", name],
            worktree, env, log,
        )
        total += took
        result = test_result(output, name)
        if result == "FAILED" and code == 0:
            result = "FAILED with exit 0"
        elif result == "FAILED" and arm.expect not in output:
            result = f"FAILED without {arm.expect!r} (log {log})"
        results.append((name, result, log))
    passed = [name for name, result, _ in results if result == "ok"]
    silent = [name for name, result, _ in results if result in (None, "ignored")]
    odd = [f"{name}: {result}" for name, result, _ in results if result not in ("ok", "FAILED", None, "ignored")]
    if passed:
        return "SURVIVED", "passed under the break: " + ", ".join(passed), total
    if silent:
        return "NO TESTS RAN", "no result line for: " + ", ".join(silent), total
    if odd:
        return "INCONCLUSIVE", "; ".join(odd), total
    return "CAUGHT", "failed: " + ", ".join(name for name, _, _ in results), total


sys.exit(main(sys.argv[1:]))
PY
