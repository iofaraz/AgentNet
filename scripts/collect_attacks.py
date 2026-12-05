"""Attack collection run (Part 4.9): the agreed attack plan (D19) as resumable runs.

The plan is fixed by attack_framework.schedule(): 2,100 attack sessions (7
attacks x 4 variants x 75) in blocks of 25, interleaved with 250 new benign
sessions (S-BENIGN4) so time-of-day load on the shared GPU is not a label
signal (D18). 94 runs of 25; each run holds one attack variant (or benign), so
runs are also the units for train/test splits and V4 never shares a run with a
training variant.

This is the attack counterpart of collect.py (the 2,500 benign sessions,
S-BENIGN6) and reuses its machinery: every attempt is recorded in
dataset/labels/attack_schedule.csv, so a run is resumable; a session that fails
while the LLM backend (tunnel) is down, or is interrupted, does not use up its
tries; excluded sessions stay in the capture log with their reason (contract 9).

One difference matters: an attack that never reached its target is excluded,
not labelled (rule 9) - and that is a designed outcome, not a fault (e.g. the
A2A assistant hides actuators from a viewer, so AT-07 V1 over A2A can never
deliver). Every session is fixed by its seed, so retrying it would replay the
same plan. Such a slot is therefore recorded once as "undelivered" and not
retried, and undelivered sessions do not count towards the "something
systematic is wrong" stop.

The final recording (4.9, D18/D22) runs both collections interleaved in time:
`final` repeatedly runs the next unit of whichever collection is further behind
- one attack run of 25, or the next 25 benign sessions of collect.py - so
attack and benign sessions are spread evenly over the same hours and servers
restart at the same cadence for both. It is resumable at any point.

Command line:
    python scripts/collect_attacks.py final                   # THE final recording (resumable)
    python scripts/collect_attacks.py final --steps 4         # only a few units, e.g. a first check
    python scripts/collect_attacks.py plan                    # the schedule (no network)
    python scripts/collect_attacks.py run --run S-ATTACK-001  # run (or resume) one run
    python scripts/collect_attacks.py run --next              # the first unfinished run
    python scripts/collect_attacks.py run --next --count 10   # several runs back to back
    python scripts/collect_attacks.py status                  # progress per run and per attack
    python scripts/collect_attacks.py verify                  # labels, schedule and capture hashes
    python scripts/collect_attacks.py backup                  # to collect.DEFAULT_BACKUP_DIR (or --to)
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import importlib
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Callable

import attack_framework as AF
import benign_scenarios as B
import capture
import collect as C
import manifest
import runner
import testbed

PLAIN_PROGRESS_PATH = C.LABELS_DIR / "attack_schedule.csv"
TLS_PROGRESS_PATH = C.LABELS_DIR / "attack_schedule_tls.csv"   # the HTTPS recording (Part 5)
PROGRESS_PATH = TLS_PROGRESS_PATH if testbed.addresses.TLS else PLAIN_PROGRESS_PATH
PROGRESS_COLUMNS = ("index", "run_id", "attack_id", "variant", "kind", "seed", "attempt",
                    "session_id", "status", "reason")
UNDELIVERED = "NotDelivered"        # in the runner's reason: the attack never reached its target


class CollectionError(C.CollectionError):
    """The attack collection cannot continue."""


# ==========================================================================
# Schedule and dispatch
# ==========================================================================

def schedule() -> list[AF.AttackSlot]:
    return AF.schedule()


def run_ids(slots: list[AF.AttackSlot]) -> list[str]:
    """Run ids in recording order."""
    seen: dict[str, None] = {}
    for s in slots:
        seen.setdefault(s.run_id, None)
    return list(seen)


_MODULES: dict[str, object] = {}


def attack_module(attack_id: str):
    """The module implementing an attack (scripts/attack_atNN.py)."""
    if attack_id not in AF.ATTACKS:
        raise ValueError(f"unknown attack {attack_id!r}")
    if attack_id not in _MODULES:
        _MODULES[attack_id] = importlib.import_module(f"attack_at{attack_id[3:]}")
    return _MODULES[attack_id]


def build_scenario(slot: AF.AttackSlot, files: AF.TestbedFiles) -> runner.Scenario:
    """The scenario for one schedule slot. Benign slots write their legitimate variety
    to the same profile file the attack sessions use, so both look alike to the servers."""
    if slot.is_benign:
        return B.build(slot.kind, slot.seed, profile_path=files.profile)
    return attack_module(slot.attack_id).build(slot.variant, slot.kind, slot.seed, files)


# ==========================================================================
# Progress (one row per attempt)
# ==========================================================================

def read_progress(path: Path = PROGRESS_PATH) -> list[dict[str, str]]:
    path = Path(path)
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        if tuple(reader.fieldnames or ()) != PROGRESS_COLUMNS:
            raise CollectionError(f"{path} has an unexpected header")
        return list(reader)


def _append_progress(path: Path, row: dict) -> None:
    path = Path(path)
    new = not path.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=PROGRESS_COLUMNS)
        if new:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in PROGRESS_COLUMNS})


def history(rows: list[dict[str, str]], slots: list[AF.AttackSlot]) -> dict[int, list[dict[str, str]]]:
    """Attempts per slot index, after checking they belong to this schedule."""
    by_index = {s.index: s for s in slots}
    out: dict[int, list[dict[str, str]]] = defaultdict(list)
    for n, row in enumerate(rows, start=2):
        try:
            slot = by_index[int(row["index"])]
        except (ValueError, KeyError):
            raise CollectionError(f"progress line {n}: index {row['index']!r} is not in the schedule") from None
        recorded = (row["run_id"], row["attack_id"], row["variant"], row["kind"], row["seed"])
        expected = (slot.run_id, slot.attack_id, slot.variant, slot.kind, str(slot.seed))
        if recorded != expected:
            raise CollectionError(f"progress line {n}: slot {slot.index} was recorded as {recorded}, but the "
                                  f"schedule says {expected}. The plan was changed after collection started.")
        out[slot.index].append(row)
    return out


def slot_state(attempts: list[dict[str, str]], max_attempts: int = C.MAX_ATTEMPTS) -> str:
    """valid | undelivered | gave_up | pending.

    Undelivered is final (the seed fixes the plan, so a retry replays it).
    Interrupted and backend-down attempts do not count as tries."""
    if any(a["status"] == runner.VALID for a in attempts):
        return "valid"
    if any(UNDELIVERED in a["reason"] for a in attempts):
        return "undelivered"
    tries = sum(not a["reason"].startswith(C.NOT_COUNTED) for a in attempts)
    return "gave_up" if tries >= max_attempts else "pending"


def next_run(slots: list[AF.AttackSlot] | None = None, progress_path: Path = PROGRESS_PATH) -> str | None:
    slots = schedule() if slots is None else slots
    past = history(read_progress(progress_path), slots)
    for s in slots:
        if slot_state(past.get(s.index, [])) == "pending":
            return s.run_id
    return None


# ==========================================================================
# Running one run (a block of 25)
# ==========================================================================

def run_block(
    run_id: str,
    *,
    slots: list[AF.AttackSlot] | None = None,
    session_runner: runner.SessionRunner | None = None,
    build: Callable[[AF.AttackSlot, AF.TestbedFiles], runner.Scenario] = build_scenario,
    progress_path: Path = PROGRESS_PATH,
    servers=None,
    files: AF.TestbedFiles | None = None,
    preflight: Callable[[], None] | None = C.check_ollama,
    max_attempts: int = C.MAX_ATTEMPTS,
    max_consecutive: int = C.MAX_CONSECUTIVE_EXCLUDED,
    echo: Callable[[str], None] = print,
    backend_check: Callable[[Callable[[str], None]], str] | None = C.ollama_backend_check,
) -> Counter:
    """Run (or resume) one run. Returns counts: valid / excluded / undelivered / gave_up / skipped."""
    slots = schedule() if slots is None else slots
    mine = [s for s in slots if s.run_id == run_id]
    if not mine:
        raise ValueError(f"run {run_id!r} is not in the schedule")
    run = session_runner or runner.SessionRunner(run_id=run_id)
    if run.run_id != run_id:
        raise ValueError(f"session runner has run_id {run.run_id!r}, the run needs {run_id!r}")
    past = history(read_progress(progress_path), slots)
    todo = [s for s in mine if slot_state(past.get(s.index, []), max_attempts) == "pending"]
    counts = Counter(skipped=len(mine) - len(todo))
    if not todo:
        echo(f"{run_id}: nothing to do")
        return counts
    if preflight and any(s.kind != "mcp-scripted" for s in todo):
        preflight()

    if servers is None:
        label = C.server_log_label(run_id, C.SERVER_LOG_DIR)
        profile_path = C.SERVER_LOG_DIR / f"{label}_session_profile.json"
        ctx = testbed.running(testbed.MCP_SERVER, testbed.A2A_SERVER, log_dir=C.SERVER_LOG_DIR,
                              run_id=label, profile_path=profile_path)
    else:
        if files is None:
            raise ValueError("files are required when servers are given")
        ctx = servers

    consecutive, last_reason = 0, ""
    with ctx as running:
        if files is None:
            files = AF.TestbedFiles(mcp_audit=running[0].audit_path, profile=profile_path,
                                    a2a_audit=running[1].audit_path)
        for n, slot in enumerate(todo, start=1):
            while slot_state(past.get(slot.index, []), max_attempts) == "pending":
                attempt = len(past.get(slot.index, [])) + 1
                base = {"index": slot.index, "run_id": run_id, "attack_id": slot.attack_id,
                        "variant": slot.variant, "kind": slot.kind, "seed": slot.seed, "attempt": attempt}
                try:
                    res = run.run(build(slot, files))
                except KeyboardInterrupt:
                    _append_progress(progress_path, {**base, "status": runner.EXCLUDED, "reason": C.INTERRUPTED})
                    raise
                reason = manifest.sanitize_free_text(res.reason)[: runner.MAX_REASON]
                undelivered = (not res.valid) and UNDELIVERED in reason
                backend = "up"
                if not res.valid and not undelivered and backend_check and slot.kind in C.LLM_KINDS:
                    backend = backend_check(echo)
                    if backend != "up":
                        reason = f"{C.BACKEND_DOWN}; {reason}"[: runner.MAX_REASON]
                row = {**base, "session_id": res.session_id, "status": res.status, "reason": reason}
                _append_progress(progress_path, row)
                past.setdefault(slot.index, []).append({k: str(v) for k, v in row.items()})
                counts["undelivered" if undelivered else res.status] += 1
                outcome = (res.manifest_row or {}).get("outcome", "") if res.valid else ""
                echo(f"[{run_id} {n}/{len(todo)}] {res.session_id:16} {slot.attack_id}/{slot.variant:3} "
                     f"{slot.kind:13} seed={slot.seed:<6} {res.status}"
                     f"{(' ' + outcome) if outcome else ''}{(': ' + res.reason) if res.reason else ''}")
                if backend == "down":
                    raise CollectionError(
                        f"the LLM backend did not come back within {C.BACKEND_WAIT_SECONDS / 60:.0f} min; stopping. "
                        "Reopen the tunnel / start Ollama, then run again to resume.")
                if res.valid or undelivered or backend == "recovered":
                    consecutive = 0
                else:
                    consecutive, last_reason = consecutive + 1, res.reason
                    if consecutive >= max_consecutive:
                        raise CollectionError(
                            f"{consecutive} sessions in a row were excluded; stopping the run. "
                            f"Last reason: {last_reason}. Fix the cause, then run again to resume.")
            if slot_state(past[slot.index], max_attempts) == "gave_up":
                counts["gave_up"] += 1
    return counts


# ==========================================================================
# The final recording: attack runs and benign sessions interleaved (D18, D22)
# ==========================================================================

@contextlib.contextmanager
def keep_awake():
    """Ask Windows not to sleep from idleness while the recording runs; released when
    it ends (a sleeping laptop drops the SSH tunnel). Closing the lid is not overridden."""
    if sys.platform != "win32":
        yield
        return
    import ctypes
    es_continuous, es_system_required = 0x80000000, 0x00000001
    kernel32 = ctypes.windll.kernel32
    kernel32.SetThreadExecutionState(es_continuous | es_system_required)
    try:
        yield
    finally:
        kernel32.SetThreadExecutionState(es_continuous)


def backup_all(dest: Path) -> C.BackupReport:
    """Captures, manifest, capture log and every progress file (benign and attack)."""
    return C.backup(dest, progress_path=PROGRESS_PATH,
                    extra_labels=tuple(dict.fromkeys((
                        C.PLAIN_PROGRESS_PATH, C.TLS_PROGRESS_PATH, PLAIN_PROGRESS_PATH, TLS_PROGRESS_PATH,
                        C.PILOT_PROGRESS_PATH, C.CPU_PROGRESS_PATH, C.GPU_V1_PROGRESS_PATH,
                        C.V2_PARTIAL_PROGRESS_PATH, C.EXCLUDED_RUNS_PATH))))


def _done_share(states: list[str]) -> float:
    return sum(s != "pending" for s in states) / len(states) if states else 1.0


def final_shares(attack_slots, benign_slots, attack_progress: Path, benign_progress: Path) -> tuple[float, float]:
    """Share of slots finished (valid, undelivered or given up) in each collection."""
    a_past = history(read_progress(attack_progress), attack_slots)
    b_past = C.history(C.read_progress(benign_progress), benign_slots)
    return (_done_share([slot_state(a_past.get(s.index, [])) for s in attack_slots]),
            _done_share([C.slot_state(b_past.get(s.index, [])) for s in benign_slots]))


def run_final(
    *,
    steps: int | None = None,
    chunk: int = AF.BLOCK_SIZE,
    backup_every: int = 10,
    attack_slots: list[AF.AttackSlot] | None = None,
    benign_slots: list[C.Slot] | None = None,
    attack_progress: Path = PROGRESS_PATH,
    benign_progress: Path = C.PROGRESS_PATH,
    attack_unit: Callable[[str], Counter] | None = None,
    benign_unit: Callable[[int, int], Counter] | None = None,
    backup: Callable[[], None] | None = None,
    echo: Callable[[str], None] = print,
) -> list[str]:
    """Run the final recording. Returns the units run, e.g. ['S-ATTACK-001', 'S-BENIGN6-01', ...].

    Each step runs one unit of the collection that is further behind (share of slots
    finished; ties go to the attack collection), so both stay interleaved to the end.
    Stops when both are finished or after `steps` units. Errors (LLM backend down for
    two hours, a streak of failures) stop the run; running again resumes it."""
    attack_slots = schedule() if attack_slots is None else attack_slots
    benign_slots = C.schedule() if benign_slots is None else benign_slots
    attack_unit = attack_unit or (lambda rid: run_block(rid, slots=attack_slots, progress_path=attack_progress))
    benign_unit = benign_unit or (lambda batch, n: C.run_batch(batch, slots=benign_slots,
                                                               progress_path=benign_progress, limit=n))
    units: list[str] = []
    while steps is None or len(units) < steps:
        a_rid = next_run(attack_slots, attack_progress)
        b_batch = C.next_batch(benign_slots, benign_progress)
        if a_rid is None and b_batch is None:
            echo("final recording: both collections are finished")
            break
        before = final_shares(attack_slots, benign_slots, attack_progress, benign_progress)
        if b_batch is None or (a_rid is not None and before[0] <= before[1]):
            echo(f"--- unit {len(units) + 1}: attack run {a_rid} (attack {before[0]:.0%} / benign {before[1]:.0%} done)")
            attack_unit(a_rid)
            units.append(a_rid)
        else:
            rid = C.run_id_for(b_batch)
            echo(f"--- unit {len(units) + 1}: {chunk} benign sessions of {rid} "
                 f"(attack {before[0]:.0%} / benign {before[1]:.0%} done)")
            benign_unit(b_batch, chunk)
            units.append(rid)
        if final_shares(attack_slots, benign_slots, attack_progress, benign_progress) == before:
            raise CollectionError(f"unit {units[-1]} made no progress; stopping")
        if backup and backup_every and len(units) % backup_every == 0:
            backup()
    if backup and units:
        backup()
    return units


# ==========================================================================
# Status and verification
# ==========================================================================

def status_lines(slots: list[AF.AttackSlot], past: dict[int, list[dict[str, str]]]) -> list[str]:
    states = {s.index: slot_state(past.get(s.index, [])) for s in slots}
    lines = [f"{'run':15} {'attack':6} {'var':4} {'valid':>6} {'undeliv':>8} {'gave up':>8} {'pending':>8}"]
    for rid in run_ids(slots):
        mine = [s for s in slots if s.run_id == rid]
        c = Counter(states[s.index] for s in mine)
        if c["pending"] == len(mine):
            continue                               # untouched runs: summarised below
        lines.append(f"{rid:15} {mine[0].attack_id:6} {mine[0].variant:4} {c['valid']:>6} "
                     f"{c['undelivered']:>8} {c['gave_up']:>8} {c['pending']:>8}")
    done_runs = sum(all(states[s.index] != "pending" for s in slots if s.run_id == r) for r in run_ids(slots))
    lines.append(f"runs finished: {done_runs}/{len(run_ids(slots))}")
    lines.append("")
    lines.append(f"{'attack':6} {'sessions':>8} {'valid':>6} {'undeliv':>8} {'gave up':>8} {'pending':>8}")
    for attack in sorted({s.attack_id for s in slots}):
        c = Counter(states[s.index] for s in slots if s.attack_id == attack)
        lines.append(f"{attack:6} {sum(c.values()):>8} {c['valid']:>6} {c['undelivered']:>8} "
                     f"{c['gave_up']:>8} {c['pending']:>8}")
    return lines


def verify(
    *,
    slots: list[AF.AttackSlot] | None = None,
    manifest_path: Path = runner.DEFAULT_MANIFEST,
    log_path: Path = runner.DEFAULT_LOG,
    capture_dir: Path = capture.CAPTURE_DIR,
    progress_path: Path = PROGRESS_PATH,
    check_hashes: bool = True,
) -> C.Report:
    """Every valid attempt is a manifest row with the right label, run and variant,
    and every capture of this collection is present and unchanged."""
    slots = schedule() if slots is None else slots
    rep = C.Report()
    rows, mreport = manifest.load(manifest_path) if Path(manifest_path).exists() else ([], None)
    if mreport:
        rep.errors += [f"manifest: {e}" for e in mreport.errors]
    by_sid = {r["session_id"]: r for r in rows}
    log_by_sid = {r["session_id"]: r for r in C._read_log(log_path)}
    try:
        past = history(read_progress(progress_path), slots)
    except CollectionError as e:
        rep.errors.append(str(e))
        return rep
    by_index = {s.index: s for s in slots}
    for i, attempts in past.items():
        slot = by_index[i]
        for a in attempts:
            sid = a["session_id"]
            entry = log_by_sid.get(sid)
            if sid and entry is None:
                rep.errors.append(f"slot {i}: session {sid} is not in the capture log")
                continue
            if entry is not None and check_hashes and entry.get("sha256"):
                path = Path(capture_dir) / entry["capture_file"]
                if not path.exists():
                    (rep.errors if a["status"] == runner.VALID else rep.warnings).append(
                        f"{sid}: capture {entry['capture_file']} is missing")
                elif capture.sha256_of(path) != entry["sha256"]:
                    rep.errors.append(f"{sid}: {entry['capture_file']} does not match its recorded SHA-256")
            if a["status"] != runner.VALID:
                continue
            row = by_sid.get(sid)
            if row is None:
                rep.errors.append(f"slot {i}: valid session {sid} is not in the manifest")
                continue
            if row["run_id"] != slot.run_id or row["attack_id"] != slot.attack_id:
                rep.errors.append(f"slot {i}: {sid} is labelled {row['attack_id']}/{row['run_id']}, "
                                  f"expected {slot.attack_id}/{slot.run_id}")
            if not slot.is_benign and row.get("attack_variant") != slot.variant:
                rep.errors.append(f"slot {i}: {sid} has variant {row.get('attack_variant')!r}, expected {slot.variant}")
            if slot.is_benign != (row["attack_id"] == manifest.BENIGN_ID):
                rep.errors.append(f"slot {i}: {sid} benign/attack label does not match the schedule")
    rep.lines += status_lines(slots, past)
    outcomes = Counter((by_sid[a["session_id"]]["attack_id"], by_sid[a["session_id"]].get("outcome", ""))
                       for att in past.values() for a in att
                       if a["status"] == runner.VALID and a["session_id"] in by_sid
                       and by_sid[a["session_id"]]["attack_id"] != manifest.BENIGN_ID)
    if outcomes:
        rep.lines.append("")
        rep.lines.append("outcomes: " + "; ".join(f"{a} {o} x{n}" for (a, o), n in sorted(outcomes.items())))
    return rep


# ==========================================================================
# Command line
# ==========================================================================

def _print_plan(slots: list[AF.AttackSlot]) -> None:
    rids = run_ids(slots)
    kinds = Counter(s.kind for s in slots)
    secs = sum(C.TYPICAL_SECONDS[k] * n for k, n in kinds.items())
    print(f"{len(slots)} sessions in {len(rids)} runs of {AF.BLOCK_SIZE}: "
          f"{sum(not s.is_benign for s in slots)} attack, {sum(s.is_benign for s in slots)} benign")
    print("kinds: " + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())))
    print(f"estimated time: ~{secs / 3600:.1f} h in total (~{secs / len(rids) / 60:.0f} min per run)")
    for rid in rids[:5]:
        mine = [s for s in slots if s.run_id == rid]
        print(f"  {rid}: {mine[0].attack_id} {mine[0].variant}; " + ", ".join(
            f"{k} {n}" for k, n in sorted(Counter(s.kind for s in mine).items())))
    print(f"  ... ({len(rids) - 5} more runs)")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="AgentNet attack collection run")
    sub = parser.add_subparsers(dest="command", required=True)
    f = sub.add_parser("final", help="the final recording: attack and benign interleaved (resumable)")
    f.add_argument("--steps", type=int, help="stop after this many units (default: until finished)")
    f.add_argument("--backup-every", type=int, default=10, help="back up after every N units (default 10)")
    sub.add_parser("plan", help="show the schedule (no network)")
    r = sub.add_parser("run", help="run or resume runs")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--run", help="a run id, e.g. S-ATTACK-001")
    g.add_argument("--next", action="store_true", help="the first run with unfinished sessions")
    r.add_argument("--count", type=int, default=1, help="with --next: how many runs back to back")
    sub.add_parser("status", help="progress per run and per attack")
    v = sub.add_parser("verify", help="check labels, schedule and capture hashes")
    v.add_argument("--no-hashes", action="store_true")
    b = sub.add_parser("backup", help="copy captures and labels, verifying every copy")
    b.add_argument("--to", type=Path, default=C.DEFAULT_BACKUP_DIR)
    args = parser.parse_args(argv)
    slots = schedule()

    def do_backup(dest: Path) -> int:
        rep = backup_all(dest)
        print(f"backup to {dest}: copied {rep.copied}, already backed up {rep.unchanged}")
        for e in rep.errors:
            print(f"ERROR {e}")
        return 0 if not rep.errors else 1

    try:
        if args.command == "final":
            started = datetime.now()
            have_backup = C.DEFAULT_BACKUP_DIR.is_dir()
            if not have_backup:
                print(f"WARNING backup folder {C.DEFAULT_BACKUP_DIR} not found; back up by hand afterwards")
            with keep_awake():
                units = run_final(steps=args.steps, backup_every=args.backup_every,
                                  backup=(lambda: do_backup(C.DEFAULT_BACKUP_DIR)) if have_backup else None)
            a, b = final_shares(slots, C.schedule(), PROGRESS_PATH, C.PROGRESS_PATH)
            print(f"final recording: {len(units)} units in {datetime.now() - started}; "
                  f"attack {a:.1%} and benign {b:.1%} of slots finished")
            return 0
        if args.command == "plan":
            _print_plan(slots)
            return 0
        if args.command == "status":
            print("\n".join(status_lines(slots, history(read_progress(), slots))))
            return 0
        if args.command == "verify":
            rep = verify(slots=slots, check_hashes=not args.no_hashes)
            print("\n".join(rep.lines))
            for w in rep.warnings[:20]:
                print(f"WARNING {w}")
            for e in rep.errors[:50]:
                print(f"ERROR {e}")
            print("verification passed" if rep.ok else f"verification FAILED ({len(rep.errors)} errors)")
            return 0 if rep.ok else 1
        if args.command == "backup":
            return do_backup(args.to)
        todo = [args.run] if args.run else []
        for _ in range(args.count if args.next else 1):
            rid = todo.pop() if todo else next_run(slots)
            if rid is None:
                print("all runs are finished")
                break
            started = datetime.now()
            c = run_block(rid, slots=slots)
            print(f"{rid} done in {datetime.now() - started}: valid {c['valid']}, undelivered {c['undelivered']}, "
                  f"excluded attempts {c['excluded']}, gave up {c['gave_up']}, already done {c['skipped']}")
            if C.DEFAULT_BACKUP_DIR.is_dir():
                if do_backup(C.DEFAULT_BACKUP_DIR):
                    return 1
            else:
                print(f"WARNING backup folder {C.DEFAULT_BACKUP_DIR} not found; run 'collect_attacks.py backup --to <folder>'")
        return 0
    except (CollectionError, C.CollectionError, runner.RunnerError) as e:
        print(f"ERROR {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
