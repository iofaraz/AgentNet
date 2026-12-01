"""Tests for the attack collection run (scripts/collect_attacks.py). No network:
the dispatch is checked by building every kind of scenario in the plan, and the
run logic with a fake session runner."""

import contextlib
from collections import Counter
from dataclasses import dataclass

import pytest

import attack_framework as AF
import collect_attacks as CA
import manifest
import runner


# ---- schedule and dispatch ------------------------------------------------------

def test_schedule_is_the_agreed_plan():
    slots = CA.schedule()
    rids = CA.run_ids(slots)
    assert len(slots) == 2350 and len(rids) == 94
    assert sum(r.startswith(AF.BENIGN_RUN_PREFIX) for r in rids) == 10
    assert all(len([s for s in slots if s.run_id == r]) == AF.BLOCK_SIZE for r in rids)


def test_every_scenario_type_in_the_plan_builds(tmp_path):
    # One build per (attack, variant, kind) the plan contains - a dispatch error must
    # surface here, not hours into a recording.
    files = AF.TestbedFiles(mcp_audit=tmp_path / "m.jsonl", profile=tmp_path / "p.json",
                            a2a_audit=tmp_path / "a.jsonl")
    seen = {}
    for s in CA.schedule():
        seen.setdefault((s.attack_id, s.variant, s.kind), s)
    assert len(seen) >= 7 * 4 + 3
    for (attack_id, variant, kind), slot in sorted(seen.items()):
        sc = CA.build_scenario(slot, files)
        runner.check_scenario(sc)
        assert sc.attack_id == attack_id and sc.protocol == AF.KIND_PROTOCOL[kind], (attack_id, variant, kind)
        if not slot.is_benign:
            assert sc.variant == variant
    with pytest.raises(ValueError):
        CA.attack_module("AT-09")


# ---- progress and slot state ------------------------------------------------------

def _row(status="excluded", reason=""):
    return {"status": status, "reason": reason}


def test_slot_state():
    assert CA.slot_state([]) == "pending"
    assert CA.slot_state([_row("valid")]) == "valid"
    und = _row(reason="scenario error: NotDelivered: attack not delivered: sends=0")
    assert CA.slot_state([und]) == "undelivered"                          # final after one attempt
    real = _row(reason="capture failed")
    assert CA.slot_state([real, real]) == "pending" and CA.slot_state([real] * 3) == "gave_up"
    down = _row(reason="llm backend unreachable; scenario error: x")
    stop = _row(reason="interrupted")
    assert CA.slot_state([down] * 5 + [stop] * 5) == "pending"              # not counted as tries


def test_history_rejects_a_changed_plan():
    slots = CA.schedule()
    s = slots[0]
    ok = {"index": str(s.index), "run_id": s.run_id, "attack_id": s.attack_id, "variant": s.variant,
          "kind": s.kind, "seed": str(s.seed)}
    assert CA.history([ok], slots)[s.index] == [ok]
    with pytest.raises(CA.CollectionError):
        CA.history([{**ok, "seed": "1"}], slots)
    with pytest.raises(CA.CollectionError):
        CA.history([{**ok, "index": "999999"}], slots)


# ---- running a run (fake runner) -----------------------------------------------------

@dataclass
class FakeResult:
    session_id: str
    status: str
    reason: str = ""
    manifest_row: dict | None = None

    @property
    def valid(self):
        return self.status == runner.VALID


class FakeRunner:
    """Answers by seed: 'v' valid, 'u' undelivered, 'x' excluded (a real fault)."""

    def __init__(self, run_id, plan):
        self.run_id, self.plan, self.calls = run_id, plan, Counter()

    def run(self, slot):
        self.calls[slot.seed] += 1
        sid = f"S{slot.seed}-{self.calls[slot.seed]}"
        what = self.plan[slot.seed]
        if what == "v":
            return FakeResult(sid, runner.VALID, manifest_row={"outcome": "Success"})
        if what == "u":
            return FakeResult(sid, runner.EXCLUDED, "scenario error: NotDelivered: attack not delivered: x")
        return FakeResult(sid, runner.EXCLUDED, "scenario error: RuntimeError: boom")


def _slots(codes, run_id="S-ATTACK-T01"):
    return [AF.AttackSlot(i + 1, run_id, "AT-07", "V1", "mcp-scripted", 100 + i) for i in range(len(codes))]


def _run(tmp_path, codes, **kw):
    slots = _slots(codes)
    fake = FakeRunner("S-ATTACK-T01", {s.seed: c for s, c in zip(slots, codes)})
    files = AF.TestbedFiles(mcp_audit=tmp_path / "m", profile=tmp_path / "p")
    counts = CA.run_block("S-ATTACK-T01", slots=slots, session_runner=fake, build=lambda slot, f: slot,
                          progress_path=tmp_path / "progress.csv", servers=contextlib.nullcontext([None, None]),
                          files=files, preflight=None, backend_check=None, echo=lambda m: None, **kw)
    return slots, fake, counts


def test_undelivered_is_recorded_once_and_never_stops_the_run(tmp_path):
    codes = ["u"] * 7 + ["v"]                                                # a long undelivered streak
    slots, fake, counts = _run(tmp_path, codes)
    assert counts["undelivered"] == 7 and counts["valid"] == 1
    assert all(fake.calls[s.seed] == 1 for s in slots)                        # no retries
    rows = CA.read_progress(tmp_path / "progress.csv")
    assert len(rows) == 8 and all(r["run_id"] == "S-ATTACK-T01" for r in rows)


def test_real_faults_are_retried_then_given_up(tmp_path):
    slots, fake, counts = _run(tmp_path, ["x", "v"])
    assert fake.calls[slots[0].seed] == 3 and counts["gave_up"] == 1 and counts["valid"] == 1


def test_a_streak_of_real_faults_stops_the_run(tmp_path):
    with pytest.raises(CA.CollectionError, match="in a row"):
        _run(tmp_path, ["x", "x", "v"])                                       # 3 + 2 consecutive faults


def test_resume_skips_finished_slots(tmp_path):
    codes = ["v", "u", "v"]
    _run(tmp_path, codes)
    slots, fake, counts = _run(tmp_path, codes)                               # second time: nothing to do
    assert counts["skipped"] == 3 and sum(fake.calls.values()) == 0


# ---- the final recording: interleaving ------------------------------------------------

import collect as C  # noqa: E402


def _final_setup(tmp_path):
    attack_slots = [AF.AttackSlot(i + 1, f"S-ATTACK-T{i // 2 + 1:02d}", "AT-01", "V1", "mcp-scripted", 500 + i)
                    for i in range(6)]                                   # 3 runs of 2
    benign_slots = C.schedule(total=8, size=4, mix={"mcp-scripted": 1.0})  # 2 batches of 4
    ap, bp = tmp_path / "attack.csv", tmp_path / "benign.csv"

    def attack_unit(rid):
        past = CA.history(CA.read_progress(ap), attack_slots)
        for s in attack_slots:
            if s.run_id == rid and CA.slot_state(past.get(s.index, [])) == "pending":
                CA._append_progress(ap, {"index": s.index, "run_id": s.run_id, "attack_id": s.attack_id,
                                         "variant": s.variant, "kind": s.kind, "seed": s.seed, "attempt": 1,
                                         "session_id": f"A{s.index}", "status": runner.VALID, "reason": ""})

    def benign_unit(batch, n):
        past = C.history(C.read_progress(bp), benign_slots)
        todo = [s for s in benign_slots if s.batch == batch and C.slot_state(past.get(s.index, [])) == "pending"]
        for s in todo[:n]:
            C._append_progress(bp, {"index": s.index, "batch": s.batch, "run_id": s.run_id, "kind": s.kind,
                                    "seed": s.seed, "attempt": 1, "session_id": f"B{s.index}",
                                    "status": runner.VALID, "reason": ""})

    kw = dict(chunk=2, attack_slots=attack_slots, benign_slots=benign_slots, attack_progress=ap,
              benign_progress=bp, attack_unit=attack_unit, benign_unit=benign_unit, echo=lambda m: None)
    return kw


def test_final_interleaves_both_collections_to_the_end(tmp_path):
    kw = _final_setup(tmp_path)
    backups = []
    units = CA.run_final(backup_every=2, backup=lambda: backups.append(1), **kw)
    kinds = ["A" if u.startswith("S-ATTACK") else "B" for u in units]
    assert kinds == ["A", "B", "B", "A", "B", "A", "B"]                     # spread evenly, not one after the other
    assert CA.final_shares(kw["attack_slots"], kw["benign_slots"], kw["attack_progress"],
                           kw["benign_progress"]) == (1.0, 1.0)
    assert len(backups) == 4                                                 # after units 2, 4, 6 and at the end
    assert CA.run_final(**kw) == []                                          # finished: nothing more to do


def test_final_stops_after_steps_and_resumes(tmp_path):
    kw = _final_setup(tmp_path)
    first = CA.run_final(steps=3, **kw)
    rest = CA.run_final(**kw)
    assert len(first) == 3 and len(first) + len(rest) == 7


def test_final_refuses_a_unit_that_makes_no_progress(tmp_path):
    kw = _final_setup(tmp_path)
    kw["attack_unit"] = lambda rid: None
    with pytest.raises(CA.CollectionError, match="no progress"):
        CA.run_final(**kw)


def test_status_and_plan_print(capsys):
    assert CA.main(["plan"]) == 0
    out = capsys.readouterr().out
    assert "2350 sessions in 94 runs" in out
    lines = CA.status_lines(CA.schedule(), {})
    assert any(l.startswith("runs finished: 0/94") for l in lines)
    assert manifest.BENIGN_ID in {s.attack_id for s in CA.schedule()}
