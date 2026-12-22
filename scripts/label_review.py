"""Manual label check for the software dataset (proposal E7: "manually verify a label sample";
dataset quality: Cohen's kappa).

Step 1 - make the review sheet (done once, seeded, stratified):
    python scripts/label_review.py sample
  -> dataset/processed/label_review/review_sheet_A.csv and review_sheet_B.csv (identical, no labels)
     100 plaintext sessions: 30 normal + 10 per attack (AT-01..AT-07), mixed successes and failures.

Step 2 - two people fill in their own sheet independently, without looking at the labels or at each
other's sheet. Sessions have neutral IDs (R001..R100) so the file name does not give the answer away.
For each one they open captures/<review_id>.pcapng (Wireshark: Follow > HTTP Stream) and write:
    reviewer_attack_id   AT-00 (normal) or AT-01 .. AT-07
    reviewer_outcome     Success, Failed, or N/A for normal sessions

Step 3 - score:
    python scripts/label_review.py score --a <sheet A> --b <sheet B>
  -> dataset/processed/label_review/report.md: Cohen's kappa between the reviewers, and each
     reviewer's agreement with the automatic labels (which come from the servers' audit logs).

Kappa is never estimated or filled in by a program; it is computed only from two human sheets.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

import pandas as pd

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
from validate_hardware_labels import kappa  # noqa: E402  (shared Cohen's kappa implementation)

RELEASE = REPO / "dataset" / "processed" / "release" / "agentnet-software-v1"
FEATURES = REPO / "dataset" / "processed" / "final_features.csv"
OUT = REPO / "dataset" / "processed" / "label_review"
PCAPS = REPO / "traffic" / "pcaps"
SEED = 42
PER_ATTACK, BENIGN = 10, 30
FILL = ["reviewer_attack_id", "reviewer_outcome", "reviewer_notes"]


def sample() -> Path:
    s = pd.read_csv(RELEASE / "sessions.csv")
    if "method_sequence" not in s.columns:
        s = s.merge(pd.read_csv(FEATURES, usecols=["session_id", "method_sequence"]), on="session_id", how="left")
    parts = [s[s.label == "Benign"].sample(BENIGN, random_state=SEED)]
    for a in sorted(s.loc[s.label == "Attack", "attack_id"].unique()):
        g = s[(s.label == "Attack") & (s.attack_id == a)]
        ok, bad = g[g.outcome == "Success"], g[g.outcome == "Failed"]
        k = min(len(ok), PER_ATTACK // 2) if len(ok) else 0
        parts += [ok.sample(k, random_state=SEED), bad.sample(PER_ATTACK - k, random_state=SEED)]
    picked = pd.concat(parts).sample(frac=1, random_state=SEED).reset_index(drop=True)   # shuffled
    # Session IDs and capture names reveal the attack (e.g. MCP-S-AT03-...), so reviewers get neutral
    # review IDs and renamed copies of the captures; the mapping is kept in the answer key only.
    picked["review_id"] = [f"R{i:03d}" for i in range(1, len(picked) + 1)]
    caps = OUT / "captures"
    caps.mkdir(parents=True, exist_ok=True)
    for rid, cf in zip(picked["review_id"], picked["capture_file"]):
        shutil.copyfile(PCAPS / cf, caps / f"{rid}.pcapng")
    sheet = picked[["review_id", "protocol", "method_sequence"]].copy()
    sheet.insert(1, "capture", sheet["review_id"] + ".pcapng")
    for c in FILL:
        sheet[c] = ""
    OUT.mkdir(parents=True, exist_ok=True)
    for who in ("A", "B"):
        sheet.to_csv(OUT / f"review_sheet_{who}.csv", index=False)
    picked[["review_id", "session_id", "label", "attack_id", "outcome"]].to_csv(OUT / "answer_key_do_not_open.csv", index=False)
    print(f"{len(sheet)} sessions -> {OUT.relative_to(REPO)}/review_sheet_A.csv and _B.csv")
    return OUT


def _norm(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["cls"] = df["reviewer_attack_id"].fillna("").astype(str).str.strip().str.upper().replace({"BENIGN": "AT-00"})
    df["out"] = df["reviewer_outcome"].fillna("").astype(str).str.strip().str.capitalize().replace({"N/a": "N/A"})
    df.loc[(df["cls"] == "AT-00") & (df["out"] == ""), "out"] = "N/A"     # normal session: no outcome
    return df.set_index("review_id")


def score(a: Path, b: Path) -> Path:
    A, B = _norm(pd.read_csv(a, keep_default_na=False)), _norm(pd.read_csv(b, keep_default_na=False))
    key = pd.read_csv(OUT / "answer_key_do_not_open.csv").set_index("review_id")
    key["cls"] = key["attack_id"].where(key["label"] == "Attack", "AT-00")
    key["out"] = key["outcome"].where(key["label"] == "Attack", "N/A")
    common = [s for s in A.index if s in B.index and A.at[s, "cls"] and B.at[s, "cls"]]
    if not common:
        raise SystemExit("no session was filled in by both reviewers")
    rows = []
    for what in ("cls", "out"):
        rows.append((f"Reviewer A vs B ({'attack class' if what == 'cls' else 'success/failure'})",
                     kappa([A.at[s, what] for s in common], [B.at[s, what] for s in common])))
        for name, R in (("A", A), ("B", B)):
            rows.append((f"Reviewer {name} vs automatic labels ({'attack class' if what == 'cls' else 'success/failure'})",
                         kappa([R.at[s, what] for s in common], [key.at[s, what] for s in common])))
    L = ["# Manual label check (software dataset)", "",
         f"{len(common)} sessions filled in by both reviewers. Automatic labels come from the servers' audit logs.", "",
         "| Comparison | Cohen's kappa |", "|---|---|"] + [f"| {n} | {k:.3f} |" for n, k in rows]
    (OUT / "report.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    return OUT / "report.md"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sample")
    sc = sub.add_parser("score")
    sc.add_argument("--a", type=Path, required=True)
    sc.add_argument("--b", type=Path, required=True)
    args = ap.parse_args(argv)
    if args.cmd == "sample":
        sample()
    else:
        score(args.a, args.b)
    return 0


if __name__ == "__main__":
    sys.exit(main())
