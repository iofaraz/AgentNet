"""Held-out "unseen LLM" recording (proposal E1: 3+ local LLMs; E5: test on unseen LLMs).

The final dataset was recorded with one model (llama3.1 8B). This records a smaller, separate test set
with another model, using the SAME session plans (same attack, variant, kind and seed as slots of the
final schedule), so the only thing that changes is the model behind the AI agent and the A2A assistant.

Only LLM-driven session kinds (mcp-llm, a2a) are used, because scripted sessions do not involve a model.
Per model: 4 sessions per attack variant (7 attacks x 4 variants = 112) plus 56 normal sessions, in runs
of 24 named S-LLM-<TAG>-NN. Nothing in the frozen releases changes; new rows are only appended to the
shared manifest/capture log under the new run ids, as for every other run.

On the lab PC: install the model first (ollama pull <model>). Then, on this laptop, with the tunnel open:
    $env:AGENTNET_OLLAMA_URL = "http://127.0.0.1:<port>"
    python scripts/collect_llm_heldout.py run --model qwen2.5:7b --tag QWEN        # resumable
    python scripts/collect_llm_heldout.py run --model mistral:7b --tag MISTRAL
    python scripts/collect_llm_heldout.py evaluate                                  # after both
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "features"))

PER_VARIANT, BENIGN, RUN_SIZE, SEED = 4, 56, 24, 42
LABELS = REPO / "dataset" / "labels"
OUT = REPO / "experiments" / "llm_heldout"


def plan(tag: str):
    import attack_framework as AF
    import collect as C
    rng = random.Random(SEED)
    llm = [s for s in AF.schedule() if s.kind in C.LLM_KINDS]
    by_group = defaultdict(list)
    for s in llm:
        by_group[(s.attack_id, s.variant)].append(s)
    picked = []
    for (attack, variant), group in sorted(by_group.items()):
        if attack == "AT-00":
            continue
        # spread over the kinds this variant uses, then fill
        kinds = sorted({s.kind for s in group})
        chosen = [rng.choice([s for s in group if s.kind == k]) for k in kinds][:PER_VARIANT]
        rest = [s for s in group if s not in chosen]
        chosen += rng.sample(rest, PER_VARIANT - len(chosen))
        picked += chosen
    picked += rng.sample(by_group[("AT-00", "N/A")], BENIGN) if ("AT-00", "N/A") in by_group else \
        rng.sample([s for s in llm if s.is_benign], BENIGN)
    rng.shuffle(picked)
    slots = []
    for i, s in enumerate(picked, start=1):
        run = f"S-LLM-{tag}-{(i - 1) // RUN_SIZE + 1:02d}"
        slots.append(AF.AttackSlot(index=i, run_id=run, attack_id=s.attack_id, variant=s.variant,
                                   kind=s.kind, seed=s.seed))
    return slots


def run(model: str, tag: str) -> int:
    if not tag.isalnum() or not tag.isupper():
        raise SystemExit("--tag must be upper-case letters/digits, e.g. QWEN")
    os.environ["AGENTNET_OLLAMA_MODEL"] = model          # before the agent module is imported
    import collect_attacks as CA
    import agent
    assert agent.DEFAULT_MODEL == model, "model switch did not take effect"
    slots = plan(tag)
    progress = LABELS / f"llm_heldout_{tag.lower()}.csv"
    (LABELS / f"llm_heldout_{tag.lower()}_model.json").write_text(
        json.dumps({"tag": tag, "model": model, "sessions_planned": len(slots)}, indent=2) + "\n", encoding="utf-8")
    print(f"model {model}: {len(slots)} planned sessions in {len({s.run_id for s in slots})} runs")
    total = Counter()
    for rid in dict.fromkeys(s.run_id for s in slots):
        total += CA.run_block(rid, slots=slots, progress_path=progress)
    print(dict(total))
    return 0


def evaluate() -> int:
    import joblib
    import pandas as pd
    import extract
    tags = sorted(p.stem.split("_")[2].upper() for p in LABELS.glob("llm_heldout_*_model.json"))
    if not tags:
        raise SystemExit("no held-out LLM recording found")
    models = {n: joblib.load(REPO / "experiments" / "models" / f"{n}.joblib")
              for n in ("rf_network", "xgb_network", "rf_structural", "xgb_structural")}
    lab = json.loads((REPO / "experiments" / "models" / "models.json").read_text(encoding="utf-8"))
    res = {"reference_model": "llama3.1:latest (training data)", "per_llm": {}}
    for tag in tags:
        meta = json.loads((LABELS / f"llm_heldout_{tag.lower()}_model.json").read_text(encoding="utf-8"))
        df = pd.DataFrame(list(extract.rows(run_prefixes=(f"S-LLM-{tag}-",))))
        if df.empty:
            continue
        df["y"] = (df["label"] == "Attack").astype(int)
        att = df[df.y == 1]
        entry = {"model": meta["model"], "sessions": int(len(df)), "attack": int(df.y.sum()),
                 "attack_success_rate": {a: float((g["outcome"] == "Success").mean())
                                         for a, g in att.groupby("attack_id")},
                 "detectors": {}}
        from sklearn.metrics import f1_score
        for n, art in models.items():
            score = art["model"].predict_proba(df[art["features"]].fillna(0))[:, 1]
            pred = (score > 0.5).astype(int)
            entry["detectors"][n] = {"f1": float(f1_score(df.y, pred, zero_division=0)),
                                     "recall": float(pred[df.y == 1].mean()) if df.y.any() else None,
                                     "fpr": float(pred[df.y == 0].mean()) if (df.y == 0).any() else None,
                                     "f1_on_llama_test": lab[n]["test_scores"]["f1"]}
        res["per_llm"][tag] = entry
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    L = ["# Unseen-LLM test (proposal E1/E5)", "",
         "Detectors trained on the llama3.1 dataset, applied without retraining to sessions recorded with other models "
         "(same session plans and seeds).", ""]
    for tag, e in res["per_llm"].items():
        L += [f"## {e['model']} ({e['sessions']} sessions, {e['attack']} attacks)", "",
              "| Detector | F1 | Recall | False alarms | F1 on the llama3.1 test runs |", "|---|---|---|---|---|"]
        for n, d in e["detectors"].items():
            L.append(f"| {n} | {d['f1']:.3f} | {d['recall']:.0%} | {d['fpr']:.0%} | {d['f1_on_llama_test']:.3f} |")
        L += ["", "Attack success rate with this model: " +
              ", ".join(f"{a} {v:.0%}" for a, v in sorted(e["attack_success_rate"].items())), ""]
    (OUT / "report.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--model", required=True)
    r.add_argument("--tag", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--tag", default="TEST")
    sub.add_parser("evaluate")
    a = ap.parse_args(argv)
    if a.cmd == "run":
        return run(a.model, a.tag)
    if a.cmd == "plan":
        slots = plan(a.tag)
        print(len(slots), Counter((s.attack_id, s.kind) for s in slots).most_common())
        print(Counter(s.run_id for s in slots))
        return 0
    return evaluate()


if __name__ == "__main__":
    sys.exit(main())
