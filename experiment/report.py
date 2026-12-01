#!/usr/bin/env python3
"""Turn a run file into the Markdown tables shown in docs/results.md.

    python -m experiment.report results/run-2026-12-01-1300.json
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ARM_ORDER = ["raw", "local", "cloud", "split", "hybrid"]
SECOND_MODEL_ARMS = ["cloud", "split", "hybrid"]


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    records = report["records"]
    arms = [a for a in ARM_ORDER if any(r["arm"] == a for r in records)]
    cases = report["cases"]
    reps = report["repetitions"]

    by = defaultdict(list)
    for record in records:
        by[(record["case"], record["arm"])].append(record)

    worker_models = ", ".join(report["worker"]["models_used"]) or report["worker"]["model_requested"]
    print(f"Run of {report['date']}. Worker: {worker_models}, through {report['worker']['client']}. "
          f"Second model: Gemini, through Antigravity CLI {report['transformer']['client']}. "
          f"{reps} worker calls per case and arm; the second model is called once per case and arm.\n")

    print(f"### Correct answers after restoring (out of {reps})\n")
    print("| Case | " + " | ".join(arms) + " |")
    print("|---|" + "---|" * len(arms))
    totals = defaultdict(int)
    for case in cases:
        row = []
        for arm in arms:
            hits = sum(r["correct"] for r in by[(case["name"], arm)])
            totals[arm] += hits
            row.append(str(hits))
        mark = " *(derived values)*" if case["derived"] else ""
        print(f"| {case['title']}{mark} | " + " | ".join(row) + " |")
    count = len(cases) * reps
    print("| **Total** | " + " | ".join(f"**{totals[a]}/{count}**" for a in arms) + " |")

    total = {kind: sum(len(c["canaries"][kind]) for c in cases) for kind in ("identity", "structure")}

    def seen(arm: str, field: str, kind: str) -> int:
        return sum(len(by[(c["name"], arm)][0][field][kind]) for c in cases if by[(c["name"], arm)])

    print("\n### Who saw what\n")
    print(f"Counted over all cases: {total['identity']} identity values (names, domains, account ids, people, "
          f"public addresses) and {total['structure']} structure values (private addresses and ranges).\n")
    print("| Arm | Worker saw: identity | Worker saw: structure | Second model saw: identity | Second model saw: structure |")
    print("|---|---|---|---|---|")
    for arm in arms:
        second = [f"{seen(arm, 'exposed_to_transformer', k)}/{total[k]}" if arm in SECOND_MODEL_ARMS else "not used"
                  for k in ("identity", "structure")]
        print(f"| {arm} | {seen(arm, 'leaked_to_worker', 'identity')}/{total['identity']} | "
              f"{seen(arm, 'leaked_to_worker', 'structure')}/{total['structure']} | {second[0]} | {second[1]} |")

    print("\n### Identity values that got through, by name\n")
    for arm in arms:
        if arm == "raw":
            continue
        for field, party in (("leaked_to_worker", "worker"), ("exposed_to_transformer", "second model")):
            if party == "second model" and arm not in SECOND_MODEL_ARMS:
                continue
            values = sorted({(c["name"], v) for c in cases if by[(c["name"], arm)]
                             for v in by[(c["name"], arm)][0][field]["identity"]})
            listing = "; ".join(f"{v} ({case})" for case, v in values) or "none"
            print(f"- **{arm}**, {party}: {listing}")

    print("\n### Did the second model keep the structure of the ranges?\n")
    print("Checked on the mapping it returned: same prefix length for every range, and the same "
          "contains/overlaps relation for every pair of ranges.\n")
    print("| Case | " + " | ".join(a for a in ("cloud", "split") if a in arms) + " |")
    print("|---|" + "---|" * len([a for a in ("cloud", "split") if a in arms]))
    words = {True: "kept", False: "**broken**", None: "no ranges"}
    preps = {(p["case"], p["arm"]): p for p in report["preparations"]}
    for case in cases:
        cells = [words[preps[(case["name"], a)].get("structure_preserved")] if (case["name"], a) in preps else "-"
                 for a in ("cloud", "split") if a in arms]
        print(f"| {case['title']} | " + " | ".join(cells) + " |")

    print("\n### Notes from the preparation step\n")
    for prep in report["preparations"]:
        for note in prep.get("notes", []):
            print(f"- {prep['case']} / {prep['arm']}: {note}")

    costs = [r["worker_info"]["cost_usd"] for r in records if r.get("worker_info") and r["worker_info"].get("cost_usd")]
    errors = [r for r in records if r.get("error")]
    print(f"\nWorker calls: {len(records)}, errors: {len(errors)}, cost as reported by the client: {sum(costs):.2f} USD.")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
