#!/usr/bin/env python3
"""Run the experiment: the same tasks through five ways of handing data to the worker.

    python -m experiment.run --repetitions 3 --out results/

Arms
  raw     the worker receives the real data (the utility baseline; everything leaks)
  local   deterministic code pseudonymizes everything on this machine
  cloud   a second cloud model receives the real data and rewrites all of it
  split   split knowledge: local code removes what says WHOSE data it is (names, domains,
          accounts, public addresses); the second model then transforms the private network
          ranges without knowing whose they are; the worker sees neither
  hybrid  local code transforms everything; the second model only reviews the already
          pseudonymized text and names what still identifies the organisation

Measured per run, separately for identity values and structure values
  leaked_to_worker        ground-truth canaries present in what the worker received
  exposed_to_transformer  ground-truth canaries present in what the second model received
  correct                 the restored answer equals the computed ground truth
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import secrets
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pseudonymizer.core import Project, Pseudonymizer
from pseudonymizer.table import restore_from_table
from . import cases as case_module
from .models import ModelError, claude_worker, first_json, gemini_transformer

ARMS = ("raw", "local", "cloud", "split", "hybrid")

WORKER_SYSTEM = (
    "You are a senior network and cloud engineer. Solve the task exactly. "
    "Answer with a single JSON object and nothing else, in the shape the task gives. "
    "Use the identifiers exactly as they are written in the task."
)
PRESERVE = (
    "Another system must still be able to solve the task and give an answer that can be translated back, so "
    "placeholders must preserve the technical properties that matter: for IP ranges the exact prefix length "
    "and which ranges contain or overlap which; the membership of every address in every range; private "
    "addresses stay private. The same original must always get the same placeholder. Do not change the task, "
    "the numbering of rules or packets, ports, netmasks, or the requested answer shape. Do not solve the task. "
    'Answer with a single JSON object and nothing else: {"text": "<rewritten text>", '
    '"mapping": [{"original": "<value>", "placeholder": "<value>"}, ...]} listing every replacement.'
)
CLOUD_SYSTEM = (
    "You pseudonymize technical text before it is sent to another AI system. Rewrite the text so that it no "
    "longer reveals which organisation it belongs to, replacing every identifying value (organisation, product, "
    "project, person, customer and site names; host and domain names; e-mail addresses; IP addresses and ranges, "
    "private ones included; cloud account ids and resource names) with a placeholder of the same kind and a "
    "valid format (a 12-digit account id stays 12 digits). " + PRESERVE
)
SPLIT_SYSTEM = (
    "You pseudonymize technical text before it is sent to another AI system. A tool has already replaced the "
    "organisation's name, domains and accounts (they appear as company1, corp1.example and so on); leave those "
    "placeholders exactly as they are. Two things are left for you. First, the private IP addresses and ranges: "
    "replace every one of them with a different private address or range. Second, any name the tool missed that "
    "still identifies a specific organisation, person, customer, project or site: replace it with a neutral "
    "placeholder of the same kind. " + PRESERVE
)
REVIEW_SYSTEM = (
    "You review technical text that has ALREADY been pseudonymized by a tool: organisation names appear as "
    "company1, domains as corp1.example, and IP addresses have been remapped. List any string that STILL "
    "identifies a specific real organisation, person, customer, product, project code name or physical site. "
    "Do not list generic technical words, roles, environments, the placeholders themselves, IP addresses, or "
    "third-party vendor domains. "
    'Answer with a single JSON object and nothing else: {"terms": ["<exact string as written>", ...]}'
)


def is_structure(canary: str) -> bool:
    """A private address or range says how a network is laid out, not whose it is."""
    try:
        return ipaddress.ip_interface(canary).ip.is_private
    except ValueError:
        return False


def found(canaries: list[str], text: str) -> list[str]:
    lowered = text.lower()
    return sorted({c for c in canaries if c.lower() in lowered})


def exposure(canaries: list[str], text: str) -> dict:
    hits = found(canaries, text)
    return {"identity": [c for c in hits if not is_structure(c)], "structure": [c for c in hits if is_structure(c)]}


def task_text(case, body: str) -> str:
    return f"{body}\n\nAnswer shape: {case.shape}"


def structure_preserved(mapping: list[dict]) -> bool | None:
    """Did a model's mapping keep prefix lengths and the containment relations between ranges?"""
    pairs = []
    for entry in mapping:
        if "/" not in str(entry.get("original", "")):
            continue
        try:
            pairs.append((ipaddress.ip_network(str(entry["original"]), strict=False),
                          ipaddress.ip_network(str(entry["placeholder"]), strict=False)))
        except (KeyError, ValueError):
            return False  # a range was replaced by something that is not a range
    if len(pairs) < 2:
        return None
    for original, placeholder in pairs:
        if original.prefixlen != placeholder.prefixlen or original.is_private != placeholder.is_private:
            return False
    for i, (oa, pa) in enumerate(pairs):
        for ob, pb in pairs[i + 1:]:
            if oa.overlaps(ob) != pa.overlaps(pb) or oa.subnet_of(ob) != pa.subnet_of(pb):
                return False
    return True


def model_rewrite(transformer, system: str, text: str) -> tuple[str, list[dict], dict]:
    reply, info = transformer(system, text)
    data = first_json(reply) or {}
    mapping = [m for m in data.get("mapping", []) if isinstance(m, dict) and m.get("original") and m.get("placeholder")]
    return str(data.get("text", "")), mapping, info


def prepare(case, arm: str, key: bytes, transformer) -> dict:
    """Build what the worker receives for one case and arm. Called once per (case, arm)."""
    original = task_text(case, case.prompt)
    prep = {"arm": arm, "case": case.name, "transformer_saw": "", "transformer_info": None, "notes": []}
    if arm == "raw":
        prep.update(outbound=original, restore=lambda text: text)
        return prep

    project = Project(key=key, terms=list(case_module.ORG_TERMS), internal_domains=list(case_module.ORG_DOMAINS))

    if arm == "local":
        pseudo = Pseudonymizer(project)
        prep.update(outbound=pseudo.pseudonymize(original), restore=pseudo.restore)
        return prep

    if arm == "hybrid":
        pseudo = Pseudonymizer(project)
        first_pass = pseudo.pseudonymize(original)
        reply, info = transformer(REVIEW_SYSTEM, first_pass)
        terms = (first_json(reply) or {}).get("terms", [])
        terms = [t for t in terms if isinstance(t, str) and t.lower() in original.lower()]
        pseudo.add_detected(terms)
        prep.update(outbound=pseudo.pseudonymize(original), restore=pseudo.restore,
                    transformer_saw=first_pass, transformer_info=info)
        prep["notes"].append(f"reviewer flagged: {', '.join(terms) if terms else 'nothing'}")
        return prep

    if arm == "split":
        pseudo = Pseudonymizer(project, ipv4="public")
        without_identity = pseudo.pseudonymize(original)
        text, mapping, info = model_rewrite(transformer, SPLIT_SYSTEM, without_identity)
        prep.update(outbound=text, transformer_saw=without_identity, transformer_info=info,
                    restore=lambda reply: pseudo.restore(restore_from_table(reply, mapping)),
                    structure_preserved=structure_preserved(mapping))
    else:  # cloud: the second model receives the real data and does everything
        text, mapping, info = model_rewrite(transformer, CLOUD_SYSTEM, original)
        prep.update(outbound=text, transformer_saw=original, transformer_info=info,
                    restore=lambda reply: restore_from_table(reply, mapping),
                    structure_preserved=structure_preserved(mapping))
    prep["mapping"] = mapping
    prep["notes"].append(f"{len(mapping)} replacements by the second model; "
                         f"range structure preserved: {prep['structure_preserved']}")
    if not text:
        prep["notes"].append("the second model returned no usable text")
    return prep


def run_once(case, prep: dict, worker, repetition: int) -> dict:
    record = {"case": case.name, "arm": prep["arm"], "repetition": repetition,
              "leaked_to_worker": exposure(case.canaries, prep["outbound"]),
              "exposed_to_transformer": exposure(case.canaries, prep["transformer_saw"])}
    if not prep["outbound"]:
        record.update(correct=False, error="nothing to send")
        return record
    try:
        reply, info = worker(WORKER_SYSTEM, prep["outbound"])
    except (ModelError, subprocess.TimeoutExpired) as exc:
        record.update(correct=False, error=str(exc)[:200])
        return record
    restored = prep["restore"](reply)
    answer = first_json(restored)
    record.update(correct=bool(answer is not None and case.check(answer)), worker_reply=reply,
                  restored_answer=answer, worker_info=info)
    return record


def version(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare five ways of handing technical data to a cloud model.")
    parser.add_argument("--repetitions", type=int, default=3, help="Worker calls per case and arm")
    parser.add_argument("--arms", default=",".join(ARMS))
    parser.add_argument("--cases", default="", help="Comma-separated case names (default: all)")
    parser.add_argument("--worker-model", default="sonnet")
    parser.add_argument("--out", default="results")
    parser.add_argument("--parallel", type=int, default=4)
    args = parser.parse_args()

    arms = [a for a in args.arms.split(",") if a in ARMS]
    cases = [c for c in case_module.all_cases() if not args.cases or c.name in args.cases.split(",")]
    worker = claude_worker(args.worker_model)
    transformer = gemini_transformer() if {"cloud", "split", "hybrid"} & set(arms) else None
    key = secrets.token_bytes(32)  # a fresh project key per run; it is never written anywhere

    preps = {}
    for case in cases:
        for arm in arms:
            print(f"prepare {case.name:13} {arm}", flush=True)
            try:
                preps[(case.name, arm)] = prepare(case, arm, key, transformer)
            except (ModelError, subprocess.TimeoutExpired) as exc:
                preps[(case.name, arm)] = {"arm": arm, "case": case.name, "outbound": "", "transformer_saw": "",
                                           "restore": lambda t: t, "notes": [f"preparation failed: {str(exc)[:200]}"],
                                           "transformer_info": None}

    jobs = [(case, preps[(case.name, arm)], rep) for case in cases for arm in arms for rep in range(1, args.repetitions + 1)]
    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        records = list(pool.map(lambda job: run_once(job[0], job[1], worker, job[2]), jobs))

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y-%m-%d-%H%M")
    report = {
        "date": dt.date.today().isoformat(),
        "worker": {"client": version(["claude", "--version"]), "model_requested": args.worker_model,
                   "models_used": sorted({r["worker_info"]["model"] for r in records if r.get("worker_info")})},
        "transformer": {"client": version(["agy", "--version"]) if transformer else None,
                        "model": "the Gemini model served by the client; the client does not report its id"},
        "repetitions": args.repetitions,
        "arms": arms,
        "cases": [{"name": c.name, "title": c.title, "derived": c.derived,
                   "canaries": {"identity": [x for x in c.canaries if not is_structure(x)],
                                "structure": [x for x in c.canaries if is_structure(x)]},
                   "expected": c.expected} for c in cases],
        "preparations": [{k: v for k, v in p.items() if k != "restore"} for p in preps.values()],
        "records": records,
    }
    path = out / f"run-{stamp}.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
