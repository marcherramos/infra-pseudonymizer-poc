"""Thin adapters around the two models used in the experiment.

Both are called through their command-line clients, in an empty temporary
directory, with no tools and no project context, so that the only thing the
model receives is the prompt built by the experiment.

* worker       Claude, through `claude -p` (Claude Code in headless mode)
* transformer  Gemini, through `agy -p` (Antigravity CLI)

Any other model can be plugged in by passing a different callable to
`experiment.run`. A callable takes `(system, prompt)` and returns
`(text, info)`.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile


class ModelError(RuntimeError):
    pass


def _run(cmd: list[str], timeout: int) -> str:
    with tempfile.TemporaryDirectory(prefix="pseudo-poc-") as workdir:
        result = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True, encoding="utf-8", timeout=timeout)
    if result.returncode != 0 and not result.stdout.strip():
        raise ModelError(f"{cmd[0]} exited {result.returncode}: {result.stderr.strip()[:300]}")
    return result.stdout


def claude_worker(model: str = "sonnet", timeout: int = 180):
    executable = shutil.which("claude")
    if not executable:
        raise ModelError("the `claude` command is not installed")

    def call(system: str, prompt: str) -> tuple[str, dict]:
        out = _run([executable, "-p", prompt, "--model", model, "--safe-mode", "--tools", "",
                    "--system-prompt", system, "--max-turns", "1", "--output-format", "json"], timeout)
        try:
            data = json.loads(out)
        except ValueError as exc:
            raise ModelError(f"claude returned no JSON: {out[:200]}") from exc
        if data.get("is_error"):
            raise ModelError(str(data.get("result"))[:300])
        info = {"model": ", ".join(sorted((data.get("modelUsage") or {}).keys())),
                "cost_usd": data.get("total_cost_usd"), "seconds": round(data.get("duration_ms", 0) / 1000, 1)}
        return data.get("result", ""), info

    return call


def gemini_transformer(timeout: int = 300):
    executable = shutil.which("agy")
    if not executable:
        raise ModelError("the `agy` command (Antigravity CLI) is not installed")

    def call(system: str, prompt: str) -> tuple[str, dict]:
        out = _run([executable, "-p", f"{system}\n\n{prompt}", "--mode", "plan", "--sandbox",
                    "--disable-slash-commands", "--print-timeout", f"{timeout}s", "--output-format", "json"],
                   timeout + 30)
        try:
            data = json.loads(out)
        except ValueError as exc:
            raise ModelError(f"agy returned no JSON: {out[:200]}") from exc
        if data.get("status") != "SUCCESS":
            raise ModelError(str(data)[:300])
        usage = data.get("usage") or {}
        info = {"seconds": round(data.get("duration_seconds", 0), 1),
                "input_tokens": usage.get("input_tokens"), "output_tokens": usage.get("output_tokens")}
        return data.get("response", ""), info

    return call


def first_json(text: str) -> object:
    """The first JSON object found in a model's reply, or None."""
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char == "{":
            try:
                value, _ = decoder.raw_decode(text[index:])
                return value
            except ValueError:
                continue
    return None
