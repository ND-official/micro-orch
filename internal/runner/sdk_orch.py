"""Micro-Orch Zero-Install Built-in Python Helper SDK (`import orch`)."""

import json
import os
import sys

_EVT_PREFIX = "::ORCH_EVT::"


def _emit(payload: dict) -> None:
    try:
        sys.stdout.write(_EVT_PREFIX + json.dumps(payload, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    except Exception:
        pass


def progress(pct: int, msg: str = "") -> None:
    """Report live execution progress (0-100) and optional status message."""
    p = max(0, min(100, int(pct)))
    _emit({"t": "progress", "p": p, "m": str(msg)[:256]})


def summary(markdown_text: str) -> None:
    """Write a GitHub Actions-style Markdown summary to ORCH_SUMMARY_FILE."""
    path = os.environ.get("ORCH_SUMMARY_FILE", "")
    if not path:
        return
    with open(path, "w", encoding="utf-8") as f:
        f.write(str(markdown_text))


def notify(message: str) -> None:
    """Send a rate-limited mid-run alert via configured notification channels."""
    _emit({"t": "notify", "m": str(message)[:512]})


def save_output(filepath: str) -> None:
    """Register a generated file inside workspace storage/outputs/."""
    _emit({"t": "output", "f": str(filepath)})


def input(name: str, default=None):
    """Read an interactive run input from ORCH_INPUT_<NAME>."""
    key = "ORCH_INPUT_" + str(name).strip().upper()
    val = os.environ.get(key)
    return default if val is None else val
