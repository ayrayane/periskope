"""What changed between two analyses: checks gained, lost, and other changes of status or observed value."""
from __future__ import annotations

from typing import Any


def diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """before/after are runs' results ({check: {status, message}}). Only the checks both analyses know: one that a newer catalogue
    adds or drops says nothing about the project (the screen tells when the catalogues differ)."""
    out: dict[str, list[dict[str, Any]]] = {"gained": [], "lost": [], "changed": []}
    for check in sorted(set(before) & set(after)):
        a, b = before[check], after[check]
        if a["status"] == b["status"] and a["message"] == b["message"]:
            continue
        row = {"check": check, "before": a["status"], "after": b["status"], "before_message": a["message"], "after_message": b["message"]}
        if b["status"] == "pass" and a["status"] != "pass":
            out["gained"].append(row)
        elif a["status"] == "pass" and b["status"] != "pass":
            out["lost"].append(row)
        else:
            out["changed"].append(row)
    return out
