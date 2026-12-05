"""Credential evidence classification and occurrence deduplication."""

from __future__ import annotations

import re

from .model import Finding

_ASSIGNMENT = re.compile(r"Possible hardcoded secret: ([\w.-]+)", re.I)
_CONFIG_ASSIGNMENT = re.compile(r"`([\w.-]+)` is hardcoded")
_STRENGTH = {"informational": 0, "needs_review": 1, "fix_first": 2}


def credential_evidence(finding: Finding) -> dict[str, str]:
    if finding.category != "secret":
        return {}
    kind = finding.metadata.get("secret_kind")
    if kind == "public_client_identifier" or finding.metadata.get("public_client"):
        return {"tier": "informational", "reason": "Recognized public client identifier."}
    if kind in ("provider_token", "private_key"):
        return {"tier": "fix_first", "reason": "Value matches a recognized credential format. Current validity is unknown."}
    return {
        "tier": "needs_review",
        "reason": "Credential-like assignment. Credential format and downstream use are unconfirmed.",
    }


def combine_credential_occurrences(findings: list[Finding]) -> list[Finding]:
    """Merge overlapping detectors citing the same key at the same line."""
    output: list[Finding] = []
    indices: dict[tuple[str, int, str], int] = {}
    for finding in findings:
        match = _ASSIGNMENT.fullmatch(finding.title) or _CONFIG_ASSIGNMENT.match(finding.message)
        if finding.category != "secret" or finding.source != "secdiagram" or not finding.evidence or not match:
            output.append(finding)
            continue
        loc = finding.evidence[0]
        key = (loc.path, loc.line, match[1])
        index = indices.get(key)
        if index is None:
            indices[key] = len(output)
            output.append(finding)
            continue
        previous = output[index]
        if _STRENGTH[credential_evidence(finding)["tier"]] > _STRENGTH[credential_evidence(previous)["tier"]]:
            finding.id = previous.id
            output[index] = finding
        output[index].metadata["detector_count"] = int(previous.metadata.get("detector_count", 1)) + 1
    return output
