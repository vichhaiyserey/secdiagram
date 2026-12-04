"""Remediation-ready backlog export for Jira, GitLab, and GitHub.

The export is offline and deterministic: it produces import payloads and a
human-readable trace, never calls a tracker API. Each item carries the canonical
evidence, risk decision, owner, due date, evidence links, remediation commands,
fix commit, and verification result so a P0 can be traced end to end.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import date
from typing import Any

from .evidence_model import (
    CANONICAL_MODEL,
    group_findings,
)
from .model import Graph

BACKLOG_MODEL = "remediation-backlog/v1"
BACKLOG_SCHEMA_VERSION = 1
PRIORITY_DUE_DAYS = {"P0": 3, "P1": 7, "P2": 30, "P3": 90}
JIRA_PRIORITY = {"P0": "Highest", "P1": "High", "P2": "Medium", "P3": "Low"}
_PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _priority(item: Mapping[str, Any]) -> str:
    return str(_mapping(item.get("risk")).get("priority") or "P3")


def _labels(item: Mapping[str, Any]) -> list[str]:
    labels = {
        "secdiagram",
        str(item.get("type") or "finding"),
        _priority(item).lower(),
        str(item.get("evidence_state") or "unverified"),
    }
    if item.get("sink"):
        labels.add("has-sink")
    if item.get("fix"):
        labels.add("fix-available")
    if _mapping(item.get("verification")).get("result"):
        labels.add("retested")
    return sorted(labels)


def _description(item: Mapping[str, Any]) -> str:
    risk = _mapping(item.get("risk"))
    lifecycle = _mapping(item.get("lifecycle"))
    vulnerability = _mapping(item.get("vulnerability"))
    component = _mapping(item.get("component"))
    location = _mapping(item.get("location"))
    remediation = _mapping(item.get("remediation"))
    lines = [
        f"Finding: {item.get('title') or item.get('id')}",
        f"Priority: {_priority(item)} (risk score {risk.get('score', 0)})",
        f"Type: {item.get('type')} | Evidence: {item.get('evidence_state')}",
        f"Lifecycle: {lifecycle.get('current', 'discovered')}",
        f"Sources: {', '.join(item.get('sources') or []) or 'unknown'}",
    ]
    if vulnerability.get("id") or vulnerability.get("cwe"):
        lines.append(
            "Vulnerability: "
            + ", ".join(
                str(value) for value in (vulnerability.get("id"), vulnerability.get("cwe")) if value
            )
        )
    if component.get("name"):
        version = f" {component.get('version')}" if component.get("version") else ""
        lines.append(f"Component: {component['name']}{version}")
    if location.get("path"):
        line = location.get("line") or 0
        lines.append(f"Location: {location['path']}:{line}" if line else f"Location: {location['path']}")
    if item.get("endpoint"):
        lines.append(f"Endpoint: {item['endpoint']}")
    if item.get("sink"):
        sink = item["sink"]
        lines.append(f"Sink: {sink.get('path')}:{sink.get('line', 0)}")
    lines.append(
        "Risk decision: "
        f"{risk.get('decision', 'investigate')} "
        f"(reachability={risk.get('reachability') or 'unknown'}, "
        f"exposure={risk.get('exposure') or 'unknown'}, "
        f"exploitability={risk.get('exploitability') or 'unknown'})"
    )
    if remediation.get("summary"):
        lines.append(f"Remediation: {remediation['summary']}")
    for action in remediation.get("actions") or []:
        lines.append(f"- {action}")
    for command in remediation.get("commands") or []:
        lines.append(f"$ {command}")
    links = item.get("evidence_links") or []
    if links:
        lines.append("Evidence links:")
        lines.extend(f"- {link}" for link in links)
    ticket = _mapping(item.get("ticket"))
    if ticket:
        lines.append(
            "Ticket: "
            + " ".join(str(value) for value in (ticket.get("id"), ticket.get("url")) if value)
        )
    fix = _mapping(item.get("fix"))
    if fix:
        lines.append(
            "Fix: "
            + " ".join(str(value) for value in (fix.get("commit"), fix.get("reference")) if value)
        )
    verification = _mapping(item.get("verification"))
    if verification.get("command"):
        lines.append(
            f"Verification: {verification['command']} -> "
            f"{verification.get('result') or 'pending'}"
        )
    acceptance = _mapping(item.get("acceptance"))
    if acceptance:
        lines.append(
            "Accepted risk: "
            + str(acceptance.get("reason") or "")
            + (f" (expires {acceptance['expires_at']})" if acceptance.get("expires_at") else "")
        )
    return "\n".join(lines)


def build_backlog(
    graph: Graph,
    *,
    as_of: date,
    owner: str = "unassigned",
    link_base: str | None = None,
    lifecycle: Mapping[str, Any] | None = None,
    environment: str = "",
    reproduce: str | None = None,
    snapshot_id: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic remediation backlog from a scanned graph."""
    items = group_findings(
        graph,
        environment=environment,
        lifecycle=lifecycle,
        owner=owner,
        as_of=as_of,
        link_base=link_base,
        reproduce=reproduce,
    )
    items.sort(
        key=lambda item: (
            _PRIORITY_ORDER.get(_priority(item), 4),
            -float((item.get("risk") or {}).get("score", 0.0)),
            str(item.get("due_date") or ""),
            str(item.get("title") or ""),
            str(item.get("id") or ""),
        )
    )
    by_priority: dict[str, int] = {priority: 0 for priority in PRIORITY_DUE_DAYS}
    by_state: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for item in items:
        by_priority[_priority(item)] = by_priority.get(_priority(item), 0) + 1
        state = str(item.get("evidence_state") or "unverified")
        by_state[state] = by_state.get(state, 0) + 1
        finding_type = str(item.get("type") or "sast")
        by_type[finding_type] = by_type.get(finding_type, 0) + 1
    meta = graph.meta
    return {
        "kind": "secdiagram-remediation-backlog",
        "schema_version": BACKLOG_SCHEMA_VERSION,
        "model": BACKLOG_MODEL,
        "canonical_model": CANONICAL_MODEL,
        "as_of": as_of.isoformat(),
        "snapshot_id": snapshot_id or "",
        "repository": {
            "name": str(meta.get("name") or ""),
            "commit": str(meta.get("commit") or ""),
            "branch": str(meta.get("branch") or ""),
            "dirty": bool(meta.get("dirty")),
            "config_hash": str(meta.get("config_hash") or ""),
        },
        "environment": environment,
        "summary": {
            "total": len(items),
            "by_priority": dict(sorted(by_priority.items())),
            "by_evidence_state": dict(sorted(by_state.items())),
            "by_type": dict(sorted(by_type.items())),
        },
        "items": items,
    }


def render_backlog_json(backlog: Mapping[str, Any]) -> str:
    return json.dumps(backlog, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def render_backlog_markdown(backlog: Mapping[str, Any]) -> str:
    repository = _mapping(backlog.get("repository"))
    summary = _mapping(backlog.get("summary"))
    lines = [
        "# Remediation backlog",
        "",
        f"- Repository: {repository.get('name') or 'repository'}",
        f"- Commit: {repository.get('commit') or 'unknown'}",
        f"- As of: {backlog.get('as_of') or 'unspecified'}",
        f"- Snapshot: {backlog.get('snapshot_id') or 'not recorded'}",
        f"- Total items: {summary.get('total', 0)}",
        "",
        "| Priority | Evidence | Type | Title | Owner | Due | Lifecycle |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in backlog.get("items") or []:
        lifecycle = _mapping(item.get("lifecycle"))
        title = str(item.get("title") or "").replace("|", "\\|")
        lines.append(
            "| {priority} | {state} | {type} | {title} | {owner} | {due} | {life} |".format(
                priority=_priority(item),
                state=item.get("evidence_state") or "",
                type=item.get("type") or "",
                title=title,
                owner=item.get("owner") or "unassigned",
                due=item.get("due_date") or "",
                life=lifecycle.get("current") or "discovered",
            )
        )
    for item in backlog.get("items") or []:
        lines.extend(["", f"## {_priority(item)} — {item.get('title') or item.get('id')}", ""])
        lines.extend(_description(item).splitlines())
    return "\n".join(lines).rstrip() + "\n"


def _jira_issue(item: Mapping[str, Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "summary": str(item.get("title") or item.get("id") or "secdiagram finding"),
        "description": _description(item),
        "issuetype": {"name": "Bug" if _priority(item) in {"P0", "P1"} else "Task"},
        "priority": {"name": JIRA_PRIORITY.get(_priority(item), "Medium")},
        "labels": _labels(item),
    }
    if item.get("due_date"):
        fields["duedate"] = item["due_date"]
    if item.get("owner") and item.get("owner") != "unassigned":
        fields["assignee"] = {"name": item["owner"]}
    return {"fields": fields}


def render_jira_issues(backlog: Mapping[str, Any]) -> str:
    issues = [_jira_issue(item) for item in backlog.get("items") or []]
    return json.dumps({"issues": issues}, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def render_gitlab_issues(backlog: Mapping[str, Any]) -> str:
    issues: list[dict[str, Any]] = []
    for item in backlog.get("items") or []:
        issue: dict[str, Any] = {
            "title": str(item.get("title") or item.get("id") or "secdiagram finding"),
            "description": _description(item),
            "labels": ", ".join(_labels(item)),
        }
        if item.get("due_date"):
            issue["due_date"] = item["due_date"]
        if item.get("owner") and item.get("owner") != "unassigned":
            issue["assignee"] = item["owner"]
        issues.append(issue)
    return json.dumps({"issues": issues}, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def render_github_issues(backlog: Mapping[str, Any]) -> str:
    issues: list[dict[str, Any]] = []
    for item in backlog.get("items") or []:
        issue: dict[str, Any] = {
            "title": str(item.get("title") or item.get("id") or "secdiagram finding"),
            "body": _description(item),
            "labels": _labels(item),
        }
        if item.get("due_date"):
            issue["due_date"] = item["due_date"]
        if item.get("owner") and item.get("owner") != "unassigned":
            issue["assignee"] = item["owner"]
        issues.append(issue)
    return json.dumps({"issues": issues}, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


__all__ = [
    "BACKLOG_MODEL",
    "BACKLOG_SCHEMA_VERSION",
    "PRIORITY_DUE_DAYS",
    "build_backlog",
    "render_backlog_json",
    "render_backlog_markdown",
    "render_github_issues",
    "render_gitlab_issues",
    "render_jira_issues",
]
