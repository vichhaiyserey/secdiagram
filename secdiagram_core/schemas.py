"""Published JSON Schemas for every machine-readable secdiagram output.

The schemas are plain ``dict`` objects so the package stays dependency-free and
the ``secdiagram schema`` command can print or write them offline. A small
validator for the JSON-Schema subset used here is included so contract tests
(and downstream tools) can validate artifacts without ``jsonschema``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from . import SCHEMA_VERSION, __version__

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_BASE_ID = "https://secdiagram.com/schemas"


def _object(
    properties: dict[str, Any],
    *,
    required: Iterable[str] = (),
    title: str | None = None,
    additional: bool = True,
) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "$schema": SCHEMA_DIALECT,
        "type": "object",
        "properties": properties,
        "required": sorted(required),
        "additionalProperties": additional,
    }
    if title:
        schema["title"] = title
    return schema


def _loc() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "line": {"type": "integer", "minimum": 0},
            "col": {"type": "integer", "minimum": 0},
        },
        "required": ["path", "line"],
    }


def _finding() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "id": {"type": "string", "minLength": 1},
            "category": {"type": "string", "minLength": 1},
            "severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low", "info"],
            },
            "title": {"type": "string"},
            "message": {"type": "string"},
            "node_id": {"type": ["string", "null"]},
            "cwe": {"type": ["string", "null"]},
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            "evidence": {"type": "array", "items": _loc()},
            "recommendation": {"type": "string"},
            "baseline": {"type": "boolean"},
            "trace": {"type": "array", "items": _loc()},
            "source": {"type": "string"},
            "external_id": {"type": ["string", "null"]},
            "metadata": {"type": "object"},
            "enforcement": {"type": "string"},
            "policy_reason": {"type": "string"},
            "risk_score": {"type": "number"},
            "confidence_score": {"type": "number"},
            "reachability": {"type": "string"},
            "exposure": {"type": "string"},
            "mitigation_status": {"type": "string"},
            "evidence_quality": {"type": "string"},
            "required_actions": {"type": "array", "items": {"type": "string"}},
            "exploitability": {"type": "string"},
            "exploitability_score": {"type": "number"},
            "assessment": {"type": "object"},
            "rule": {"type": "object"},
            "provenance": {"type": "object"},
            "remediation": {"type": "object"},
            "dependency": {"type": "object"},
        },
        "required": ["id", "category", "severity", "title", "message", "confidence", "evidence"],
    }


def _node() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "id": {"type": "string", "minLength": 1},
            "kind": {"type": "string"},
            "name": {"type": "string"},
            "qualname": {"type": "string"},
            "path": {"type": ["string", "null"]},
            "line": {"type": ["integer", "null"]},
            "feature": {"type": ["string", "null"]},
            "doc": {"type": ["string", "null"]},
            "attrs": {"type": "object"},
        },
        "required": ["id", "kind", "name", "qualname"],
    }


def _edge() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "src": {"type": "string", "minLength": 1},
            "dst": {"type": "string", "minLength": 1},
            "kind": {"type": "string"},
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            "resolution": {"type": "string"},
            "evidence": {"type": "array", "items": _loc()},
            "attrs": {"type": "object"},
        },
        "required": ["src", "dst", "kind", "confidence", "resolution", "evidence"],
    }


def graph_schema() -> dict[str, Any]:
    return _object(
        {
            "schema_version": {"type": "integer", "minimum": 1},
            "schema_features": {"type": "array", "items": {"type": "string"}},
            "meta": {"type": "object"},
            "features": {"type": "array", "items": {"type": "object"}},
            "nodes": {"type": "array", "items": _node()},
            "edges": {"type": "array", "items": _edge()},
            "findings": {"type": "array", "items": _finding()},
        },
        required=["schema_version", "meta", "features", "nodes", "edges", "findings"],
        title="secdiagram graph.json",
    )


def sarif_schema() -> dict[str, Any]:
    return _object(
        {
            "$schema": {"type": "string"},
            "version": {"const": "2.1.0"},
            "runs": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "properties": {
                        "tool": {
                            "type": "object",
                            "properties": {"driver": {"type": "object"}},
                            "required": ["driver"],
                        },
                        "results": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["tool"],
                },
            },
        },
        required=["version", "runs"],
        title="secdiagram security.sarif (OASIS SARIF 2.1.0)",
    )


def threat_model_schema() -> dict[str, Any]:
    return _object(
        {
            "kind": {"type": "string"},
            "schema_version": {"type": "integer", "minimum": 1},
            "tool": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "version": {"type": "string"},
                },
                "required": ["name", "version"],
            },
            "repository": {"type": "object"},
            "analysis": {"type": "object"},
            "application": {"type": "object"},
            "unrepresented_findings": {"type": "array", "items": {"type": "string"}},
            "coverage": {"type": "array", "items": {"type": "object"}},
            "threats": {"type": "array", "items": {"type": "object"}},
            "limitations": {"type": "array", "items": {"type": "string"}},
        },
        required=[
            "kind",
            "schema_version",
            "tool",
            "repository",
            "analysis",
            "coverage",
            "threats",
            "limitations",
        ],
        title="secdiagram threat-model.json",
    )


def audit_schema() -> dict[str, Any]:
    return _object(
        {
            "repository": {"type": "string"},
            "policy": {"type": "object"},
            "policy_source": {"type": "string"},
            "pass": {"type": "boolean"},
            "dependency_violations": {"type": "array", "items": {"type": "object"}},
            "evidence": {"type": "object"},
            "evidence_required": {"type": "boolean"},
            "techniques": {"type": "array", "items": {"type": "object"}},
            "dependency_reports": {"type": "array", "items": {"type": "object"}},
            "dependency_findings": {"type": "array", "items": _finding()},
            "violations": {"type": "array", "items": {"type": "object"}},
        },
        required=["repository", "policy", "policy_source", "pass", "techniques", "violations"],
        title="secdiagram audit.json",
    )


def workspace_schema() -> dict[str, Any]:
    return _object(
        {
            "name": {"type": "string"},
            "root": {"type": "string"},
            "repos": {"type": "array", "items": {"type": "object"}},
            "inter_repo_edges": {"type": "array", "items": {"type": "object"}},
            "config_path": {"type": ["string", "null"]},
        },
        required=["name", "root", "repos", "inter_repo_edges"],
        title="secdiagram workspace.json",
    )


def vex_schema() -> dict[str, Any]:
    return _object(
        {
            "$schema": {"type": "string"},
            "bomFormat": {"const": "CycloneDX"},
            "specVersion": {"type": "string"},
            "serialNumber": {"type": "string"},
            "version": {"type": "integer", "minimum": 1},
            "metadata": {"type": "object"},
            "vulnerabilities": {"type": "array", "items": {"type": "object"}},
        },
        required=["bomFormat", "specVersion", "version", "metadata", "vulnerabilities"],
        title="secdiagram vex.json (CycloneDX 1.6 VEX)",
    )


def _evidence_record() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "model": {"type": "string"},
            "id": {"type": "string", "minLength": 1},
            "title": {"type": "string"},
            "message": {"type": "string"},
            "type": {"type": "string", "enum": ["sast", "sca", "dast", "iac", "secret", "runtime"]},
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
            "evidence_state": {
                "type": "string",
                "enum": [
                    "unverified",
                    "static_corroborated",
                    "runtime_observed",
                    "advisory_corroborated",
                    "accepted",
                    "fixed",
                    "retest_required",
                ],
            },
            "vulnerability": {"type": "object"},
            "component": {"type": ["object", "null"]},
            "location": {"type": ["object", "null"]},
            "endpoint": {"type": ["string", "null"]},
            "sink": {"type": ["object", "null"]},
            "environment": {"type": "string"},
            "sources": {"type": "array", "items": {"type": "string"}},
            "finding_ids": {"type": "array", "items": {"type": "string"}},
            "dedupe_keys": {"type": "array", "items": {"type": "string"}},
            "evidence": {"type": "array", "items": _loc()},
            "trace": {"type": "array", "items": _loc()},
            "evidence_links": {"type": "array", "items": {"type": "string"}},
            "risk": {"type": "object"},
            "owner": {"type": "string"},
            "due_date": {"type": "string"},
            "ticket": {"type": ["object", "null"]},
            "fix": {"type": ["object", "null"]},
            "verification": {"type": ["object", "null"]},
            "acceptance": {"type": ["object", "null"]},
            "remediation": {"type": "object"},
            "provenance": {"type": "object"},
            "metadata": {"type": "object"},
            "lifecycle": {"type": "object"},
        },
        "required": [
            "model",
            "id",
            "title",
            "type",
            "severity",
            "evidence_state",
            "sources",
            "evidence",
            "risk",
            "owner",
            "lifecycle",
        ],
    }


def evidence_snapshot_schema() -> dict[str, Any]:
    return _object(
        {
            "kind": {"const": "secdiagram-evidence-snapshot"},
            "schema_version": {"type": "integer", "minimum": 1},
            "model": {"type": "string"},
            "snapshot_id": {"type": "string", "minLength": 1},
            "repository": {"type": "object"},
            "environment": {"type": "string"},
            "reports": {"type": "array", "items": {"type": "object"}},
            "canonical_sha256": {"type": "string", "minLength": 64},
            "finding_count": {"type": "integer", "minimum": 0},
            "findings": {"type": "array", "items": _evidence_record()},
            "meta": {"type": "object"},
        },
        required=[
            "kind",
            "schema_version",
            "model",
            "snapshot_id",
            "repository",
            "reports",
            "canonical_sha256",
            "finding_count",
            "findings",
        ],
        title="secdiagram evidence-snapshot.json",
    )


def backlog_schema() -> dict[str, Any]:
    return _object(
        {
            "kind": {"const": "secdiagram-remediation-backlog"},
            "schema_version": {"type": "integer", "minimum": 1},
            "model": {"type": "string"},
            "canonical_model": {"type": "string"},
            "as_of": {"type": "string"},
            "snapshot_id": {"type": "string"},
            "repository": {"type": "object"},
            "environment": {"type": "string"},
            "summary": {"type": "object"},
            "items": {"type": "array", "items": _evidence_record()},
        },
        required=[
            "kind",
            "schema_version",
            "model",
            "as_of",
            "repository",
            "summary",
            "items",
        ],
        title="secdiagram backlog.json",
    )


def cli_envelope_schema() -> dict[str, Any]:
    return _object(
        {
            "schema_version": {"type": "integer", "minimum": 1},
            "status": {"type": "string", "enum": ["ok", "failed"]},
            "exit_code": {"type": "integer"},
            "error": {"type": "string"},
            "stages": {"type": "array", "items": {"type": "string"}},
            "written": {"type": "array", "items": {"type": "string"}},
            "health": {"type": "object"},
            "plan": {"type": "object"},
            "diff": {"type": "object"},
        },
        required=["schema_version", "status", "exit_code"],
        title="secdiagram CLI JSON console envelope",
    )


_SCHEMA_BUILDERS = {
    "graph": graph_schema,
    "sarif": sarif_schema,
    "threat-model": threat_model_schema,
    "audit": audit_schema,
    "workspace": workspace_schema,
    "vex": vex_schema,
    "evidence-snapshot": evidence_snapshot_schema,
    "backlog": backlog_schema,
    "cli-envelope": cli_envelope_schema,
}

#: Stable public names in deterministic order.
SCHEMA_NAMES: tuple[str, ...] = tuple(sorted(_SCHEMA_BUILDERS))


def schema_names() -> tuple[str, ...]:
    return SCHEMA_NAMES


def build_schema(name: str) -> dict[str, Any]:
    """Return the JSON Schema document for *name* (raises ``KeyError``)."""
    try:
        builder = _SCHEMA_BUILDERS[name]
    except KeyError as exc:
        raise KeyError(f"unknown schema: {name}") from exc
    document = builder()
    document.setdefault("$id", f"{SCHEMA_BASE_ID}/{name}.schema.json")
    document.setdefault("x-secdiagram-version", __version__)
    document.setdefault("x-secdiagram-schema-version", SCHEMA_VERSION)
    return document


def schema_filename(name: str) -> str:
    return f"{name}.schema.json"


def render_schema(name: str) -> str:
    return json.dumps(build_schema(name), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def all_schemas() -> dict[str, dict[str, Any]]:
    return {name: build_schema(name) for name in SCHEMA_NAMES}


def validate_instance(instance: Any, schema: Mapping[str, Any], path: str = "$") -> list[str]:
    """Validate *instance* against the JSON-Schema subset used by this module.

    Returns a sorted list of human-readable errors (empty when valid). The
    supported keywords are ``type``, ``required``, ``properties``,
    ``additionalProperties``, ``items``, ``minItems``, ``enum``, ``const``,
    ``minimum``, ``maximum``, and ``minLength``. Unsupported keywords are
    ignored, matching the permissive posture of a documentation schema.
    """
    errors: list[str] = []
    _validate(instance, schema, path, errors)
    return sorted(errors)


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, Mapping)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def _validate(value: Any, schema: Mapping[str, Any], path: str, errors: list[str]) -> None:
    if not isinstance(schema, Mapping):
        return
    expected = schema.get("type")
    if expected is not None:
        allowed = [expected] if isinstance(expected, str) else list(expected)
        if not any(_matches_type(value, item) for item in allowed):
            errors.append(f"{path}: expected {'|'.join(allowed)}, got {type(value).__name__}")
            return
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in {schema['enum']!r}")
    if isinstance(value, str) and "minLength" in schema and len(value) < int(schema["minLength"]):
        errors.append(f"{path}: string shorter than {schema['minLength']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: {value} below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: {value} above maximum {schema['maximum']}")
    if isinstance(value, Mapping):
        required = schema.get("required", [])
        for key in required:
            if key not in value:
                errors.append(f"{path}: missing required property {key!r}")
        properties = schema.get("properties", {})
        for key, child in value.items():
            child_path = f"{path}.{key}"
            if key in properties:
                _validate(child, properties[key], child_path, errors)
            elif schema.get("additionalProperties") is False:
                errors.append(f"{child_path}: unexpected property")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < int(schema["minItems"]):
            errors.append(f"{path}: fewer than {schema['minItems']} items")
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for index, item in enumerate(value):
                _validate(item, item_schema, f"{path}[{index}]", errors)


__all__ = [
    "SCHEMA_DIALECT",
    "SCHEMA_BASE_ID",
    "SCHEMA_NAMES",
    "all_schemas",
    "build_schema",
    "render_schema",
    "schema_filename",
    "schema_names",
    "validate_instance",
]
