"""High-Level Architecture and multi-language system diagram generation (inspired by secdiagram.com).

Extracts and synthesizes polyglot systems (.NET, Node.js, Python, Infrastructure)
into a crisp C4-style tier diagram showing how clients, API gateways, core services,
data persistence, external integrations, and container platforms interconnect.
"""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cargo_manifest import cargo_inventory
from .model import SEVERITY_RANK, Graph, Node, stable_id

MODERN_HIGHLEVEL_INIT = """%%{init: {
  'theme': 'base',
  'themeVariables': {
    'primaryColor': '#f8fafc',
    'primaryTextColor': '#0f172a',
    'primaryBorderColor': '#94a3b8',
    'lineColor': '#475569',
    'secondaryColor': '#f1f5f9',
    'tertiaryColor': '#e2e8f0',
    'fontFamily': 'ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif',
    'fontSize': '12px'
  }
}}%%"""

CLASS_DEFS_HIGHLEVEL = """
  classDef ingress fill:#f0fdf4,stroke:#16a34a,stroke-width:2px,color:#14532d;
  classDef gateway fill:#eff6ff,stroke:#2563eb,stroke-width:2px,color:#1e40af;
  classDef service fill:#faf5ff,stroke:#9333ea,stroke-width:2px,color:#581c87;
  classDef data fill:#fffbeb,stroke:#d97706,stroke-width:2px,color:#78350f;
  classDef external fill:#f8fafc,stroke:#475569,stroke-width:2px,color:#0f172a;
  classDef platform fill:#f0f9ff,stroke:#0284c7,stroke-width:2px,color:#075985;
  classDef critical fill:#fef2f2,stroke:#dc2626,stroke-width:2.5px,color:#991b1b;
  classDef high fill:#fff7ed,stroke:#ea580c,stroke-width:2px,color:#9a3412;
  classDef medium fill:#fefce8,stroke:#ca8a04,stroke-width:2px,color:#713f12;
"""


@dataclass
class Subsystem:
    id: str
    name: str
    tier: str  # "ingress", "gateway", "services", "data", "external", "platform"
    kind: str  # "client", "api", "service", "database", "cache", "queue", "worker", "external", "platform"
    technology: str
    description: str = ""
    details: list[str] = field(default_factory=list)
    path: str | None = None
    findings_count: int = 0
    max_severity: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class SubsystemConnection:
    src: str
    dst: str
    label: str
    style: str = "solid"  # "thick" (==>), "solid" (-->), "dotted" (-.->)


@dataclass
class HighLevelArchitecture:
    subsystems: list[Subsystem] = field(default_factory=list)
    connections: list[SubsystemConnection] = field(default_factory=list)
    languages: set[str] = field(default_factory=set)
    frameworks: set[str] = field(default_factory=set)


def _clean_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]", "_", raw).strip("_")
    return cleaned or "subsystem"


def _escape(text: str) -> str:
    cleaned = " ".join(str(text).split())
    cleaned = (
        cleaned.replace('"', "'")
        .replace("|", "/")
        .replace("<", "")
        .replace(">", "")
        .replace("`", "")
        .replace("#", "")
        .replace(";", ",")
        .replace("{", "(")
        .replace("}", ")")
        .replace("[", "(")
        .replace("]", ")")
    )
    if len(cleaned) > 80:
        cleaned = cleaned[:77] + "..."
    return cleaned or "unnamed"


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Lightweight stdlib parser for common compose/yaml configs without external dependencies."""
    result: dict[str, Any] = {}
    current_key = None
    sub_key = None

    for line in text.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("#"):
            continue

        indent = len(line) - len(line.lstrip(" "))
        if indent == 0 and ":" in trimmed:
            key = trimmed.split(":", 1)[0].strip()
            current_key = key
            result[current_key] = {}
            sub_key = None
        elif indent in (2, 4) and current_key and ":" in trimmed:
            parts = trimmed.split(":", 1)
            sub_key = parts[0].strip()
            val = parts[1].strip()
            if not isinstance(result[current_key], dict):
                result[current_key] = {}
            result[current_key][sub_key] = val or {}
        elif indent >= 4 and current_key and sub_key:
            if isinstance(result[current_key], dict) and isinstance(result[current_key].get(sub_key), dict):
                if ":" in trimmed:
                    p = trimmed.split(":", 1)
                    prop_k = p[0].strip("- ").strip()
                    prop_v = p[1].strip()
                    result[current_key][sub_key][prop_k] = prop_v
                elif trimmed.startswith("- "):
                    item = trimmed[2:].strip().strip('"\'')
                    if not isinstance(result[current_key][sub_key], list):
                        result[current_key][sub_key] = []
                    result[current_key][sub_key].append(item)
    return result


def _safe_read(root: Path, target: Path, max_size: int = 5 * 1024 * 1024) -> str | None:
    try:
        resolved = target.resolve()
        if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
            return None
        if resolved.stat().st_size > max_size:
            return None
        return resolved.read_text(encoding="utf-8", errors="replace")
    except (ValueError, OSError):
        return None


def _scan_compose_and_docker(root: Path) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []


    compose_files = [
        root / "docker-compose.yml",
        root / "docker-compose.yaml",
        root / "compose.yml",
        root / "compose.yaml",
    ]
    compose_path = next((f for f in compose_files if f.is_file()), None)

    services_dict: dict[str, Any] = {}
    if compose_path:
        content = _safe_read(root, compose_path)
        if content:
            try:
                parsed = _parse_simple_yaml(content)
                services_dict = parsed.get("services", {})
            except Exception:
                pass

    has_dockerfile = (root / "Dockerfile").is_file()
    if has_dockerfile or compose_path:
        subsystems.append(
            Subsystem(
                id="platform_docker",
                name="Docker Platform",
                tier="platform",
                kind="platform",
                technology="Docker / Compose",
                description="Containerized execution runtime",
                path=str(compose_path.relative_to(root)) if compose_path else "Dockerfile",
            )
        )

    for svc_name, svc_info in services_dict.items():
        if not isinstance(svc_info, dict):
            continue
        image = str(svc_info.get("image", "")).lower()
        ports = svc_info.get("ports", [])
        port_str = f"Port {ports[0]}" if isinstance(ports, list) and ports else ""

        # Identify database / storage services from image names
        if "postgres" in image or "postgres" in svc_name.lower():
            sub_id = _clean_id(f"db_{svc_name}")
            subsystems.append(
                Subsystem(
                    id=sub_id,
                    name=f"PostgreSQL ({svc_name})",
                    tier="data",
                    kind="database",
                    technology=f"PostgreSQL {port_str}".strip(),
                    description="Relational database store",
                )
            )
        elif "mysql" in image or "mariadb" in image or "mysql" in svc_name.lower():
            sub_id = _clean_id(f"db_{svc_name}")
            subsystems.append(
                Subsystem(
                    id=sub_id,
                    name=f"MySQL ({svc_name})",
                    tier="data",
                    kind="database",
                    technology=f"MySQL {port_str}".strip(),
                    description="Relational database store",
                )
            )
        elif "redis" in image or "redis" in svc_name.lower():
            sub_id = _clean_id(f"cache_{svc_name}")
            subsystems.append(
                Subsystem(
                    id=sub_id,
                    name=f"Redis ({svc_name})",
                    tier="data",
                    kind="cache",
                    technology=f"Redis In-Memory Cache {port_str}".strip(),
                    description="Caching and key-value store",
                )
            )
        elif "mongo" in image or "mongo" in svc_name.lower():
            sub_id = _clean_id(f"db_{svc_name}")
            subsystems.append(
                Subsystem(
                    id=sub_id,
                    name=f"MongoDB ({svc_name})",
                    tier="data",
                    kind="database",
                    technology=f"MongoDB NoSQL {port_str}".strip(),
                    description="Document database store",
                )
            )
        elif "rabbit" in image or "kafka" in image or "queue" in svc_name.lower():
            sub_id = _clean_id(f"queue_{svc_name}")
            tech = "RabbitMQ" if "rabbit" in image or "rabbit" in svc_name.lower() else "Kafka"
            subsystems.append(
                Subsystem(
                    id=sub_id,
                    name=f"{tech} ({svc_name})",
                    tier="data",
                    kind="queue",
                    technology=f"{tech} Message Broker {port_str}".strip(),
                    description="Message queue and event bus",
                )
            )

    return subsystems, connections


def _find_or_create_subsystem(
    subsystems: list[Subsystem],
    sub_id: str,
    name: str,
    tier: str,
    kind: str,
    technology: str,
    description: str = "",
) -> Subsystem:
    for s in subsystems:
        if s.id == sub_id:
            return s
        if s.tier == tier and s.kind == kind and (name.lower() in s.name.lower() or s.name.lower() in name.lower()):
            return s
    created = Subsystem(
        id=sub_id,
        name=name,
        tier=tier,
        kind=kind,
        technology=technology,
        description=description,
    )
    subsystems.append(created)
    return created


def _scan_dotnet(
    root: Path,
    existing_subsystems: list[Subsystem],
) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []

    proj_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames if d not in {".git", ".secdiagram", "bin", "obj", "node_modules", ".vs"}
        ]
        for f in filenames:
            if f.endswith((".csproj", ".fsproj")):
                proj_files.append(Path(dirpath) / f)

    if not proj_files:
        return subsystems, connections

    proj_map: dict[str, str] = {}
    proj_data: dict[str, dict[str, Any]] = {}

    for proj in sorted(proj_files):
        stem = proj.stem
        sub_id = _clean_id(f"dotnet_{stem}")
        proj_map[stem.lower()] = sub_id

        packages: list[str] = []
        references: list[str] = []
        is_web = False

        try:
            tree = ET.parse(proj)
            xml_root = tree.getroot()
            sdk = xml_root.get("Sdk", "")
            if "Microsoft.NET.Sdk.Web" in sdk:
                is_web = True

            for pkg in xml_root.findall(".//PackageReference"):
                inc = pkg.get("Include") or ""
                if inc:
                    packages.append(inc)

            for pref in xml_root.findall(".//ProjectReference"):
                inc = pref.get("Include") or ""
                if inc:
                    # MSBuild paths use backslashes; normalise so POSIX stems resolve too.
                    target_name = Path(inc.replace("\\", "/")).stem
                    references.append(target_name)
        except (ET.ParseError, OSError):
            continue

        endpoint_count = 0
        dbcontext_count = 0
        mediatr_count = 0
        class_count = 0

        for dp, dns, fns in os.walk(proj.parent):
            dns[:] = [d for d in dns if d not in {"bin", "obj", ".vs"}]
            for fn in fns:
                if fn.endswith((".cs", ".fs")):
                    code = _safe_read(root, Path(dp) / fn)
                    if code is None:
                        continue
                    if "ControllerBase" in code or "[ApiController]" in code or "Controller" in fn:
                        endpoint_count += len(re.findall(r"\[Http(Get|Post|Put|Delete|Patch)", code)) or 1
                    if "app.Map" in code:
                        endpoint_count += len(re.findall(r"app\.Map(Get|Post|Put|Delete)", code))
                    if ": DbContext" in code or ": IdentityDbContext" in code:
                        dbcontext_count += 1
                    if "IRequestHandler<" in code or "INotificationHandler<" in code:
                        mediatr_count += 1
                    class_count += len(re.findall(r"\bclass\s+[A-Za-z0-9_]+", code))

        proj_data[stem] = {
            "sub_id": sub_id,
            "path": str(proj.relative_to(root)),
            "packages": packages,
            "references": references,
            "is_web": is_web,
            "endpoint_count": endpoint_count,
            "dbcontext_count": dbcontext_count,
            "mediatr_count": mediatr_count,
            "class_count": class_count,
        }

    for stem, data in proj_data.items():
        sub_id = data["sub_id"]
        packages = data["packages"]
        name_lower = stem.lower()

        tier = "services"
        kind = "service"
        tech = ".NET"

        if data["is_web"] or "api" in name_lower or "web" in name_lower or "gateway" in name_lower:
            tier = "gateway"
            kind = "api"
            tech = "ASP.NET Core Web API"
        elif "domain" in name_lower or "core" in name_lower:
            tier = "services"
            kind = "service"
            tech = ".NET Domain Layer"
        elif "infra" in name_lower or "data" in name_lower or "persistence" in name_lower:
            tier = "services"
            kind = "service"
            tech = ".NET Infrastructure"

        details = []
        if data["endpoint_count"] > 0:
            details.append(f"{data['endpoint_count']} Endpoints")
        if data["mediatr_count"] > 0:
            details.append(f"{data['mediatr_count']} CQRS Handlers")
        if data["dbcontext_count"] > 0:
            details.append(f"{data['dbcontext_count']} DbContexts")
        if data["class_count"] > 0:
            details.append(f"{data['class_count']} Classes")

        # Persistence detection
        db_sub = None
        if any("SqlServer" in p or "SqlClient" in p for p in packages):
            tech += " • EF Core (SQL Server)"
            db_sub = _find_or_create_subsystem(
                existing_subsystems, "db_sqlserver", "SQL Server Database", "data", "database", "SQL Server / EF Core"
            )
        elif any("Npgsql" in p or "PostgreSQL" in p for p in packages):
            tech += " • EF Core (Postgres)"
            db_sub = _find_or_create_subsystem(
                existing_subsystems, "db_postgres", "PostgreSQL Database", "data", "database", "PostgreSQL (Port 5432)"
            )
        elif any("Sqlite" in p for p in packages):
            tech += " • EF Core (SQLite)"
            db_sub = _find_or_create_subsystem(
                existing_subsystems, "db_sqlite", "SQLite Database", "data", "database", "SQLite Embedded"
            )

        if any("MediatR" in p for p in packages):
            tech += " • MediatR"
        if any("MassTransit" in p for p in packages):
            tech += " • MassTransit"

        subsystems.append(
            Subsystem(
                id=sub_id,
                name=stem,
                tier=tier,
                kind=kind,
                technology=tech,
                details=details,
                path=data["path"],
            )
        )

        if db_sub:
            connections.append(SubsystemConnection(src=sub_id, dst=db_sub.id, label="Queries / EF Core", style="solid"))

        # Wire <ProjectReference> dependencies
        for ref in data["references"]:
            target_id = proj_map.get(ref.lower())
            if target_id and target_id != sub_id:
                connections.append(
                    SubsystemConnection(
                        src=sub_id,
                        dst=target_id,
                        label="Depends On",
                        style="solid",
                    )
                )

        # Wire Redis / Cache
        if any("StackExchange.Redis" in p or "Redis" in p for p in packages):
            redis_sub = _find_or_create_subsystem(
                existing_subsystems, "cache_redis", "Redis Cache", "data", "cache", "Redis / StackExchange.Redis"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=redis_sub.id, label="Caches / Reads", style="dotted"))

        # Wire Message Broker
        if any("MassTransit" in p or "RabbitMQ" in p for p in packages):
            rabbit_sub = _find_or_create_subsystem(
                existing_subsystems, "queue_rabbitmq", "RabbitMQ Broker", "data", "queue", "RabbitMQ / MassTransit"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=rabbit_sub.id, label="Pub/Sub Events", style="dotted"))

        # Wire Stripe
        if any("Stripe" in p for p in packages):
            stripe_sub = _find_or_create_subsystem(
                existing_subsystems, "ext_stripe_payments", "Stripe Payments", "external", "external", "Stripe.net SDK"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=stripe_sub.id, label="Charges API", style="dotted"))

        # Wire SendGrid
        if any("SendGrid" in p for p in packages):
            sendgrid_sub = _find_or_create_subsystem(
                existing_subsystems, "ext_sendgrid_email", "SendGrid Email", "external", "external", "SendGrid SDK"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=sendgrid_sub.id, label="Send Emails", style="dotted"))

    return subsystems, connections


def _scan_nodejs(
    root: Path,
    existing_subsystems: list[Subsystem],
) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []

    pkg_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", ".secdiagram", "node_modules", "dist", ".next"}]
        for f in filenames:
            if f == "package.json":
                pkg_files.append(Path(dirpath) / f)

    if not pkg_files:
        return subsystems, connections

    for pkg_path in sorted(pkg_files):
        pkg_text = _safe_read(root, pkg_path)
        if pkg_text is None:
            continue
        try:
            content = json.loads(pkg_text)
        except (json.JSONDecodeError, ValueError):
            continue

        raw_name = content.get("name") or pkg_path.parent.name or "node_app"
        name = raw_name.split("/")[-1]
        sub_id = _clean_id(f"node_{name}")

        deps = content.get("dependencies", {})
        dev_deps = content.get("devDependencies", {})
        all_deps = {**dev_deps, **deps}

        tech_list = []
        tier = "services"
        kind = "service"

        if "next" in all_deps:
            tier = "ingress"
            kind = "api"
            tech_list.append("Next.js Fullstack")
        elif "@nestjs/core" in all_deps:
            tier = "gateway"
            kind = "api"
            tech_list.append("NestJS API")
        elif "express" in all_deps:
            tier = "gateway"
            kind = "api"
            tech_list.append("Express.js API")
        elif "fastify" in all_deps:
            tier = "gateway"
            kind = "api"
            tech_list.append("Fastify API")
        elif "hono" in all_deps:
            tier = "gateway"
            kind = "api"
            tech_list.append("Hono API")
        elif "react" in all_deps or "vue" in all_deps:
            tier = "ingress"
            kind = "client"
            tech_list.append("Frontend Web App")

        has_prisma = "prisma" in all_deps or "@prisma/client" in all_deps
        has_pg = "pg" in all_deps
        has_mongoose = "mongoose" in all_deps
        has_typeorm = "typeorm" in all_deps

        if has_prisma:
            tech_list.append("Prisma ORM")
        if has_typeorm:
            tech_list.append("TypeORM")
        if has_mongoose:
            tech_list.append("Mongoose")

        endpoint_count = 0
        model_count = 0
        for dp, dns, fns in os.walk(pkg_path.parent):
            dns[:] = [d for d in dns if d not in {"node_modules", "dist", ".next"}]
            for fn in fns:
                if fn.endswith((".js", ".ts", ".jsx", ".tsx")):
                    code = _safe_read(root, Path(dp) / fn)
                    if code is not None:
                        endpoint_count += len(
                            re.findall(r"\b(router|app)\.(get|post|put|delete|patch)\s*\(", code)
                        )
                        endpoint_count += len(re.findall(r"@Controller\b", code))
                        model_count += len(re.findall(r"\b(model|Schema|Entity)\b", code))
                elif fn == "schema.prisma":
                    prisma_code = _safe_read(root, Path(dp) / fn)
                    if prisma_code is not None:
                        model_count += len(re.findall(r"\bmodel\s+[A-Za-z0-9_]+\s*\{", prisma_code))

        details = []
        if endpoint_count > 0:
            details.append(f"{endpoint_count} Routes")
        if model_count > 0:
            details.append(f"{model_count} Models")

        subsystems.append(
            Subsystem(
                id=sub_id,
                name=name,
                tier=tier,
                kind=kind,
                technology=" • ".join(tech_list) if tech_list else "Node.js / TypeScript",
                details=details,
                path=str(pkg_path.relative_to(root)),
            )
        )

        if has_prisma or has_pg:
            db_sub = _find_or_create_subsystem(
                existing_subsystems, "db_postgres", "PostgreSQL Database", "data", "database", "PostgreSQL (Port 5432)"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=db_sub.id, label="Queries / Persists", style="solid"))

        if has_mongoose:
            mongo_sub = _find_or_create_subsystem(
                existing_subsystems, "db_mongo", "MongoDB Database", "data", "database", "MongoDB NoSQL"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=mongo_sub.id, label="Persists Documents", style="solid"))

        if "redis" in all_deps or "ioredis" in all_deps or "bullmq" in all_deps:
            redis_sub = _find_or_create_subsystem(
                existing_subsystems, "cache_redis", "Redis Cache & Queue", "data", "cache", "Redis / BullMQ"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=redis_sub.id, label="Cache & Jobs", style="dotted"))

        if "stripe" in all_deps:
            stripe_sub = _find_or_create_subsystem(
                existing_subsystems, "ext_stripe_payments", "Stripe Payments", "external", "external", "Stripe Node SDK"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=stripe_sub.id, label="Payment API", style="dotted"))

        if "openai" in all_deps or "@anthropic-ai/sdk" in all_deps:
            ai_sub = _find_or_create_subsystem(
                existing_subsystems, "ext_ai_provider", "AI LLM Provider", "external", "external", "OpenAI / Anthropic API"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=ai_sub.id, label="Inference API", style="dotted"))

    return subsystems, connections


def _scan_java(
    root: Path,
    existing_subsystems: list[Subsystem],
) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []

    project_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames if d not in {".git", ".secdiagram", "target", "build", ".gradle", "out"}
        ]
        for f in filenames:
            if f == "pom.xml" or f in {"build.gradle", "build.gradle.kts"}:
                project_files.append(Path(dirpath) / f)

    if not project_files:
        return subsystems, connections

    for proj in sorted(project_files, key=lambda path: str(path)):
        name = proj.parent.name
        deps: set[str] = set()
        if proj.name == "pom.xml":
            pom_text = _safe_read(root, proj)
            if pom_text is None:
                continue
            if "<!ENTITY" in pom_text or "<!DOCTYPE" in pom_text:
                if re.search(r"<!ENTITY\s+", pom_text, re.IGNORECASE) or re.search(r"<!DOCTYPE[^>]*\[", pom_text, re.IGNORECASE):
                    continue
            try:
                tree_root = ET.fromstring(pom_text)
            except (ET.ParseError, ValueError):
                continue
            for dep in tree_root.iter():
                if dep.tag.rsplit("}", 1)[-1] != "dependency":
                    continue
                artifact = ""
                for child in dep:
                    if child.tag.rsplit("}", 1)[-1] == "artifactId":
                        artifact = (child.text or "").strip()
                if artifact:
                    deps.add(artifact.lower())
            for child in tree_root:
                if child.tag.rsplit("}", 1)[-1] == "artifactId" and (child.text or "").strip():
                    name = (child.text or "").strip()
                    break
        else:
            text = _safe_read(root, proj)
            if text is None:
                continue
            match = re.search(r'rootProject\.name\s*=\s*["\']([^"\']+)["\']', text)
            if match:
                name = match.group(1)
            deps = {
                dep.lower()
                for dep in re.findall(r"implementation\s*[('\"]\s*([\w.\-]+:[\w.\-]+)", text)
            }

        sub_id = _clean_id(f"java_{name}")
        if any(existing.id == sub_id for existing in subsystems):
            continue
        endpoint_count = 0
        controller_count = 0
        service_count = 0
        entity_count = 0
        class_count = 0

        for dp, dns, fns in os.walk(proj.parent):
            dns[:] = [d for d in dns if d not in {"target", "build", ".gradle", "out"}]
            for fn in fns:
                if not fn.endswith(".java"):
                    continue
                code = _safe_read(root, Path(dp) / fn)
                if code is None:
                    continue
                endpoint_count += len(re.findall(r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b", code))
                controller_count += len(re.findall(r"@(?:Rest)?Controller\b", code))
                service_count += len(re.findall(r"@Service\b", code))
                entity_count += len(re.findall(r"@Entity\b", code))
                class_count += len(re.findall(r"\b(?:class|interface|record|enum)\s+[A-Za-z_$][\w$]*", code))

        is_spring = any("spring-boot" in dep or "spring-web" in dep for dep in deps) or controller_count > 0
        tier = "services"
        kind = "service"
        technology = "Java"

        if is_spring and controller_count > 0:
            tier = "gateway"
            kind = "api"
            technology = "Spring Boot API"
        elif is_spring:
            technology = "Spring Boot Service"

        details: list[str] = []
        if endpoint_count:
            details.append(f"{endpoint_count} Endpoints")
        if controller_count:
            details.append(f"{controller_count} Controllers")
        if service_count:
            details.append(f"{service_count} Services")
        if entity_count:
            details.append(f"{entity_count} Entities")
        if class_count:
            details.append(f"{class_count} Classes")

        subsystems.append(
            Subsystem(
                id=sub_id,
                name=name,
                tier=tier,
                kind=kind,
                technology=technology,
                details=details,
                path=str(proj.parent.relative_to(root)),
            )
        )

        if any("postgres" in dep for dep in deps):
            db_sub = _find_or_create_subsystem(
                existing_subsystems, "db_postgres", "PostgreSQL Database", "data", "database", "PostgreSQL"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=db_sub.id, label="Reads / Writes", style="solid"))
        if any("mysql" in dep or "mariadb" in dep for dep in deps):
            db_sub = _find_or_create_subsystem(
                existing_subsystems, "db_mysql", "MySQL Database", "data", "database", "MySQL / MariaDB"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=db_sub.id, label="Reads / Writes", style="solid"))
        if any("mongodb" in dep for dep in deps):
            mongo_sub = _find_or_create_subsystem(
                existing_subsystems, "db_mongo", "MongoDB Database", "data", "database", "MongoDB NoSQL"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=mongo_sub.id, label="Persists Documents", style="solid"))
        if any("redis" in dep for dep in deps):
            redis_sub = _find_or_create_subsystem(
                existing_subsystems, "cache_redis", "Redis Cache", "data", "cache", "Redis Store"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=redis_sub.id, label="Caches / Reads", style="dotted"))
        if any("kafka" in dep for dep in deps):
            kafka_sub = _find_or_create_subsystem(
                existing_subsystems, "queue_kafka", "Kafka Event Bus", "data", "queue", "Apache Kafka"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=kafka_sub.id, label="Pub/Sub Events", style="dotted"))
        if any("rabbitmq" in dep or "amqp" in dep for dep in deps):
            rabbit_sub = _find_or_create_subsystem(
                existing_subsystems, "queue_rabbitmq", "RabbitMQ Broker", "data", "queue", "RabbitMQ"
            )
            connections.append(SubsystemConnection(src=sub_id, dst=rabbit_sub.id, label="Pub/Sub Events", style="dotted"))

    return subsystems, connections


_POLYGLOT_LANGUAGES = frozenset({"csharp", "dart", "javascript", "typescript", "php", "go", "rust", "swift"})
_NON_PYTHON_SUFFIXES = (
    ".java", ".properties", ".xml", ".gradle", ".kts", ".cs", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".mts", ".cts", ".php", ".go", ".rs", ".dart", ".swift",
)


def _non_python_node(node: Node) -> bool:
    """Java and polyglot nodes have their own high-level scanners."""
    return bool(node.attrs.get("java")) or node.attrs.get("language") in _POLYGLOT_LANGUAGES


def _scan_python_graph(
    root: Path,
    graph: Graph | None,
    existing_subsystems: list[Subsystem],
) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []

    if graph is None or not graph.nodes:
        return subsystems, connections

    nodes = graph.sorted_nodes()
    node_by_id = {n.id: n for n in nodes}

    # Group nodes by feature; ignore test suites for production architecture
    features: dict[str, list[Node]] = {}
    for n in nodes:
        if _non_python_node(n):
            continue
        f = n.feature or "core"
        if f.lower() in {"tests", "test", "testing"}:
            continue
        if f not in features:
            features[f] = []
        features[f].append(n)

    # Compute findings severity per feature
    findings_by_feature: dict[str, list[str]] = {}
    for finding in graph.findings:
        f_name = None
        if finding.node_id and finding.node_id in node_by_id:
            node = node_by_id[finding.node_id]
            if _non_python_node(node):
                continue
            f_name = node.feature
        elif finding.evidence:
            evidence_path = finding.evidence[0].path
            if evidence_path.endswith(_NON_PYTHON_SUFFIXES):
                continue
            f_name = evidence_path.split("/")[0]
        if f_name and f_name.lower() not in {"tests", "test", "testing"}:
            if f_name not in findings_by_feature:
                findings_by_feature[f_name] = []
            findings_by_feature[f_name].append(finding.severity)

    # External dependencies mapping
    ext_nodes = [n for n in nodes if n.kind == "external"]
    ext_sub_map: dict[str, str] = {}  # ext_node_id -> subsystem_id

    for ext in ext_nodes:
        name_lower = ext.name.lower()
        if "stripe" in name_lower:
            sub = _find_or_create_subsystem(
                existing_subsystems, "ext_stripe_payments", "Stripe Payments", "external", "external", "Stripe Python SDK"
            )
            ext_sub_map[ext.id] = sub.id
        elif "openai" in name_lower or "anthropic" in name_lower:
            sub = _find_or_create_subsystem(
                existing_subsystems, "ext_ai_provider", "AI LLM Provider", "external", "external", "OpenAI / Anthropic API"
            )
            ext_sub_map[ext.id] = sub.id
        elif "redis" in name_lower:
            sub = _find_or_create_subsystem(
                existing_subsystems, "cache_redis", "Redis Cache", "data", "cache", "Redis Store"
            )
            ext_sub_map[ext.id] = sub.id
        elif "celery" in name_lower:
            sub = _find_or_create_subsystem(
                existing_subsystems, "queue_celery", "Celery Worker & Queue", "data", "queue", "Celery / Broker"
            )
            ext_sub_map[ext.id] = sub.id

    feature_subsystems: dict[str, str] = {}
    for feature_name, feature_nodes in features.items():
        if feature_name in {"external", "infrastructure", "infra"}:
            continue

        sub_id = _clean_id(f"py_{feature_name}")
        feature_subsystems[feature_name] = sub_id

        endpoints = [n for n in feature_nodes if n.kind in {"endpoint", "cli", "task"}]
        classes = [n for n in feature_nodes if n.kind == "class"]
        functions = [n for n in feature_nodes if n.kind in {"function", "method"}]

        tier = "services"
        kind = "service"
        tech = "Python"

        if endpoints:
            tier = "gateway"
            kind = "api"
            tech = "Python REST API"
        elif "domain" in feature_name.lower() or "service" in feature_name.lower():
            tier = "services"
        elif "model" in feature_name.lower() or "db" in feature_name.lower():
            tier = "data"
            kind = "database"

        details = []
        if endpoints:
            details.append(f"{len(endpoints)} Endpoints")
        if classes:
            details.append(f"{len(classes)} Classes")
        if functions:
            details.append(f"{len(functions)} Functions")

        f_severities = findings_by_feature.get(feature_name, [])
        max_sev = None
        if f_severities:
            f_severities.sort(key=lambda s: -SEVERITY_RANK.get(s, 0))
            max_sev = f_severities[0]

        subsystems.append(
            Subsystem(
                id=sub_id,
                name=feature_name.replace("_", " ").title(),
                tier=tier,
                kind=kind,
                technology=tech,
                details=details,
                findings_count=len(f_severities),
                max_severity=max_sev,
            )
        )

    # Connect feature-to-feature call edges & feature-to-external edges
    seen_conn: set[tuple[str, str]] = set()
    for edge in graph.edges:
        if edge.confidence < 0.5 and edge.kind not in {"imports", "contains"}:
            continue
        src_node = node_by_id.get(edge.src)
        dst_node = node_by_id.get(edge.dst)
        if not src_node or not dst_node:
            continue

        src_sub = feature_subsystems.get(src_node.feature or "")
        if not src_sub:
            continue

        # Check if dst is an external integration
        if dst_node.id in ext_sub_map:
            target_sub = ext_sub_map[dst_node.id]
            pair = (src_sub, target_sub)
            if pair not in seen_conn:
                seen_conn.add(pair)
                connections.append(
                    SubsystemConnection(
                        src=src_sub,
                        dst=target_sub,
                        label="Uses / Calls",
                        style="dotted",
                    )
                )
            continue

        if src_node.feature == dst_node.feature:
            continue

        dst_sub = feature_subsystems.get(dst_node.feature or "")
        if dst_sub and src_sub != dst_sub:
            pair = (src_sub, dst_sub)
            if pair not in seen_conn:
                seen_conn.add(pair)
                connections.append(
                    SubsystemConnection(
                        src=src_sub,
                        dst=dst_sub,
                        label="Invokes" if edge.kind == "calls" else "Uses",
                        style="solid",
                    )
                )

    return subsystems, connections


_DATA_STORES: tuple[tuple[str, str, str, str, str], ...] = (
    # (dependency marker, subsystem id, name, kind, technology)
    ("postgres", "db_postgres", "PostgreSQL Database", "database", "PostgreSQL"),
    ("pgx", "db_postgres", "PostgreSQL Database", "database", "PostgreSQL"),
    ("lib/pq", "db_postgres", "PostgreSQL Database", "database", "PostgreSQL"),
    ("mysql", "db_mysql", "MySQL Database", "database", "MySQL"),
    ("sqlite", "db_sqlite", "SQLite Database", "database", "SQLite"),
    ("sqflite", "db_sqlite", "SQLite Database", "database", "SQLite"),
    ("drift", "db_sqlite", "SQLite Database", "database", "SQLite"),
    ("firestore", "db_firestore", "Cloud Firestore", "database", "Firebase Firestore"),
    ("mongo", "db_mongo", "MongoDB Database", "database", "MongoDB NoSQL"),
    ("redis", "cache_redis", "Redis Cache", "cache", "Redis In-Memory Cache"),
    ("kafka", "queue_kafka", "Kafka Event Bus", "queue", "Apache Kafka"),
    ("amqp", "queue_rabbitmq", "RabbitMQ Broker", "queue", "RabbitMQ"),
    ("rabbitmq", "queue_rabbitmq", "RabbitMQ Broker", "queue", "RabbitMQ"),
)


def _graph_endpoint_count(graph: Graph | None, language: str, base: str) -> int:
    if graph is None:
        return 0
    prefix = "" if base in ("", ".") else base.rstrip("/") + "/"
    return sum(
        1
        for node in graph.nodes.values()
        if node.kind == "endpoint"
        and node.attrs.get("language") == language
        and (node.path or "").startswith(prefix)
    )


def _wire_data_stores(
    sub_id: str,
    dependencies: list[str],
    existing: list[Subsystem],
    connections: list[SubsystemConnection],
) -> None:
    wired: set[str] = set()
    for marker, store_id, name, kind, tech in _DATA_STORES:
        if store_id in wired or not any(marker in dep.lower() for dep in dependencies):
            continue
        wired.add(store_id)
        store = _find_or_create_subsystem(existing, store_id, name, "data", kind, tech)
        label = "Caches / Publishes" if kind in ("cache", "queue") else "Queries / Persists"
        connections.append(SubsystemConnection(src=sub_id, dst=store.id, label=label, style="solid"))


def _walk_manifests(root: Path, filename: str) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in {".git", ".secdiagram", "vendor", "node_modules"})
        if filename in filenames:
            found.append(Path(dirpath) / filename)
    return sorted(found)


def _scan_php(
    root: Path, existing_subsystems: list[Subsystem], graph: Graph | None
) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    """PHP subsystems from composer.json (Laravel, Symfony, Slim, plain PHP)."""
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []
    for manifest in _walk_manifests(root, "composer.json"):
        text = _safe_read(root, manifest)
        if text is None:
            continue
        try:
            content = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(content, dict):
            continue
        requires = sorted({**(content.get("require-dev") or {}), **(content.get("require") or {})})
        rel_dir = str(manifest.parent.relative_to(root)).replace("\\", "/")
        raw_name = str(content.get("name") or manifest.parent.name or "php_app")
        name = raw_name.split("/")[-1]
        if any(dep.startswith("laravel/") for dep in requires):
            tech = "Laravel"
        elif any(dep.startswith("symfony/framework-bundle") for dep in requires):
            tech = "Symfony"
        elif any(dep.startswith("slim/") for dep in requires):
            tech = "Slim"
        else:
            tech = "PHP"
        endpoints = _graph_endpoint_count(graph, "php", rel_dir)
        sub_id = _clean_id(f"php_{name}")
        subsystems.append(
            Subsystem(
                id=sub_id,
                name=name,
                tier="gateway" if endpoints or tech != "PHP" else "services",
                kind="api" if endpoints or tech != "PHP" else "service",
                technology=f"{tech} (PHP)",
                details=[f"{endpoints} Routes"] if endpoints else [],
                path=str(manifest.relative_to(root)).replace("\\", "/"),
            )
        )
        _wire_data_stores(sub_id, requires, existing_subsystems, connections)
    return subsystems, connections


_GO_REQUIRE_RE = re.compile(r"^\s*(?:require\s+)?([\w.\-]+/[\w.\-/]+)\s+v[\w.\-+]+", re.M)


def _scan_go(
    root: Path, existing_subsystems: list[Subsystem], graph: Graph | None
) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    """Go subsystems from go.mod (net/http, gin, echo, chi, fiber)."""
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []
    for manifest in _walk_manifests(root, "go.mod"):
        text = _safe_read(root, manifest)
        if text is None:
            continue
        module = re.search(r"^\s*module\s+(\S+)", text, re.M)
        name = (module.group(1) if module else manifest.parent.name).rstrip("/").rsplit("/", 1)[-1]
        requires = sorted(set(_GO_REQUIRE_RE.findall(text)))
        frameworks = [
            label
            for marker, label in (
                ("gin-gonic/gin", "Gin"),
                ("labstack/echo", "Echo"),
                ("go-chi/chi", "Chi"),
                ("gofiber/fiber", "Fiber"),
                ("gorilla/mux", "Gorilla Mux"),
            )
            if any(marker in dep for dep in requires)
        ]
        rel_dir = str(manifest.parent.relative_to(root)).replace("\\", "/")
        endpoints = _graph_endpoint_count(graph, "go", rel_dir)
        sub_id = _clean_id(f"go_{name}")
        subsystems.append(
            Subsystem(
                id=sub_id,
                name=name,
                tier="gateway" if endpoints or frameworks else "services",
                kind="api" if endpoints or frameworks else "service",
                technology=" • ".join([f"Go {frameworks[0]}" if frameworks else "Go"] + frameworks[1:]),
                details=[f"{endpoints} Routes"] if endpoints else [],
                path=str(manifest.relative_to(root)).replace("\\", "/"),
            )
        )
        _wire_data_stores(sub_id, requires, existing_subsystems, connections)
    return subsystems, connections


def _scan_rust(
    root: Path, existing_subsystems: list[Subsystem], graph: Graph | None
) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    """Rust subsystems from Cargo.toml (axum, actix-web, rocket, warp, poem)."""
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []
    for manifest in _walk_manifests(root, "Cargo.toml"):
        text = _safe_read(root, manifest)
        if text is None:
            continue
        package_name, deps, has_package = cargo_inventory(text)
        if not has_package:
            continue  # a virtual workspace is not an application subsystem
        name = package_name or manifest.parent.name
        frameworks = [
            label
            for marker, label in (
                ("axum", "Axum"),
                ("actix-web", "Actix-web"),
                ("rocket", "Rocket"),
                ("warp", "Warp"),
                ("poem", "Poem"),
                ("tokio", "Tokio"),
                ("sqlx", "SQLx"),
                ("diesel", "Diesel"),
            )
            if marker in deps
        ]
        rel_dir = str(manifest.parent.relative_to(root)).replace("\\", "/")
        endpoints = _graph_endpoint_count(graph, "rust", rel_dir)
        sub_id = _clean_id(f"rust_{name}")
        subsystems.append(
            Subsystem(
                id=sub_id,
                name=name,
                tier="gateway" if endpoints or any(f in frameworks for f in ("Axum", "Actix-web", "Rocket", "Warp", "Poem")) else "services",
                kind="api" if endpoints or any(f in frameworks for f in ("Axum", "Actix-web", "Rocket", "Warp", "Poem")) else "service",
                technology=" • ".join([f"Rust {frameworks[0]}" if frameworks else "Rust"] + frameworks[1:]),
                details=[f"{endpoints} Routes"] if endpoints else [],
                path=str(manifest.relative_to(root)).replace("\\", "/"),
            )
        )
        _wire_data_stores(sub_id, sorted(deps), existing_subsystems, connections)
    return subsystems, connections


def _pubspec_inventory(text: str) -> tuple[str, list[str], bool]:
    """Extract package name, dependency names, and Flutter marker from pubspec.yaml."""
    name = ""
    deps: list[str] = []
    is_flutter = False
    section = ""
    for raw_line in text.splitlines():
        stripped = raw_line.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        content = stripped.strip()
        if indent == 0:
            if content.startswith("name:"):
                name = content.split(":", 1)[1].strip().strip("'\"")
                section = ""
            elif content in ("dependencies:", "dev_dependencies:", "flutter:"):
                section = content[:-1]
                if section == "flutter":
                    is_flutter = True
            else:
                section = ""
            continue
        if section in ("dependencies", "dev_dependencies") and indent == 2 and ":" in content:
            dep = content.split(":", 1)[0].strip().strip("'\"")
            if dep:
                deps.append(dep)
                if dep == "flutter":
                    is_flutter = True
    return name, sorted(set(deps)), is_flutter


def _scan_flutter(
    root: Path, existing_subsystems: list[Subsystem], graph: Graph | None
) -> tuple[list[Subsystem], list[SubsystemConnection]]:
    """Flutter / Dart subsystems from pubspec.yaml."""
    subsystems: list[Subsystem] = []
    connections: list[SubsystemConnection] = []
    for manifest in _walk_manifests(root, "pubspec.yaml"):
        text = _safe_read(root, manifest)
        if text is None:
            continue
        package_name, deps, is_flutter = _pubspec_inventory(text)
        name = package_name or manifest.parent.name
        frameworks = [
            label
            for marker, label in (
                ("go_router", "GoRouter"),
                ("flutter_bloc", "BLoC"),
                ("riverpod", "Riverpod"),
                ("flutter_riverpod", "Riverpod"),
                ("provider", "Provider"),
                ("webview_flutter", "WebView"),
                ("flutter_inappwebview", "InAppWebView"),
                ("dio", "Dio"),
                ("sqflite", "sqflite"),
                ("drift", "Drift"),
                ("shelf", "Shelf"),
                ("dart_frog", "Dart Frog"),
                ("serverpod", "Serverpod"),
            )
            if marker in deps
        ]
        rel_dir = str(manifest.parent.relative_to(root)).replace("\\", "/")
        endpoints = _graph_endpoint_count(graph, "dart", rel_dir)
        is_backend = any(f in frameworks for f in ("Shelf", "Dart Frog", "Serverpod"))
        base_tech = "Flutter" if is_flutter else "Dart"
        sub_id = _clean_id(f"dart_{name}")
        subsystems.append(
            Subsystem(
                id=sub_id,
                name=name,
                tier="ingress" if is_flutter and not is_backend else ("gateway" if endpoints or is_backend else "services"),
                kind="client" if is_flutter and not is_backend else ("api" if endpoints or is_backend else "service"),
                technology=" • ".join([base_tech, *frameworks[:3]]),
                details=[f"{endpoints} Entrypoints"] if endpoints else [],
                path=str(manifest.relative_to(root)).replace("\\", "/"),
            )
        )
        _wire_data_stores(sub_id, deps, existing_subsystems, connections)
    return subsystems, connections


def _annotate_risk(subsystems: list[Subsystem], graph: Graph) -> None:
    """Badge subsystems with the P0/P1 findings located under their project directory."""
    counted: list[tuple[str, dict[str, int]]] = []
    for sub in subsystems:
        if not sub.path:
            continue
        base = sub.path.rsplit("/", 1)[0] if "/" in sub.path else ""
        counted.append((base, {"P0": 0, "P1": 0}))
    if not counted:
        return
    for finding in graph.findings:
        priority = (finding.metadata.get("risk") or {}).get("priority")
        if finding.baseline or priority not in ("P0", "P1") or not finding.evidence:
            continue
        path = finding.evidence[0].path
        # Attribute to the most specific (longest) project directory containing the file.
        best: dict[str, int] | None = None
        best_len = -1
        for base, counts in counted:
            if (base == "" or path == base or path.startswith(base + "/")) and len(base) > best_len:
                best, best_len = counts, len(base)
        if best is not None:
            best[priority] += 1
    index = 0
    for sub in subsystems:
        if not sub.path:
            continue
        counts = counted[index][1]
        index += 1
        badge = " ".join(f"{label}x{counts[label]}" for label in ("P0", "P1") if counts[label])
        if badge:
            sub.details = [*sub.details, f"⚠ {badge}"]


def build_high_level_architecture(root: Path, graph: Graph | None = None) -> HighLevelArchitecture:
    """Build a consolidated high-level system architecture across .NET, Node.js, Python, and IaC."""
    root = root.resolve()
    all_subsystems: list[Subsystem] = []
    all_connections: list[SubsystemConnection] = []
    languages: set[str] = set()
    frameworks: set[str] = set()

    # 1. Inspect Docker and Compose
    iac_subs, iac_conns = _scan_compose_and_docker(root)
    all_subsystems.extend(iac_subs)
    all_connections.extend(iac_conns)
    if iac_subs:
        frameworks.add("Docker")

    # 2. Inspect .NET Projects
    dotnet_subs, dotnet_conns = _scan_dotnet(root, all_subsystems)
    if dotnet_subs:
        languages.add("C# / .NET")
        all_subsystems.extend(dotnet_subs)
        all_connections.extend(dotnet_conns)
        for s in dotnet_subs:
            frameworks.add(s.technology.split(" • ")[0])

    # 3. Inspect Node.js Projects
    node_subs, node_conns = _scan_nodejs(root, all_subsystems)
    if node_subs:
        languages.add("JavaScript / TypeScript")
        all_subsystems.extend(node_subs)
        all_connections.extend(node_conns)
        for s in node_subs:
            frameworks.add(s.technology.split(" • ")[0])

    # 4. Inspect Java / Spring Boot Projects
    java_subs, java_conns = _scan_java(root, all_subsystems)
    if java_subs:
        languages.add("Java")
        all_subsystems.extend(java_subs)
        all_connections.extend(java_conns)
        for s in java_subs:
            frameworks.add(s.technology)

    # 4b. Inspect PHP (composer.json), Go (go.mod), Rust (Cargo.toml), and Flutter/Dart (pubspec.yaml) projects
    for label, scanner in (("PHP", _scan_php), ("Go", _scan_go), ("Rust", _scan_rust), ("Dart / Flutter", _scan_flutter)):
        poly_subs, poly_conns = scanner(root, all_subsystems, graph)
        if poly_subs:
            languages.add(label)
            all_subsystems.extend(poly_subs)
            all_connections.extend(poly_conns)
            for s in poly_subs:
                frameworks.add(s.technology.split(" • ")[0])

    if graph is not None and (
        graph.meta.get("swift") or any(node.attrs.get("language") == "swift" for node in graph.nodes.values())
    ):
        languages.add("Swift")
        frameworks.update(graph.meta.get("swift", {}).get("frameworks", []))
        groups = {
            "ios_entrypoint": ("ingress", "client", "iOS app entry"),
            "view": ("gateway", "api", "SwiftUI views"),
            "view_controller": ("gateway", "api", "UIKit view controllers"),
            "view_model": ("services", "service", "View models"),
            "service": ("services", "service", "Swift services"),
            "swiftdata_model": ("data", "database", "SwiftData models"),
            "coredata_model": ("data", "database", "Core Data models"),
        }
        ids: dict[str, str] = {}
        for stereotype, (tier, kind, label) in groups.items():
            nodes = [node for node in graph.sorted_nodes() if node.attrs.get("language") == "swift"
                     and node.attrs.get("stereotype") == stereotype]
            if not nodes:
                continue
            frameworks.update(node.attrs["framework"] for node in nodes if node.attrs.get("framework"))
            subsystem_id = stable_id("swift-subsystem", stereotype)
            all_subsystems.append(Subsystem(
                subsystem_id, label, tier, kind, nodes[0].attrs.get("framework") or "Swift",
                details=[f"{node.name} ({node.path}:{node.line})" for node in nodes[:10]],
                path=nodes[0].path,
            ))
            ids.update((node.id, subsystem_id) for node in nodes)
        for edge in graph.sorted_edges():
            if edge.kind == "contains" and edge.src in ids and edge.dst not in ids:
                ids[edge.dst] = ids[edge.src]
        links = {(ids[edge.src], ids[edge.dst], edge.kind) for edge in graph.edges
                 if edge.src in ids and edge.dst in ids and ids[edge.src] != ids[edge.dst] and edge.kind != "contains"}
        all_connections.extend(SubsystemConnection(src, dst, kind) for src, dst, kind in sorted(links))
        if not ids:
            all_subsystems.append(Subsystem(stable_id("swift-subsystem", "package"), "Swift modules", "services",
                                            "service", "Swift"))

    # 5. Inspect Python
    py_subs, py_conns = _scan_python_graph(root, graph, all_subsystems)
    if py_subs:
        languages.add("Python")
        all_subsystems.extend(py_subs)
        all_connections.extend(py_conns)

    # Fallback if no specific subprojects detected
    if not any(s.tier in {"gateway", "services"} for s in all_subsystems):
        all_subsystems.append(
            Subsystem(
                id="core_app",
                name=root.name.replace("_", " ").title(),
                tier="services",
                kind="service",
                technology="Core Application",
                description="Primary application codebase",
            )
        )

    # 5. Connect Ingress / Client tier to Presentation / API Gateways
    gateways = [s for s in all_subsystems if s.tier == "gateway"]
    fullstack = [s for s in all_subsystems if s.tier == "ingress" and s.kind == "api"]

    client_id = "client_ingress"
    all_subsystems.insert(
        0,
        Subsystem(
            id=client_id,
            name="Clients / Frontends",
            tier="ingress",
            kind="client",
            technology="Web, Mobile & CLI",
            description="User client applications",
        ),
    )
    if gateways or fullstack:
        target = fullstack[0] if fullstack else gateways[0]
        all_connections.insert(
            0,
            SubsystemConnection(
                src=client_id,
                dst=target.id,
                label="HTTPS / REST",
                style="thick",
            ),
        )
    else:
        services = [s for s in all_subsystems if s.tier == "services"]
        if services:
            all_connections.insert(
                0,
                SubsystemConnection(
                    src=client_id,
                    dst=services[0].id,
                    label="Interacts With",
                    style="thick",
                ),
            )

    # Connect Gateway to Core Services if not already connected
    services = [s for s in all_subsystems if s.tier == "services"]
    if gateways and services:
        for gw in gateways:
            if not any(c.src == gw.id and c.dst in {s.id for s in services} for c in all_connections):
                for svc in services[:2]:
                    all_connections.append(
                        SubsystemConnection(
                            src=gw.id,
                            dst=svc.id,
                            label="Dispatches / Invokes",
                            style="solid",
                        )
                    )

    # Connect Docker Platform to Gateways or Services
    docker_platform = next((s for s in all_subsystems if s.id == "platform_docker"), None)
    if docker_platform:
        primary_targets = gateways if gateways else services
        if primary_targets:
            all_connections.append(
                SubsystemConnection(
                    src=docker_platform.id,
                    dst=primary_targets[0].id,
                    label="Runs & Hosts",
                    style="dotted",
                )
            )

    # Deduplicate subsystems by ID
    unique_subs: dict[str, Subsystem] = {}
    for sub in all_subsystems:
        if sub.id not in unique_subs:
            unique_subs[sub.id] = sub
        else:
            for d in sub.details:
                if d not in unique_subs[sub.id].details:
                    unique_subs[sub.id].details.append(d)

    # Filter invalid connection endpoints
    valid_ids = set(unique_subs.keys())
    valid_conns: list[SubsystemConnection] = []
    seen_conns: set[tuple[str, str]] = set()

    for conn in all_connections:
        if conn.src in valid_ids and conn.dst in valid_ids and conn.src != conn.dst:
            pair = (conn.src, conn.dst)
            if pair not in seen_conns:
                seen_conns.add(pair)
                valid_conns.append(conn)

    if graph is not None:
        _annotate_risk(all_subsystems, graph)
    return HighLevelArchitecture(
        subsystems=list(unique_subs.values()),
        connections=valid_conns,
        languages=languages,
        frameworks=frameworks,
    )


def _render_node_shape(sub: Subsystem) -> str:
    escaped_name = _escape(sub.name)
    tech = _escape(sub.technology) if sub.technology else ""
    details_str = " • ".join(_escape(d) for d in sub.details) if sub.details else ""

    content_lines = [f"<b>{escaped_name}</b>"]
    if tech:
        content_lines.append(f"<i>{tech}</i>")
    if details_str:
        content_lines.append(f"<small>{details_str}</small>")
    if sub.findings_count > 0:
        sev_label = sub.max_severity.upper() if sub.max_severity else "ALERT"
        content_lines.append(f"<b>⚠️ {sub.findings_count} {sev_label}</b>")

    label = "<br/>".join(content_lines)

    if sub.kind == "client":
        return f'(["{label}"])'
    elif sub.kind in {"database", "cache"}:
        return f'[("{label}")]'
    elif sub.kind in {"queue", "api"}:
        return f'[["{label}"]]'
    elif sub.kind == "external":
        return f'[/"{label}"/]'
    return f'["{label}"]'


def render_mermaid_highlevel(
    hla: HighLevelArchitecture,
    direction: str = "TB",
    theme: str = "modern",
) -> str:
    """Render the HighLevelArchitecture into a clean, professional, human-friendly Mermaid diagram."""
    from .diagram_model import build_diagram_model

    model = build_diagram_model(Graph(), hla)
    component_order = {component.id: index for index, component in enumerate(model.components)}
    relationship_order = {(edge.src, edge.dst): index for index, edge in enumerate(model.relationships)}
    lines = [
        "%% High-Level System Architecture Diagram generated by secdiagram",
        "%% Deterministic C4-inspired tier overview",
    ]
    if theme == "modern":
        lines.append(MODERN_HIGHLEVEL_INIT)
    lines.append(f"flowchart {direction}")

    tier_order = [
        ("ingress", "🌐 Clients & Ingress"),
        ("gateway", "🚪 Presentation & API Gateway"),
        ("services", "⚙️ Domain & Core Services"),
        ("data", "🗄️ Persistence & Data Stores"),
        ("external", "📦 External Services & Integrations"),
        ("platform", "☁️ Runtime Platform & Containers"),
    ]

    tier_map: dict[str, list[Subsystem]] = {key: [] for key, _ in tier_order}
    for sub in hla.subsystems:
        target_tier = sub.tier if sub.tier in tier_map else "services"
        tier_map[target_tier].append(sub)

    for tier_key, tier_title in tier_order:
        subs = tier_map.get(tier_key, [])
        if not subs:
            continue

        subgraph_id = f"Tier_{tier_key.capitalize()}"
        lines.append(f'  subgraph {subgraph_id}["{tier_title}"]')
        lines.append("    direction LR")
        for sub in sorted(subs, key=lambda item: (component_order[item.id], item.name, item.technology)):
            shape = _render_node_shape(sub)
            if sub.max_severity:
                style = f":::{sub.max_severity}"
            else:
                style = f":::{sub.tier}"
            lines.append(f"    {sub.id}{shape}{style}")
        lines.append("  end")

    lines.append(CLASS_DEFS_HIGHLEVEL.rstrip())

    for conn in sorted(hla.connections, key=lambda item: (relationship_order[(item.src, item.dst)], item.label, item.style)):
        label_part = f"|{_escape(conn.label)}|" if conn.label else ""
        if conn.style == "thick":
            arrow = f"=={label_part}==>"
        elif conn.style == "dotted":
            arrow = f"-.{label_part}.->"
        else:
            arrow = f"--{label_part}-->"
        lines.append(f"  {conn.src} {arrow} {conn.dst}")

    return "\n".join(lines) + "\n"


def __getattr__(name: str) -> Any:
    """Backward compatibility shims for downstream tools importing across modules."""
    if name in {"analyze", "run_analysis", "AnalysisConfig", "AnalysisResult"}:
        from . import analyzer

        return getattr(analyzer, name)
    if name == "render_mermaid":
        from .render_mermaid import render_mermaid as rm

        return rm
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
