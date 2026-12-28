from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import re
import subprocess
import sys
from typing import Literal
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field

logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("incident-bot")

mcp = MCPServer("incident-bot")

BASE_DIR = Path(__file__).resolve().parent
DRAFTS_DIR = BASE_DIR / "ticket_drafts"
RUNBOOKS_DIR = BASE_DIR / "runbooks"

ALLOWED_UNITS = {"docker.service", "sshd", "caddy", "nginx", "containerd.service"}
ALLOWED_PRIORITIES = {"emerg", "alert", "crit", "err", "warning", "notice", "info"}
Severity = Literal["sev1", "sev2", "sev3", "sev4"]

SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization|bearer|token|api[_-]?key|password|secret)\s*[:=]\s*([^\s,;\"']+)")
]


class HostOverview(BaseModel):
    hostname: str
    uptime_seconds: float
    load_1m: float
    load_5m: float
    load_15m: float
    mem_total_mb: int
    mem_available_mb: int
    disk_root_used_pct: int


class ContainerSummary(BaseModel):
    name: str
    image: str
    status: str
    restarts: int
    oom_killed: bool


class TicketDraft(BaseModel):
    fingerprint: str
    created_at: str
    service: str
    severity: Severity
    title: str
    summary: str
    suspected_cause: str
    mitigation_steps: list[str]
    draft_path: str


def _redact(text: str) -> str:
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub(r"\1=[REDACTED]", redacted)
    return redacted


def _run_cmd(args: list[str], timeout: int = 8, include_stderr: bool = False) -> str:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"Required binary not found: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"Command timed out: {' '.join(args)}") from exc

    if proc.returncode != 0:
        err = _redact(proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}")
        raise ToolError(f"Command failed: {err}")
    if include_stderr:
        return "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
    return proc.stdout


@mcp.resource("runbook://{service}")
def get_runbook(service: str) -> str:
    """Return markdown runbook guidance for a service if present."""
    safe_name = re.sub(r"[^a-zA-Z0-9_-]", "", service)
    path = RUNBOOKS_DIR / f"{safe_name}.md"
    if not path.exists():
        return f"No runbook found for '{safe_name}'. Default: check disk/OOM, container restarts, then recent error logs."
    return path.read_text(encoding="utf-8")


@mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False})
def get_host_overview() -> HostOverview:
    """Read basic Linux VPS load, memory, uptime, and root disk usage."""
    if not Path("/proc/loadavg").exists():
        raise ToolError("Host telemetry requires Linux /proc (run this server on the VPS).")

    load_parts = Path("/proc/loadavg").read_text(encoding="utf-8").split()
    uptime_sec = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    hostname = Path("/etc/hostname").read_text(encoding="utf-8").strip()

    meminfo: dict[str, int] = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        key, rest = line.split(":", 1)
        meminfo[key] = int(rest.strip().split()[0])  # kB

    df_out = _run_cmd(["df", "-P", "/"])
    df_lines = df_out.strip().splitlines()
    used_pct = int(df_lines[-1].split()[4].rstrip("%"))

    return HostOverview(
        hostname=hostname,
        uptime_seconds=uptime_sec,
        load_1m=float(load_parts[0]),
        load_5m=float(load_parts[1]),
        load_15m=float(load_parts[2]),
        mem_total_mb=meminfo.get("MemTotal", 0) // 1024,
        mem_available_mb=meminfo.get("MemAvailable", 0) // 1024,
        disk_root_used_pct=used_pct,
    )


@mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False})
def list_containers() -> list[ContainerSummary]:
    """List Docker containers with restart counts and OOM status."""
    ps_out = _run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}"])
    names = [n.strip() for n in ps_out.splitlines() if n.strip()]
    if not names:
        return []

    inspect_raw = _run_cmd(["docker", "inspect", *names])
    items = json.loads(inspect_raw)
    result: list[ContainerSummary] = []
    for item in items:
        state = item.get("State", {})
        result.append(
            ContainerSummary(
                name=item.get("Name", "").lstrip("/"),
                image=item.get("Config", {}).get("Image", ""),
                status=state.get("Status", "unknown"),
                restarts=int(item.get("RestartCount", 0)),
                oom_killed=bool(state.get("OOMKilled", False)),
            )
        )
    return result


@mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False})
def get_container_logs(
    container_name: str,
    tail: int = Field(default=100, ge=1, le=300),
    include_stderr: bool = Field(default=False, description="Include stderr logs if True, else only stdout")
) -> str:
    """Fetch redacted tail logs for a single Docker container."""
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", container_name):
        raise ToolError("Invalid container name.")
    raw = _run_cmd(["docker", "logs", "--timestamps", "--tail", str(tail), container_name], include_stderr=include_stderr)
    return _redact(raw)


@mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False})
def get_journal_logs(
    unit: str = "docker.service",
    priority: str = "err",
    lines: int = Field(default=100, ge=1, le=300),
) -> str:
    """Fetch bounded systemd journal logs for an allowlisted unit."""
    if unit not in ALLOWED_UNITS:
        raise ToolError(f"Unit '{unit}' is not allowlisted.")
    if priority not in ALLOWED_PRIORITIES:
        raise ToolError(f"Priority '{priority}' is not allowlisted.")
    raw = _run_cmd(
        ["journalctl", "-u", unit, "-p", priority, "-n", str(lines), "--no-pager", "-o", "short-iso"]
    )
    return _redact(raw)


@mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": False})
def draft_remediation_ticket(
    service: str,
    severity: Severity,
    title: str,
    summary: str,
    suspected_cause: str,
    mitigation_steps: list[str],
) -> TicketDraft:
    """Save a deduplicated remediation ticket draft for human review (no external mutation)."""
    DRAFTS_DIR.mkdir(parents=True, exist_ok=True)
    fp_source = f"{service}|{severity}|{title.strip().lower()}|{suspected_cause.strip().lower()}"
    fingerprint = hashlib.sha256(fp_source.encode("utf-8")).hexdigest()[:12]
    draft_path = DRAFTS_DIR / f"{fingerprint}.json"

    draft = TicketDraft(
        fingerprint=fingerprint,
        created_at=datetime.now(timezone.utc).isoformat(),
        service=service,
        severity=severity,
        title=title.strip(),
        summary=_redact(summary.strip()),
        suspected_cause=_redact(suspected_cause.strip()),
        mitigation_steps=[_redact(s.strip()) for s in mitigation_steps if s.strip()],
        draft_path=str(draft_path),
    )
    draft_path.write_text(draft.model_dump_json(indent=2), encoding="utf-8")
    logger.info("Saved remediation draft %s for %s", fingerprint, service)
    return draft


if __name__ == "__main__":
    mcp.run(transport="streamable-http", host="172.18.0.1", port=8000)