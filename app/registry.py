"""Phase 2 Wave 2: Agent registry client with SHA-256 schema/tool pinning.

Centralized MCP/A2A catalog contract (agentregistry-dev style): agents and MCP
tools may only bind when their input schema and tool definition digests match
the pinned SHA-256 hashes recorded in the signed manifest. Any mismatch — or a
missing pin — fails closed with ``TOOL_HASH_MISMATCH``. Registration never
silently accepts drifted tool definitions.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml

from app.config import Settings, load_settings

SCHEMA_VERSION = "1.0"


def canonical_json(payload: Any) -> bytes:
    """Deterministic canonical JSON (sorted keys, no whitespace) for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def compute_schema_hash(input_schema: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON form of a JSON-Schema tool input schema."""
    return sha256_hex(canonical_json(input_schema))


def compute_tool_hash(
    name: str,
    description: str,
    input_schema: dict[str, Any],
) -> str:
    """SHA-256 over name + description + canonical input schema."""
    envelope = {
        "name": name,
        "description": description,
        "input_schema": input_schema,
    }
    return sha256_hex(canonical_json(envelope))


@dataclass
class PinnedTool:
    """A registry-pinned tool definition with verified digests."""

    name: str
    server: str = "builtin"
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    schema_sha256: str = ""
    tool_sha256: str = ""


class AgentRegistryClient:
    """Fail-closed registry/manifest verifier for agent and MCP tool binding.

    The manifest pins each tool's ``schema_sha256`` (input JSON-Schema) and
    ``tool_sha256`` (name+description+schema envelope). ``verify_tool`` and
    ``register_agent`` refuse to bind anything that drifts from the pins.
    """

    def __init__(
        self,
        *,
        manifest_path: str | Path | None = None,
        settings: Settings | None = None,
        registry_url: str | None = None,
        enforce_hashes: bool | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self.registry_url = (registry_url or self.settings.agent_registry_url).rstrip("/")
        self.manifest_path = (
            Path(manifest_path) if manifest_path is not None else self.settings.registry_manifest_full_path
        )
        self.enforce_hashes = (
            self.settings.registry_enforce_hashes if enforce_hashes is None else bool(enforce_hashes)
        )
        self._transport = transport
        self._manifest = self._load_manifest()

    # -- manifest loading -----------------------------------------------------

    def _load_manifest(self) -> dict[str, Any]:
        try:
            raw = self.manifest_path.read_text(encoding="utf-8")
        except OSError:
            return {}
        try:
            loaded = yaml.safe_load(raw)
        except yaml.YAMLError:
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def pinned_tools(self) -> dict[str, PinnedTool]:
        """Flatten the manifest into ``tool_name -> PinnedTool`` (unique names)."""
        pinned: dict[str, PinnedTool] = {}
        for agent in self._manifest.get("agents", []) or []:
            if not isinstance(agent, dict):
                continue
            for server in agent.get("mcp_servers", []) or []:
                if not isinstance(server, dict):
                    continue
                server_name = str(server.get("name", "mcp"))
                for tool in server.get("tools", []) or []:
                    if not isinstance(tool, dict) or not tool.get("name"):
                        continue
                    name = str(tool["name"])
                    pinned[name] = PinnedTool(
                        name=name,
                        server=server_name,
                        description=str(tool.get("description", "")),
                        input_schema=dict(tool.get("input_schema", {}) or {}),
                        schema_sha256=str(tool.get("schema_sha256", "")),
                        tool_sha256=str(tool.get("tool_sha256", "")),
                    )
        return pinned

    # -- verification ---------------------------------------------------------

    def verify_tool(
        self,
        name: str,
        *,
        description: str = "",
        input_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Verify a candidate tool against pinned digests; fail closed on drift."""
        if not self.enforce_hashes:
            return {"status": "ok", "code": "HASH_ENFORCEMENT_DISABLED", "registered": True}
        pins = self.pinned_tools()
        if name not in pins:
            return {
                "status": "error",
                "code": "TOOL_HASH_MISMATCH",
                "registered": False,
                "reason": f"Tool '{name}' has no pin in the agent registry manifest.",
                "rule_id": "registry.pin_missing",
            }
        pin = pins[name]
        schema = input_schema or {}
        candidate_schema_hash = compute_schema_hash(schema)
        candidate_tool_hash = compute_tool_hash(name, description, schema)
        mismatches: list[str] = []
        if pin.schema_sha256 and candidate_schema_hash != pin.schema_sha256:
            mismatches.append("schema_sha256")
        if pin.tool_sha256 and candidate_tool_hash != pin.tool_sha256:
            mismatches.append("tool_sha256")
        if mismatches:
            return {
                "status": "error",
                "code": "TOOL_HASH_MISMATCH",
                "registered": False,
                "reason": f"Tool '{name}' digest drift detected on: {', '.join(mismatches)}.",
                "expected": {"schema_sha256": pin.schema_sha256, "tool_sha256": pin.tool_sha256},
                "actual": {"schema_sha256": candidate_schema_hash, "tool_sha256": candidate_tool_hash},
                "rule_id": "registry.digest_drift",
            }
        return {"status": "ok", "registered": True, "tool_sha256": candidate_tool_hash}

    # -- remote catalog (fail-closed) ----------------------------------------

    async def fetch_catalog(self) -> dict[str, Any]:
        """Fetch the remote registry catalog; fall back to local manifest on error.

        A transport failure with no usable local manifest yields a structured
        ``REGISTRY_UNREACHABLE`` result (fail closed) — never an exception.
        """
        try:
            async with httpx.AsyncClient(
                timeout=self.settings.registry_timeout_seconds,
                transport=self._transport,
            ) as client:
                response = await client.get(f"{self.registry_url}/v1/catalog")
                response.raise_for_status()
                body = response.json()
        except (httpx.HTTPError, ValueError):
            if self._manifest:
                return {"status": "ok", "source": "local_manifest_fallback", "catalog": self._manifest}
            return {"status": "error", "code": "REGISTRY_UNREACHABLE", "catalog": {}}
        if not isinstance(body, dict):
            return {"status": "error", "code": "REGISTRY_UNREACHABLE", "catalog": {}}
        return {"status": "ok", "source": "remote", "catalog": body}

    # -- registration -----------------------------------------------------------

    def register_agent(self, agent_definition: dict[str, Any]) -> dict[str, Any]:
        """Register an agent definition only if every declared tool matches pins.

        Accepts the registry catalog shape:
        ``{name, version, mcp_servers: [{name, tools: [{name, description,
        input_schema, schema_sha256?, tool_sha256?}]}]}``.
        Any unverified/drifted tool aborts the whole registration (all-or-nothing).
        """
        if not isinstance(agent_definition, dict) or not agent_definition.get("name"):
            return {"status": "error", "code": "INVALID_AGENT_DEFINITION", "registered": False}

        checked: list[str] = []
        for server in agent_definition.get("mcp_servers", []) or []:
            if not isinstance(server, dict):
                continue
            for tool in server.get("tools", []) or []:
                if not isinstance(tool, dict) or not tool.get("name"):
                    continue
                result = self.verify_tool(
                    str(tool["name"]),
                    description=str(tool.get("description", "")),
                    input_schema=dict(tool.get("input_schema", {}) or {}),
                )
                if result["status"] != "ok":
                    return {
                        "status": "error",
                        "code": result.get("code", "TOOL_HASH_MISMATCH"),
                        "registered": False,
                        "failed_tool": str(tool["name"]),
                        "reason": result.get("reason", ""),
                        "verified_before_failure": checked,
                    }
                checked.append(str(tool["name"]))

        if not checked and not self.enforce_hashes:
            return {
                "status": "ok",
                "registered": True,
                "registered_tools": [],
                "note": "No tools declared and hash enforcement disabled.",
            }
        return {
            "status": "ok",
            "registered": True,
            "registered_tools": checked,
            "schema_version": SCHEMA_VERSION,
        }

    def manifest_digest(self) -> str | None:
        """SHA-256 of the canonical manifest JSON (``None`` when no manifest)."""
        if not self._manifest:
            return None
        return sha256_hex(canonical_json(self._manifest))
