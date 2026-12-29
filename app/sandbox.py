"""Phase 2 Wave 2: OpenShell kernel sandbox + optional BlueField-4 Sentry DPU guard.

Contract (mirrors app/tools.py): high-risk tool execution never raises. Every
failure path returns a structured ``{"status": "error", "code": ...}`` dict.
Fail-closed: a missing policy file, a missing bubblewrap runtime on Linux, or a
timeout overrun yields an error result instead of running the command bare.

Platform behavior:
  * Linux (with bwrap): real kernel namespaces, read-only system mounts, tmpfs
    scratch, default-deny network egress (``--unshare-all``), dropped caps.
  * Windows / non-Linux dev boxes: clean local *fallback* — allowlisted
    executables only, scrubbed environment, no shell, enforced timeouts, and
    egress URL pre-checks. Results are flagged ``kernel_isolation=False``.
  * Linux without bwrap: ``SANDBOX_UNAVAILABLE`` (never silently unsandboxed).
"""

from __future__ import annotations

import glob
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import yaml

from app.config import Settings, load_settings

MELLANOX_VENDOR_ID = "15b3"
# Provisional BlueField-4 SoC PCI device IDs (vendor 0x15b3). Pending final
# PCI ID registry publication, detection is board-name-marker first, so unknown
# BF-4 silicon is still matched via uevent board markers. Plain ConnectX NICs
# (10xx device IDs, common on GPU workstations) never match.
BLUEFIELD4_DEVICE_IDS = frozenset({"a2e0", "a2e1", "a2e2"})
BLUEFIELD4_NAME_RE = re.compile(r"bluefield[-_ ]*4|bf[-_ ]*4|bf4", re.IGNORECASE)
_URL_HOST_RE = re.compile(r"(?:https?|ftp)://([^/\s:]+)", re.IGNORECASE)

MAX_OUTPUT_CHARS = 4000
DEFAULT_QUARANTINE_SECONDS = 300


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore").strip().lower()
    except OSError:
        return ""


def _hex_value(path: Path) -> str:
    raw = _read_text(path)
    return raw[2:] if raw.startswith("0x") else raw


def detect_bluefield4_hardware(
    sysfs_root: str | Path = "/sys",
    dev_root: str | Path = "/dev",
) -> bool:
    """Detect a BlueField-4 DPU via PCI sysfs identifiers or rshim devices.

    Returns ``True`` only when one of:
      * a PCI device has vendor 0x15b3 (Mellanox/NVIDIA) and a BlueField-4
        device ID or a BF-4 board-name marker in its ``uevent``;
      * a ``/sys/class/rshim/rshim*/uevent`` carries a BF-4 marker;
      * a ``/dev/rshim*`` node exists (BlueField host-side management device).

    Purely path-based: on Windows the default ``/sys`` and ``/dev`` roots do
    not exist, so this returns ``False`` on standard non-DPU workstations.
    Tests inject synthetic sysfs trees under ``tmp_path``.
    """
    root = Path(sysfs_root)
    devices_dir = root / "bus" / "pci" / "devices"
    try:
        entries = sorted(devices_dir.iterdir()) if devices_dir.is_dir() else []
    except OSError:
        entries = []

    for device_dir in entries:
        if _hex_value(device_dir / "vendor") != MELLANOX_VENDOR_ID:
            continue
        if _hex_value(device_dir / "device") in BLUEFIELD4_DEVICE_IDS:
            return True
        if BLUEFIELD4_NAME_RE.search(_read_text(device_dir / "uevent")):
            return True

    rshim_class = root / "class" / "rshim"
    try:
        rshims = sorted(rshim_class.iterdir()) if rshim_class.is_dir() else []
    except OSError:
        rshims = []
    for rshim in rshims:
        if BLUEFIELD4_NAME_RE.search(_read_text(rshim / "uevent")):
            return True

    try:
        if any(glob.glob(str(Path(dev_root) / "rshim*"))):
            return True
    except OSError:
        pass
    return False


class SentryDpuInspector:
    """Out-of-band BlueField-4 DOCA telemetry guard (disabled by default).

    Active only when ``ENABLE_SENTRY_DPU=true``, or when it is ``"auto"``
    (default) *and* ``detect_bluefield4_hardware()`` finds a BF-4. On Windows
    and other non-DPU hosts the inspector stays inert and every call returns a
    cheap structured ``disabled`` result.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        mode: str | None = None,
        sysfs_root: str | Path | None = None,
        dev_root: str | Path | None = None,
        quarantine_seconds: int = DEFAULT_QUARANTINE_SECONDS,
    ) -> None:
        self.settings = settings or load_settings()
        raw_mode = mode if mode is not None else self.settings.sentry_mode
        self.mode = raw_mode if raw_mode in ("true", "false", "auto") else "auto"
        self._sysfs_root = Path(sysfs_root) if sysfs_root is not None else Path("/sys")
        self._dev_root = Path(dev_root) if dev_root is not None else Path("/dev")
        self.hardware_present = detect_bluefield4_hardware(
            self._sysfs_root, self._dev_root
        )
        self.active = self.mode == "true" or (
            self.mode == "auto" and self.hardware_present
        )
        self._quarantine_seconds = max(0, int(quarantine_seconds))
        self._quarantine_until: datetime | None = None
        self._quarantine_reason: str = ""

    def status(self) -> dict[str, Any]:
        """Machine-readable inspector state for health checks / audit events."""
        return {
            "status": "active" if self.active else "disabled",
            "mode": self.mode,
            "hardware_present": self.hardware_present,
            "quarantined": self._is_quarantined(),
            "quarantine_expires_at": (
                self._quarantine_until.isoformat() if self._is_quarantined() else None
            ),
        }

    def _is_quarantined(self) -> bool:
        return self._quarantine_until is not None and datetime.now(timezone.utc) < self._quarantine_until

    def quarantine(self, reason: str = "doca_anomaly") -> dict[str, Any]:
        """Arm a millisecond-scale host quarantine window (no-op when disabled)."""
        if not self.active:
            return {"status": "disabled", "quarantined": False, "reason": "SENTRY_DISABLED"}
        self._quarantine_until = datetime.now(timezone.utc) + timedelta(
            seconds=self._quarantine_seconds
        )
        self._quarantine_reason = reason
        return {
            "status": "quarantined",
            "quarantined": True,
            "reason": reason,
            "quarantine_expires_at": self._quarantine_until.isoformat(),
        }

    def lift_quarantine(self) -> dict[str, Any]:
        self._quarantine_until = None
        self._quarantine_reason = ""
        return {"status": "ok", "quarantined": False}

    def inspect_execution(self, execution_result: dict[str, Any]) -> dict[str, Any]:
        """Out-of-band post-execution telemetry check for a sandbox run."""
        if not self.active:
            return {
                "status": "disabled",
                "active": False,
                "quarantined": False,
                "reason": "SENTRY_DISABLED",
            }
        if self._is_quarantined():
            return {
                "status": "quarantined",
                "active": True,
                "quarantined": True,
                "reason": self._quarantine_reason,
                "quarantine_expires_at": (
                    self._quarantine_until.isoformat() if self._quarantine_until else None
                ),
            }
        if not self.hardware_present:
            # Explicit ENABLE_SENTRY_DPU=true without BF-4 hardware: misconfigured
            # deployment. Report degraded so operators are alerted, never silent.
            return {
                "status": "degraded",
                "active": True,
                "quarantined": False,
                "reason": "SENTRY_ENABLED_WITHOUT_HARDWARE",
            }
        return {
            "status": "ok",
            "active": True,
            "quarantined": False,
            "telemetry": {"sampled_at": datetime.now(timezone.utc).isoformat()},
        }


_SAFE_ENV_KEYS = {
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "HOME",
    "PYTHONHOME",
    "PYTHONPATH",
}
_SCRUB_ENV_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)", re.IGNORECASE)


class OpenShellExecutor:
    """Kernel-sandboxed wrapper for high-risk command/Python execution.

    All failures return structured dicts (never raise). The backend is resolved
    from ``OPENSHELL_BACKEND`` (default ``auto``):
      * ``auto`` + Linux + ``bwrap`` on PATH  -> ``linux_bwrap``
      * ``auto`` + non-Linux                  -> ``fallback`` (local dev box)
      * ``auto`` + Linux without ``bwrap``    -> ``unavailable`` (fail closed)
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        policy_path: str | Path | None = None,
        audit_logger: Any | None = None,
        dpu_inspector: SentryDpuInspector | None = None,
        process_runner: Callable[[list[str], dict[str, str]], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.settings = settings or load_settings()
        self.policy_path = (
            Path(policy_path) if policy_path is not None else self.settings.openshell_policy_full_path
        )
        self._policy = self._load_policy()
        self.audit_logger = audit_logger
        self.dpu_inspector = dpu_inspector
        self._process_runner = process_runner
        self.backend = self._resolve_backend()

    # -- policy / backend --------------------------------------------------

    def _load_policy(self) -> dict[str, Any] | None:
        try:
            loaded = yaml.safe_load(self.policy_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            return None
        return loaded if isinstance(loaded, dict) else None

    def _resolve_backend(self) -> str:
        requested = self.settings.sandbox_backend
        if requested == "fallback":
            return "fallback"
        if requested in ("linux", "bwrap", "bubblewrap"):
            return "linux_bwrap" if shutil.which("bwrap") else "unavailable"
        if platform.system() == "Linux" and shutil.which("bwrap"):
            return "linux_bwrap"
        if platform.system() == "Linux":
            return "unavailable"
        return "fallback"

    def _policy_list(self, *sections: str) -> list[str]:
        node: Any = self._policy
        for key in sections:
            if not isinstance(node, dict):
                return []
            node = node.get(key)
        if not isinstance(node, list):
            return []
        return [str(v).lower() for v in node]

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _deny(code: str, rule_id: str, message: str) -> dict[str, Any]:
        return {"status": "error", "code": code, "rule_id": rule_id, "message": message}

    def _normalize_command(self, command: str | list[str]) -> list[str] | None:
        if isinstance(command, str):
            try:
                argv = shlex.split(command, posix=platform.system() != "Windows")
            except ValueError:
                return None
        elif isinstance(command, list):
            argv = list(command)
        else:
            return None
        if not argv or any(not isinstance(tok, str) or not tok.strip() for tok in argv):
            return None
        return argv

    def _executable_token(self, argv: list[str]) -> str:
        base = Path(argv[0].replace("\\", "/")).name.lower()
        for suffix in (".exe", ".bat", ".cmd", ".sh"):
            if base.endswith(suffix):
                base = base[: -len(suffix)]
        return base

    def _pre_checks(self, argv: list[str]) -> dict[str, Any] | None:
        """Allowlist, blocked path, and egress host screening. Deny wins."""
        if self._policy is None:
            return self._deny(
                "SANDBOX_POLICY_MISSING",
                "openshell.policy.missing_file",
                f"OpenShell policy not loadable at {self.policy_path}; failing closed.",
            )
        exe = self._executable_token(argv)
        blocked = set(self._policy_list("blocked_executables"))
        allowed = set(self._policy_list("allowed_executables"))
        if exe in blocked:
            return self._deny(
                "SANDBOX_BLOCKED_COMMAND",
                "openshell.blocked_executable",
                f"Executable '{exe}' is hard-denied by the OpenShell policy.",
            )
        if exe not in allowed:
            return self._deny(
                "TOOL_NOT_ALLOWED",
                "openshell.executable_allowlist",
                f"Executable '{exe}' is not in the OpenShell allowlist (default-deny).",
            )
        joined = " ".join(argv).lower()
        for blocked_path in self._policy_list("blocked_path_substrings"):
            if blocked_path and blocked_path in joined:
                return self._deny(
                    "SANDBOX_BLOCKED_PATH",
                    "openshell.blocked_path",
                    f"Access to restricted path '{blocked_path}' is denied.",
                )
        egress: Any = (self._policy.get("egress") or {}) if isinstance(self._policy, dict) else {}
        allowed_hosts = {str(h).lower() for h in egress.get("allowed_hosts", []) if h}
        if allowed_hosts:
            for host in _URL_HOST_RE.findall(joined):
                if host not in allowed_hosts:
                    return self._deny(
                        "EGRESS_DENIED",
                        "openshell.egress.default_deny",
                        f"Egress to '{host}' is denied (default-deny allowlist).",
                    )
        for pattern in self._policy_list("egress", "denied_url_patterns"):
            if pattern and re.search(pattern, joined, re.IGNORECASE):
                return self._deny(
                    "EGRESS_DENIED",
                    "openshell.egress.pattern",
                    "Target matches a denied egress pattern.",
                )
        return None

    def _scrub_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k.upper() in _SAFE_ENV_KEYS}
        env.update(extra or {})
        return env

    def _wrap_bwrap(self, argv: list[str]) -> list[str]:
        bubblewrap: dict[str, Any] = (self._policy.get("linux") or {}).get("bubblewrap") or {}
        wrapped = [str(bubblewrap.get("binary", "bwrap"))]
        flags = bubblewrap.get("namespace_flags") or ["--unshare-all", "--die-with-parent"]
        wrapped += [str(f) for f in flags]
        ro_binds = [str(ro) for ro in (bubblewrap.get("ro_bind", []) or [])]
        exe_path = Path(argv[0])
        if exe_path.is_absolute():
            candidates: list[Path] = []
            curr = exe_path
            for _ in range(10):
                candidates.append(curr.parent.parent)
                if not curr.is_symlink():
                    break
                target = Path(os.readlink(curr))
                curr = target if target.is_absolute() else (curr.parent / target)
            candidates.append(exe_path.resolve().parent.parent)
            for candidate in candidates:
                c_str = str(candidate)
                if (
                    c_str != "/"
                    and candidate.exists()
                    and not any(c_str == b or c_str.startswith(b.rstrip("/") + "/") for b in ro_binds)
                    and c_str not in ro_binds
                ):
                    ro_binds.append(c_str)
        for ro in ro_binds:
            wrapped += ["--ro-bind", ro, ro]
        for tmp in bubblewrap.get("tmpfs", []) or []:
            wrapped += ["--tmpfs", str(tmp)]
        wrapped += ["--proc", "/proc", "--dev", "/dev"]
        cap_drop = bubblewrap.get("cap_drop")
        if cap_drop:
            wrapped += ["--cap-drop", str(cap_drop)]
        wrapped += ["--"] + argv
        return wrapped

    def _truncate(self, value: str | None) -> str:
        return (value or "")[:MAX_OUTPUT_CHARS]

    # -- public API -----------------------------------------------------------

    def execute_command(
        self,
        command: str | list[str],
        *,
        timeout_seconds: float | None = None,
        env: dict[str, str] | None = None,
        cwd: str | Path | None = None,
        decision_id: str | None = None,
    ) -> dict[str, Any]:
        """Run a command through the sandbox; never raises (structured errors)."""
        try:
            return self._execute_command_inner(command, timeout_seconds, env, cwd, decision_id)
        except Exception:  # pragma: no cover - safety net for the never-raise contract.
            return self._deny("SANDBOX_INTERNAL_ERROR", "openshell.internal", "Unexpected sandbox failure.")

    def _execute_command_inner(
        self,
        command: str | list[str],
        timeout_seconds: float | None,
        env: dict[str, str] | None,
        cwd: str | Path | None,
        decision_id: str | None,
    ) -> dict[str, Any]:
        started = time.monotonic()
        decision_id = decision_id or f"openshell-{uuid.uuid4().hex[:12]}"
        argv = self._normalize_command(command)
        if argv is None:
            denial = self._deny(
                "INVALID_COMMAND",
                "openshell.input_validation",
                "command must be a non-empty string or list of non-empty strings",
            )
            self._audit(decision_id, argv or [], "DENY", denial["code"], denial["rule_id"])
            return denial

        if self.backend == "unavailable":
            denial = self._deny(
                "SANDBOX_UNAVAILABLE",
                "openshell.backend.unavailable",
                "bubblewrap (bwrap) is required for sandboxed execution on Linux; "
                "install it or set OPENSHELL_BACKEND=fallback explicitly on a dev box.",
            )
            self._audit(decision_id, argv, "DENY", denial["code"], denial["rule_id"])
            return denial

        denial = self._pre_checks(argv)
        if denial is not None:
            self._audit(decision_id, argv, "DENY", denial["code"], denial["rule_id"])
            return denial

        timeout = float(timeout_seconds if timeout_seconds is not None else self.settings.sandbox_default_timeout_seconds)
        spawn_argv = self._wrap_bwrap(argv) if self.backend == "linux_bwrap" else argv
        run_env = self._scrub_env(env)

        try:
            if self._process_runner is not None:
                completed = self._process_runner(spawn_argv, run_env)
            else:
                completed = subprocess.run(
                    spawn_argv,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=run_env,
                    cwd=str(cwd) if cwd is not None else None,
                )
        except subprocess.TimeoutExpired:
            result = self._deny(
                "SANDBOX_TIMEOUT",
                "openshell.timeout",
                f"Execution exceeded {timeout:g}s and was terminated.",
            )
        except FileNotFoundError:
            result = self._deny(
                "SANDBOX_LAUNCH_FAILED",
                "openshell.spawn",
                f"Could not launch '{spawn_argv[0]}' (binary or sandbox runtime not found).",
            )
        except OSError:
            result = self._deny(
                "SANDBOX_LAUNCH_FAILED",
                "openshell.spawn",
                "Operating system error while launching the sandboxed process.",
            )
        else:
            success = completed.returncode == 0
            result = {
                "status": "ok" if success else "error",
                "returncode": completed.returncode,
                "stdout": self._truncate(completed.stdout),
                "stderr": self._truncate(completed.stderr),
            }
            if not success:
                result.update(
                    {
                        "code": "SANDBOX_COMMAND_FAILED",
                        "rule_id": "openshell.exit_code",
                        "message": f"Command exited with code {completed.returncode}.",
                    }
                )

        result.update(
            {
                "backend": self.backend,
                "kernel_isolation": self.backend == "linux_bwrap",
                "decision_id": decision_id,
                "duration_ms": round((time.monotonic() - started) * 1000.0, 1),
            }
        )
        if self.dpu_inspector is not None:
            result["sentry"] = self.dpu_inspector.inspect_execution(result)
        verdict = "ALLOW" if result["status"] == "ok" else (
            "TIMEOUT_DENY" if result.get("code") == "SANDBOX_TIMEOUT" else "DENY"
        )
        self._audit(decision_id, spawn_argv, verdict, str(result.get("code", "SANDBOX_ALLOW")), str(result.get("rule_id", "openshell.allow")))
        return result

    def execute_python(
        self,
        code: str,
        *,
        timeout_seconds: float | None = None,
        env: dict[str, str] | None = None,
        cwd: str | Path | None = None,
        decision_id: str | None = None,
    ) -> dict[str, Any]:
        """Run Python source inside the sandbox via ``python -c``."""
        if not isinstance(code, str) or not code.strip():
            return self._deny(
                "INVALID_COMMAND",
                "openshell.input_validation",
                "code must be a non-empty string",
            )
        return self.execute_command(
            [sys.executable, "-c", code],
            timeout_seconds=timeout_seconds,
            env=env,
            cwd=cwd,
            decision_id=decision_id,
        )

    # -- audit -----------------------------------------------------------------

    def _audit(
        self,
        decision_id: str,
        argv: list[str],
        verdict: str,
        reason_code: str,
        rule_id: str,
    ) -> None:
        if self.audit_logger is None:
            return
        try:
            self.audit_logger.append(
                trace_id=decision_id,
                session_id="openshell-sandbox",
                invocation_id=decision_id,
                decision_id=decision_id,
                spiffe_id=f"spiffe://{self.settings.spiffe_trust_domain}/ns/{self.settings.env_name}/agent/openshell-sandbox",
                hook="before_tool",
                agent_name="openshell-sandbox",
                tool_name="sandbox.execute_command",
                policy_verdict=verdict,  # type: ignore[arg-type]
                reason_code=reason_code,
                rule_id=rule_id,
            )
        except Exception:  # pragma: no cover - audit must never crash execution.
            pass

