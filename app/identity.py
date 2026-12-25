"""Pluggable SPIFFE workload identity and monotonic DelegationScope attenuation."""

from __future__ import annotations

import os
import stat
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.schemas import DelegationScope, IdentityClaims


class IdentityError(RuntimeError):
    """Raised on SVID signature, expiry, or format validation failures."""


class DelegationAttenuationError(ValueError):
    """Raised when a child DelegationScope violates monotonic attenuation rules."""


class IdentityProvider(ABC):
    """Abstract interface allowing Phase 2 drop-in SPIRE Workload API support."""

    @abstractmethod
    def mint_svid(
        self,
        agent_name: str,
        env: str,
        parent_claims: IdentityClaims | None = None,
        tenant_id: str = "local",
        ttl_seconds: int = 900,
    ) -> tuple[str, IdentityClaims]:
        """Mint a short-lived JWT-SVID for the named agent workload."""

    @abstractmethod
    def verify_svid(self, jwt_token: str) -> IdentityClaims:
        """Verify JWT-SVID signature and expiration and return IdentityClaims."""

    @abstractmethod
    def attenuate_scope(
        self,
        parent: DelegationScope,
        child_tools: list[str],
        child_budget_usd: float,
        ttl_seconds: int = 900,
    ) -> DelegationScope:
        """Create a strictly attenuated child DelegationScope."""

    def refresh_svid_for_resume(
        self,
        agent_name: str,
        env: str,
        delegation: DelegationScope,
        parent_claims: IdentityClaims | None = None,
        tenant_id: str = "local",
        ttl_seconds: int = 900,
    ) -> tuple[str, IdentityClaims]:
        """Mint a fresh SVID on session resume while verifying DelegationScope remains valid.

        Prevents resumed HITL tasks from failing on an expired 15m JWT-SVID without
        ever expanding the task's DelegationScope privileges or budget.
        """
        now = datetime.now(timezone.utc)
        if delegation.expires_at <= now:
            raise DelegationAttenuationError(
                "DelegationScope has expired; cannot refresh SVID for resumed session."
            )
        if delegation.depth > delegation.max_depth:
            raise DelegationAttenuationError(
                f"Delegation depth {delegation.depth} exceeds max_depth {delegation.max_depth}."
            )
        remaining_seconds = max(1, int((delegation.expires_at - now).total_seconds()))
        effective_ttl = min(ttl_seconds, remaining_seconds)
        return self.mint_svid(
            agent_name=agent_name,
            env=env,
            parent_claims=parent_claims,
            tenant_id=tenant_id,
            ttl_seconds=effective_ttl,
        )


class LocalEd25519IdentityProvider(IdentityProvider):
    """Phase 1 local Ed25519-signed SPIFFE-formatted JWT-SVID provider."""

    def __init__(
        self,
        private_key_path: Path,
        trust_domain: str = "ai-gov.local",
    ) -> None:
        self._private_key_path = Path(private_key_path)
        self._trust_domain = trust_domain
        self._private_key = self._load_or_create_key()
        self._public_key = self._private_key.public_key()

    def _load_or_create_key(self) -> Ed25519PrivateKey:
        if self._private_key_path.exists():
            raw = self._private_key_path.read_bytes()
            key = serialization.load_pem_private_key(raw, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise IdentityError(f"Expected Ed25519 key at {self._private_key_path}")
            return key

        self._private_key_path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self._private_key_path.write_bytes(pem)
        if os.name != "nt":
            os.chmod(self._private_key_path, stat.S_IRUSR | stat.S_IWUSR)
        return key

    def make_spiffe_id(self, agent_name: str, env: str) -> str:
        return f"spiffe://{self._trust_domain}/ns/{env}/agent/{agent_name}"

    def mint_svid(
        self,
        agent_name: str,
        env: str,
        parent_claims: IdentityClaims | None = None,
        tenant_id: str = "local",
        ttl_seconds: int = 900,
    ) -> tuple[str, IdentityClaims]:
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=ttl_seconds)
        jti = f"svid-{uuid.uuid4().hex}"
        spiffe_id = self.make_spiffe_id(agent_name, env)
        parent_id = parent_claims.spiffe_id if parent_claims else None

        payload = {
            "sub": spiffe_id,
            "iss": f"spiffe://{self._trust_domain}",
            "aud": [self._trust_domain],
            "jti": jti,
            "iat": int(now.timestamp()),
            "exp": int(expires_at.timestamp()),
            "tenant_id": tenant_id,
            "parent_spiffe_id": parent_id,
            "auth_claims": {},
        }
        token = jwt.encode(payload, self._private_key, algorithm="EdDSA")
        claims = IdentityClaims(
            spiffe_id=spiffe_id,
            parent_spiffe_id=parent_id,
            tenant_id=tenant_id,
            svid_jti=jti,
            svid_expires_at=expires_at,
            auth_claims={},
        )
        return token, claims

    def verify_svid(self, jwt_token: str) -> IdentityClaims:
        try:
            payload = jwt.decode(
                jwt_token,
                self._public_key,
                algorithms=["EdDSA"],
                audience=self._trust_domain,
                issuer=f"spiffe://{self._trust_domain}",
            )
        except jwt.PyJWTError as exc:
            raise IdentityError(f"Invalid or expired JWT-SVID: {exc}") from exc

        spiffe_id = str(payload.get("sub", ""))
        expected_prefix = f"spiffe://{self._trust_domain}/ns/"
        if not spiffe_id.startswith(expected_prefix):
            raise IdentityError(f"Unexpected SPIFFE trust domain in sub={spiffe_id!r}")

        exp_ts = payload.get("exp")
        if not isinstance(exp_ts, (int, float)):
            raise IdentityError("Missing numeric exp claim in JWT-SVID")

        return IdentityClaims(
            spiffe_id=spiffe_id,
            parent_spiffe_id=payload.get("parent_spiffe_id"),
            tenant_id=str(payload.get("tenant_id", "local")),
            svid_jti=str(payload.get("jti", "")),
            svid_expires_at=datetime.fromtimestamp(exp_ts, tz=timezone.utc),
            auth_claims=dict(payload.get("auth_claims") or {}),
        )

    def attenuate_scope(
        self,
        parent: DelegationScope,
        child_tools: list[str],
        child_budget_usd: float,
        ttl_seconds: int = 900,
    ) -> DelegationScope:
        now = datetime.now(timezone.utc)
        if parent.expires_at <= now:
            raise DelegationAttenuationError("Parent DelegationScope is already expired.")

        parent_tool_set = set(parent.allowed_tools)
        child_tool_set = set(child_tools)
        if not child_tool_set.issubset(parent_tool_set):
            forbidden = sorted(child_tool_set - parent_tool_set)
            raise DelegationAttenuationError(
                f"Cannot widen allowed_tools beyond parent scope; unauthorized: {forbidden}"
            )

        if child_budget_usd <= 0.0:
            raise DelegationAttenuationError("child_budget_usd must be > 0.")
        if child_budget_usd > parent.max_budget_usd:
            raise DelegationAttenuationError(
                f"child_budget_usd ({child_budget_usd}) exceeds parent max_budget_usd ({parent.max_budget_usd})."
            )

        next_depth = parent.depth + 1
        if next_depth > parent.max_depth:
            raise DelegationAttenuationError(
                f"Delegation depth {next_depth} exceeds max_depth {parent.max_depth}."
            )

        child_expiry = min(parent.expires_at, now + timedelta(seconds=ttl_seconds))
        return DelegationScope(
            scope_id=f"scope-{uuid.uuid4().hex[:16]}",
            parent_scope_id=parent.scope_id,
            allowed_tools=sorted(child_tool_set),
            max_budget_usd=child_budget_usd,
            depth=next_depth,
            max_depth=parent.max_depth,
            expires_at=child_expiry,
        )


def build_root_scope(
    allowed_tools: list[str],
    max_budget_usd: float = 2.50,
    max_depth: int = 3,
    ttl_seconds: int = 3600,
) -> DelegationScope:
    """Create a root DelegationScope capped at the hard-suspension ceiling."""
    now = datetime.now(timezone.utc)
    return DelegationScope(
        scope_id=f"scope-{uuid.uuid4().hex[:16]}",
        parent_scope_id=None,
        allowed_tools=sorted(set(allowed_tools)),
        max_budget_usd=min(max_budget_usd, 2.50),
        depth=0,
        max_depth=max_depth,
        expires_at=now + timedelta(seconds=ttl_seconds),
    )
