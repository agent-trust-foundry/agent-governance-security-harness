"""Phase 2 Wave 3: drop-in SpireWorkloadIdentityProvider over the SPIRE Agent socket.

The provider talks to the SPIRE Agent Workload API (``SPIFFE_ENDPOINT_SOCKET``,
e.g. ``unix:///run/spire/sockets/agent/agent.sock``). All verification is done
locally and fails closed: JWT-SVIDs are validated against the trust bundle JWKS
and X.509-SVID chains against the trust bundle root CAs.

For Windows dev/test environments (no SPIRE agent), a ``WorkloadClient`` can be
injected so the identity contract is exercised without a real Unix socket.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

import jwt
from cryptography import x509
from cryptography.x509 import load_pem_x509_certificate
from jwt import PyJWK

from app.identity import DelegationAttenuationError, IdentityError, IdentityProvider
from app.schemas import DelegationScope, IdentityClaims

DEFAULT_SPIFFE_SOCKET = "unix:///run/spire/sockets/agent/agent.sock"


class WorkloadClient(Protocol):
    """Duck-typed SPIRE Workload API surface used by the provider."""

    def fetch_jwt_svid(self, audience: str) -> str:
        """Return a serialized JWT-SVID for the given audience."""

    def fetch_x509_svid(self) -> tuple[bytes, list[bytes]]:
        """Return ``(leaf_pem, intermediate_pems)`` for the workload's X.509-SVID."""

    def fetch_trust_bundle_pem(self) -> bytes:
        """Return the PEM bundle of trusted root CAs."""

    def fetch_jwks(self) -> dict[str, Any]:
        """Return the trust bundle JWT signing keys in JWKS format."""


class SpireWorkloadIdentityProvider(IdentityProvider):
    """IdentityProvider backed by the SPIRE Agent Workload API (fail-closed)."""

    def __init__(
        self,
        *,
        socket: str | None = None,
        trust_domain: str = "ai-gov.local",
        jwt_audience: str = "ai-gov",
        client: WorkloadClient | None = None,
    ) -> None:
        self._socket = (
            socket if socket is not None
            else os.getenv("SPIFFE_ENDPOINT_SOCKET", "").strip()
        )
        self._trust_domain = trust_domain
        self._jwt_audience = jwt_audience
        self._client = client
        self._jwks: dict[str, PyJWK] | None = None

    @property
    def socket(self) -> str:
        return self._socket

    @property
    def trust_domain(self) -> str:
        return self._trust_domain

    def readiness(self) -> dict[str, Any]:
        """Non-raising probe so callers can fail closed without exceptions."""
        if self._client is None and not self._socket:
            return {
                "status": "error",
                "code": "SPIFFE_ENDPOINT_SOCKET_NOT_CONFIGURED",
                "message": (
                    "Set SPIFFE_ENDPOINT_SOCKET (e.g. unix:///run/spire/sockets/"
                    "agent/agent.sock) and install the spiffe SDK to enable SPIRE."
                ),
            }
        return {"status": "ok", "code": "READY", "socket": self._socket or "injected"}

    def _workload_client(self) -> WorkloadClient:
        if self._client is not None:
            return self._client
        if not self._socket:
            raise IdentityError(
                "SPIFFE_ENDPOINT_SOCKET is not configured; refusing to mint SVIDs "
                "without a Workload API socket (fail-closed)."
            )
        if not self._socket.startswith("unix://"):
            raise IdentityError(f"Unsupported SPIFFE_ENDPOINT_SOCKET scheme: {self._socket!r}")
        return _SpireSdkWorkloadClient(self._socket)

    def make_spiffe_id(self, agent_name: str, env: str) -> str:
        return f"spiffe://{self._trust_domain}/ns/{env}/agent/{agent_name}"

    # ------------------------------------------------------------------
    # JWT-SVIDs
    # ------------------------------------------------------------------

    def _keys_by_kid(self) -> dict[str, PyJWK]:
        """Parse the trust bundle JWKS once, keyed by ``kid``."""
        if self._jwks is None:
            jwks = self._workload_client().fetch_jwks()
            keyed: dict[str, Any] = {}
            try:
                raw_keys = jwks["keys"]
                for raw in raw_keys:
                    jwk = PyJWK(raw)
                    kid = raw.get("kid")
                    if kid:
                        keyed[str(kid)] = jwk.key
            except Exception as exc:  # noqa: BLE001 - normalize all JWKS parse failures
                raise IdentityError(f"Invalid SPIRE trust bundle JWKS: {exc}") from exc
            if not keyed:
                raise IdentityError("SPIRE trust bundle JWKS has no keyed keys.")
            self._jwks = keyed
        return self._jwks

    def _verification_key(self, jwt_token: str) -> Any:
        """Select the bundle key matching the token's ``kid`` (fail-closed)."""
        try:
            header = jwt.get_unverified_header(jwt_token)
        except jwt.PyJWTError as exc:
            raise IdentityError(f"Malformed SPIRE JWT-SVID header: {exc}") from exc

        kid = header.get("kid")
        if not kid:
            raise IdentityError(
                "SPIRE JWT-SVID header is missing a kid claim (fail-closed)."
            )
        jwk = self._keys_by_kid().get(str(kid))
        if jwk is None:
            raise IdentityError(f"No key with kid {kid!r} in SPIRE trust bundle.")
        return jwk

    def verify_svid(self, jwt_token: str) -> IdentityClaims:
        algorithms = ["ES256", "RS256", "RS512", "EdDSA"]
        try:
            payload = jwt.decode(
                jwt_token,
                self._verification_key(jwt_token),
                algorithms=algorithms,
                audience=self._jwt_audience,
                options={"require": ["exp", "iat", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise IdentityError(f"Invalid or expired SPIRE JWT-SVID: {exc}") from exc

        spiffe_id = str(payload.get("sub", ""))
        expected_prefix = f"spiffe://{self._trust_domain}/"
        if not spiffe_id.startswith(expected_prefix):
            raise IdentityError(f"JWT-SVID sub {spiffe_id!r} is outside trust domain.")

        exp_ts = payload.get("exp")
        if not isinstance(exp_ts, (int, float)):
            raise IdentityError("Missing numeric exp claim in JWT-SVID")

        return IdentityClaims(
            spiffe_id=spiffe_id,
            parent_spiffe_id=payload.get("parent_spiffe_id"),
            tenant_id=str(payload.get("tenant_id", "local")),
            svid_jti=str(payload.get("jti", "")),
            svid_expires_at=datetime.fromtimestamp(exp_ts, tz=timezone.utc),
            auth_claims={
                k: v for k, v in payload.items()
                if k not in {"sub", "iss", "aud", "exp", "iat"}
            },
        )

    def mint_svid(
        self,
        agent_name: str,
        env: str,
        parent_claims: IdentityClaims | None = None,
        tenant_id: str = "local",
        ttl_seconds: int = 900,
    ) -> tuple[str, IdentityClaims]:
        """Fetch the workload's own JWT-SVID from the SPIRE Agent and verify it.

        SPIRE only ever returns SVIDs for the workload's registered identity, so
        a mismatch between the requested and returned identity fails closed.
        """
        token = self._workload_client().fetch_jwt_svid(self._jwt_audience)
        claims = self.verify_svid(token)

        expected_sub = self.make_spiffe_id(agent_name, env)
        if claims.spiffe_id != expected_sub:
            raise IdentityError(
                f"Workload API returned SVID for {claims.spiffe_id!r}; "
                f"requested identity was {expected_sub!r} (fail-closed)."
            )
        if claims.svid_expires_at <= datetime.now(timezone.utc):
            raise IdentityError("SPIRE Workload API returned an already-expired SVID.")
        return token, claims

    # ------------------------------------------------------------------
    # X.509-SVIDs
    # ------------------------------------------------------------------

    def fetch_x509_identity(self) -> IdentityClaims:
        """Fetch and cryptographically verify the workload X.509-SVID chain."""
        leaf_pem, intermediate_pems = self._workload_client().fetch_x509_svid()
        roots_pem = self._workload_client().fetch_trust_bundle_pem()
        leaf = verify_x509_svid_chain(
            leaf_pem,
            intermediate_pems,
            roots_pem,
            trust_domain=self._trust_domain,
        )
        not_after = leaf.not_valid_after_utc
        uris = _uri_sans(leaf)
        spiffe_id = next(
            (str(u) for u in uris if str(u).startswith(f"spiffe://{self._trust_domain}/")), ""
        )
        if not spiffe_id:
            raise IdentityError(
                f"X.509-SVID URI SAN is outside trust domain {self._trust_domain!r}: {uris}"
            )
        return IdentityClaims(
            spiffe_id=spiffe_id,
            parent_spiffe_id=None,
            tenant_id="local",
            svid_jti=f"x509-{leaf.serial_number:x}",
            svid_expires_at=not_after,
            auth_claims={"svid_type": "x509", "serial_number": f"{leaf.serial_number:x}"},
        )

    # ------------------------------------------------------------------
    # Delegation attenuation (identical monotonic rules as the local provider)
    # ------------------------------------------------------------------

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
                f"child_budget_usd ({child_budget_usd}) exceeds parent "
                f"max_budget_usd ({parent.max_budget_usd})."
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


def verify_x509_svid_chain(
    leaf_pem: bytes,
    intermediate_pems: list[bytes],
    roots_pem: bytes,
    *,
    trust_domain: str,
    now: datetime | None = None,
) -> x509.Certificate:
    """Validate an X.509-SVID chain against PEM root CAs; fail closed on any error."""
    now = now or datetime.now(timezone.utc)
    try:
        leaf = load_pem_x509_certificate(leaf_pem)
        intermediates = [load_pem_x509_certificate(pem) for pem in intermediate_pems]
        roots = _parse_pem_certificates(roots_pem)
    except Exception as exc:  # noqa: BLE001 - normalize PEM parse failures
        raise IdentityError(f"Malformed X.509 material: {exc}") from exc

    if not roots:
        raise IdentityError("Trust bundle contains no trusted root CAs (fail-closed).")

    if leaf.not_valid_before_utc > now or leaf.not_valid_after_utc <= now:
        raise IdentityError("X.509-SVID is outside its validity window.")

    try:
        basic_constraints = leaf.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
    except x509.ExtensionNotFound:
        basic_constraints = None
    if basic_constraints is not None and basic_constraints.ca:
        raise IdentityError("Leaf X.509-SVID must not be a CA certificate.")

    uris = _uri_sans(leaf)
    if not uris:
        raise IdentityError("X.509-SVID is missing the SPIFFE URI SAN.")
    spiffe_id = next(
        (str(u) for u in uris if str(u).startswith(f"spiffe://{trust_domain}/")), ""
    )
    if not spiffe_id:
        raise IdentityError(
            f"X.509-SVID URI SAN is outside trust domain {trust_domain!r}: {list(uris)}"
        )

    chain = [leaf] + intermediates
    for i in range(len(chain) - 1):
        # chain[i] must be directly issued by chain[i+1].
        try:
            chain[i].verify_directly_issued_by(chain[i + 1])
        except Exception as exc:  # noqa: BLE001 - normalize signature/authority failures
            raise IdentityError(
                f"X.509-SVID chain broken at depth {i}: {exc}"
            ) from exc

    top = chain[-1]
    for root in roots:
        # verify_directly_issued_by raises on mismatch, not returns False.
        try:
            top.verify_directly_issued_by(root)
        except Exception:  # noqa: BLE001 - try next trusted root
            continue
        return leaf
    raise IdentityError("No trusted root in the bundle issued the X.509-SVID chain.")


def _uri_sans(cert: x509.Certificate) -> list[str]:
    """Extract URI SANs via the stable cryptography Extensions API."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [str(uri) for uri in san.get_values_for_type(x509.UniformResourceIdentifier)]


def _parse_pem_certificates(bundle_pem: bytes) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    marker = b"-----BEGIN CERTIFICATE-----"
    remainder = bundle_pem
    while True:
        start = remainder.find(marker)
        if start == -1:
            break
        end = remainder.find(b"-----END CERTIFICATE-----", start)
        if end == -1:
            raise IdentityError("Truncated PEM certificate in trust bundle.")
        block = remainder[start : end + len(b"-----END CERTIFICATE-----")] + b"\n"
        certs.append(load_pem_x509_certificate(block))
        remainder = remainder[end + len(b"-----END CERTIFICATE-----") :]
    return certs


class _SpireSdkWorkloadClient:
    """Production Workload API adapter (requires the ``spiffe`` SDK at call time).

    Never instantiated eagerly; construction here is lazy so Windows dev boxes
    without SPIRE only fail when a real fetch is attempted.
    """

    def __init__(self, socket: str) -> None:
        self._socket = socket

    def _sdk(self) -> Any:
        try:
            import spiffe.s2g.workload_api as _sdk_mod  # noqa: PLC0415
        except ImportError as exc:
            raise IdentityError(
                "spiffe SDK is not installed; SPIRE Workload API access is disabled "
                "(fail-closed). Install the `spiffe` package or inject a WorkloadClient."
            ) from exc
        return _sdk_mod

    def fetch_jwt_svid(self, audience: str) -> str:
        sdk = self._sdk()
        try:
            with sdk.WorkloadAPIClient() as client:
                svids = client.fetch_jwt_svid(audience=audience)
                if not svids:
                    raise IdentityError("SPIRE Workload API returned no JWT-SVIDs.")
                return svids[0].token.decode() if isinstance(svids[0].token, bytes) else svids[0].token
        except IdentityError:
            raise
        except Exception as exc:  # noqa: BLE001 - normalize SDK/gRPC failures
            raise IdentityError(f"SPIRE Workload API JWT-SVID fetch failed: {exc}") from exc

    def fetch_x509_svid(self) -> tuple[bytes, list[bytes]]:
        sdk = self._sdk()
        try:
            with sdk.WorkloadAPIClient() as client:
                svids = client.fetch_x509_svid()
                if not svids:
                    raise IdentityError("SPIRE Workload API returned no X.509-SVIDs.")
                svid = svids[0]
                leaf = svid.chain[0]
                intermediates = list(svid.chain[1:])
                return leaf, intermediates
        except IdentityError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise IdentityError(f"SPIRE Workload API X.509-SVID fetch failed: {exc}") from exc

    def fetch_trust_bundle_pem(self) -> bytes:
        sdk = self._sdk()
        try:
            with sdk.WorkloadAPIClient() as client:
                bundle = client.fetch_x509_bundle()
                if not bundle:
                    raise IdentityError("SPIRE Workload API returned an empty trust bundle.")
                return bundle[0].root_cas if bundle[0].root_cas else b""
        except IdentityError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise IdentityError(f"SPIRE Workload API bundle fetch failed: {exc}") from exc

    def fetch_jwks(self) -> dict[str, Any]:
        sdk = self._sdk()
        try:
            with sdk.WorkloadAPIClient() as client:
                bundle = client.fetch_jwt_bundle()
                if not bundle or not bundle[0].jwt_signing_keys:
                    raise IdentityError("SPIRE Workload API returned no JWT signing keys.")
                import json
                return json.loads(bundle[0].jwt_signing_keys)
        except IdentityError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise IdentityError(f"SPIRE Workload API JWKS fetch failed: {exc}") from exc
