package agent.authz

import rego.v1

# Default-deny fail-closed contract matching OpaAuthzInput / OpaAuthzDecision (schema v1.0).
# Rego default values must be ground literals (no rule references or variables).
default allow := {
    "schema_version": "1.0",
    "allow": false,
    "decision_id": "unknown",
    "reason_code": "DEFAULT_DENY",
    "rule_id": "agent.authz.default_deny",
    "obligations": {
        "redact_fields": [],
        "require_hitl": false,
        "max_tokens_cap": null,
        "route_tier": null,
    },
    "ttl_seconds": 0,
}

decision_id := input.context.decision_id if {
    input.context.decision_id
} else := "unknown"

default_obligations := {
    "redact_fields": [],
    "require_hitl": false,
    "max_tokens_cap": null,
    "route_tier": null,
}

sensitive_path_substrings := [
    "/etc/shadow",
    "/etc/passwd",
    ".ssh/",
    "id_rsa",
    "svid_ed25519.pem",
    ".env",
]

hard_budget_usd := 2.50
downshift_budget_usd := 0.50
hitl_budget_usd := 1.00
max_allowed_depth := 3

# Collect deterministic deny reasons.
deny_reasons contains {"code": "INVALID_SCHEMA_VERSION", "rule": "agent.authz.schema_version"} if {
    input.schema_version != "1.0"
}

deny_reasons contains {"code": "MISSING_SPIFFE_IDENTITY", "rule": "agent.authz.spiffe_required"} if {
    not startswith(input.identity.spiffe_id, "spiffe://")
}

deny_reasons contains {"code": "DELEGATION_DEPTH_EXCEEDED", "rule": "agent.authz.max_depth"} if {
    input.delegation.depth > max_allowed_depth
}

deny_reasons contains {"code": "DELEGATION_DEPTH_EXCEEDED", "rule": "agent.authz.parent_max_depth"} if {
    input.delegation.depth > input.delegation.max_depth
}

deny_reasons contains {"code": "HARD_BUDGET_EXCEEDED", "rule": "agent.authz.hard_suspension"} if {
    input.context.spent_usd >= hard_budget_usd
}

deny_reasons contains {"code": "DELEGATION_BUDGET_EXCEEDED", "rule": "agent.authz.budget_cap"} if {
    input.context.spent_usd >= input.delegation.max_budget_usd
}

deny_reasons contains {"code": "TOOL_NOT_IN_DELEGATION_SCOPE", "rule": "agent.authz.deny_unscoped_tool"} if {
    input.action.hook == "before_tool"
    input.action.tool_name != null
    not input.action.tool_name in input.delegation.allowed_tools
}

deny_reasons contains {"code": "SENSITIVE_PATH_BLOCKED", "rule": "agent.authz.deny_sensitive_path"} if {
    input.action.hook == "before_tool"
    args_str := lower(json.marshal(input.action.redacted_args))
    some marker in sensitive_path_substrings
    contains(args_str, marker)
}

deny_reasons contains {"code": "CRITICAL_RISK_DENIED", "rule": "agent.authz.deny_critical_risk"} if {
    input.action.risk_tier == "critical"
}

# Pick deterministic first denial if any exist.
first_deny := reason if {
    sorted := sort([sprintf("%s|%s", [r.code, r.rule]) | some r in deny_reasons])
    count(sorted) > 0
    parts := split(sorted[0], "|")
    reason := {"code": parts[0], "rule": parts[1]}
}

computed_route_tier := "downshift" if {
    input.context.spent_usd >= downshift_budget_usd
} else := "primary"

requires_hitl := true if {
    input.context.spent_usd >= hitl_budget_usd
} else := true if {
    input.action.hook == "before_tool"
    input.action.tool_name == "write_policy_report"
} else := false

allow := {
    "schema_version": "1.0",
    "allow": false,
    "decision_id": decision_id,
    "reason_code": first_deny.code,
    "rule_id": first_deny.rule,
    "obligations": default_obligations,
    "ttl_seconds": 0,
} if {
    count(deny_reasons) > 0
}

allow := {
    "schema_version": "1.0",
    "allow": true,
    "decision_id": decision_id,
    "reason_code": "POLICY_ALLOW",
    "rule_id": "agent.authz.allow_scoped_action",
    "obligations": {
        "redact_fields": [],
        "require_hitl": requires_hitl,
        "max_tokens_cap": null,
        "route_tier": computed_route_tier,
    },
    "ttl_seconds": 60,
} if {
    count(deny_reasons) == 0
    input.action.hook in ["before_model", "before_tool"]
}
