package agent.authz

import rego.v1

default allow := false
default require_approval := false

tenant_matches if {
	input.agent.is_active == true
	input.principal.tenant_id == input.request.tenant_id
	input.agent.tenant_id == input.request.tenant_id
}

tool_enabled if {
	input.tool.is_enabled == true
}

tool_permitted if {
	input.tool.name in input.agent.allowed_tools
}

is_high_risk if {
	input.tool.risk_level == "high"
}

is_approved if {
	input.approval.status == "approved"
}

require_approval if {
	tenant_matches
	tool_enabled
	tool_permitted
	is_high_risk
	not is_approved
}

allow if {
	tenant_matches
	tool_enabled
	tool_permitted
	not is_high_risk
}

allow if {
	tenant_matches
	tool_enabled
	tool_permitted
	is_high_risk
	is_approved
}

reason := "agent_inactive_or_tenant_mismatch" if {
	not tenant_matches
} else := "tool_disabled" if {
	tenant_matches
	not tool_enabled
} else := "tool_not_in_allowed_tools" if {
	tenant_matches
	tool_enabled
	not tool_permitted
} else := "high_risk_tool_requires_approval" if {
	require_approval
} else := "allowed" if {
	allow
} else := "denied"
