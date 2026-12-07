package agent.authz_test

import rego.v1

import data.agent.authz

test_allow_low_risk_same_tenant if {
	res := authz with input as {
		"principal": {"subject": "svc-1", "tenant_id": "tenant-a", "role": "agent_runner"},
		"agent": {"id": "a1", "tenant_id": "tenant-a", "allowed_tools": ["read_metrics"], "is_active": true},
		"request": {"tenant_id": "tenant-a", "arguments": {"service": "api"}},
		"tool": {"name": "read_metrics", "risk_level": "low", "is_enabled": true},
		"approval": {"status": "none"},
	}
	res.allow == true
	res.require_approval == false
	res.reason == "allowed"
}

test_deny_cross_tenant_agent if {
	res := authz with input as {
		"principal": {"subject": "svc-1", "tenant_id": "tenant-b", "role": "agent_runner"},
		"agent": {"id": "a1", "tenant_id": "tenant-a", "allowed_tools": ["read_metrics"], "is_active": true},
		"request": {"tenant_id": "tenant-b", "arguments": {}},
		"tool": {"name": "read_metrics", "risk_level": "low", "is_enabled": true},
		"approval": {"status": "none"},
	}
	res.allow == false
	res.require_approval == false
	res.reason == "agent_inactive_or_tenant_mismatch"
}

test_deny_unlisted_tool if {
	res := authz with input as {
		"principal": {"subject": "svc-1", "tenant_id": "tenant-a", "role": "agent_runner"},
		"agent": {"id": "a1", "tenant_id": "tenant-a", "allowed_tools": ["read_metrics"], "is_active": true},
		"request": {"tenant_id": "tenant-a", "arguments": {}},
		"tool": {"name": "deploy_release", "risk_level": "high", "is_enabled": true},
		"approval": {"status": "none"},
	}
	res.allow == false
	res.require_approval == false
	res.reason == "tool_not_in_allowed_tools"
}

test_deny_disabled_tool if {
	res := authz with input as {
		"principal": {"subject": "svc-1", "tenant_id": "tenant-a", "role": "agent_runner"},
		"agent": {"id": "a1", "tenant_id": "tenant-a", "allowed_tools": ["read_metrics"], "is_active": true},
		"request": {"tenant_id": "tenant-a", "arguments": {}},
		"tool": {"name": "read_metrics", "risk_level": "low", "is_enabled": false},
		"approval": {"status": "none"},
	}
	res.allow == false
	res.reason == "tool_disabled"
}

test_high_risk_requires_approval_until_approved if {
	pending := authz with input as {
		"principal": {"subject": "svc-1", "tenant_id": "tenant-a", "role": "agent_runner"},
		"agent": {"id": "a1", "tenant_id": "tenant-a", "allowed_tools": ["deploy_release"], "is_active": true},
		"request": {"tenant_id": "tenant-a", "arguments": {"version": "1.0.0"}},
		"tool": {"name": "deploy_release", "risk_level": "high", "is_enabled": true},
		"approval": {"status": "none"},
	}
	pending.allow == false
	pending.require_approval == true
	pending.reason == "high_risk_tool_requires_approval"

	approved := authz with input as {
		"principal": {"subject": "svc-1", "tenant_id": "tenant-a", "role": "agent_runner"},
		"agent": {"id": "a1", "tenant_id": "tenant-a", "allowed_tools": ["deploy_release"], "is_active": true},
		"request": {"tenant_id": "tenant-a", "arguments": {"version": "1.0.0"}},
		"tool": {"name": "deploy_release", "risk_level": "high", "is_enabled": true},
		"approval": {"status": "approved"},
	}
	approved.allow == true
	approved.require_approval == false
	approved.reason == "allowed"
}
