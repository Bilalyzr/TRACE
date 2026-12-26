package trace.authz_test

import data.trace.agents
import data.trace.authz
import rego.v1

test_four_eyes_rejection_when_approver_equals_verifier if {
	not authz.allow with input as {
		"action": "notice:approve",
		"user": {
			"id": "usr-sup-1",
			"roles": ["supervisor"],
			"unit": "cyber-chennai",
			"district": "chennai",
			"recent_auth": true,
		},
		"resource": {
			"unit": "cyber-chennai",
			"district": "chennai",
			"verified_by": "usr-sup-1",
			"whitelisted_conflict": false,
		},
	}
}

test_four_eyes_allowed_for_distinct_legal_reviewer_with_recent_auth if {
	authz.allow with input as {
		"action": "notice:approve",
		"user": {
			"id": "usr-legal-2",
			"roles": ["legal_reviewer"],
			"unit": "cyber-chennai",
			"district": "chennai",
			"recent_auth": true,
		},
		"resource": {
			"unit": "cyber-chennai",
			"district": "chennai",
			"verified_by": "usr-sup-1",
			"whitelisted_conflict": false,
		},
	}
}

test_notice_approve_denied_without_recent_auth if {
	not authz.allow with input as {
		"action": "notice:approve",
		"user": {
			"id": "usr-legal-2",
			"roles": ["legal_reviewer"],
			"unit": "cyber-chennai",
			"district": "chennai",
			"recent_auth": false,
		},
		"resource": {
			"unit": "cyber-chennai",
			"district": "chennai",
			"verified_by": "usr-sup-1",
			"whitelisted_conflict": false,
		},
	}
}

test_config_admin_denied_evidence_and_verification if {
	not authz.allow with input as {
		"action": "evidence:read",
		"user": {
			"id": "usr-cfg-1",
			"roles": ["config_admin"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {"unit": "hq", "district": "statewide"},
	}
	not authz.allow with input as {
		"action": "indicator:verify",
		"user": {
			"id": "usr-cfg-1",
			"roles": ["config_admin"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {"unit": "hq", "district": "statewide"},
	}
	authz.allow with input as {
		"action": "config:write",
		"user": {
			"id": "usr-cfg-1",
			"roles": ["config_admin"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {},
	}
}

test_system_admin_denied_case_content if {
	not authz.allow with input as {
		"action": "case:read",
		"user": {
			"id": "usr-sys-1",
			"roles": ["system_admin"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {"unit": "hq", "district": "statewide"},
	}
	authz.allow with input as {
		"action": "system:metrics",
		"user": {
			"id": "usr-sys-1",
			"roles": ["system_admin"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {},
	}
}

test_auditor_is_strictly_read_only if {
	authz.allow with input as {
		"action": "audit:verify_chain",
		"user": {
			"id": "usr-aud-1",
			"roles": ["auditor"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {},
	}
	not authz.allow with input as {
		"action": "case:ingest",
		"user": {
			"id": "usr-aud-1",
			"roles": ["auditor"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {"unit": "hq", "district": "statewide"},
	}
	not authz.allow with input as {
		"action": "indicator:collect",
		"user": {
			"id": "usr-aud-1",
			"roles": ["auditor"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {"unit": "hq", "district": "statewide"},
	}
	not authz.allow with input as {
		"action": "indicator:collect",
		"user": {
			"id": "usr-leg-1",
			"roles": ["legal_reviewer"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {"unit": "hq", "district": "statewide"},
	}
	authz.allow with input as {
		"action": "indicator:collect",
		"user": {
			"id": "usr-ana-chn",
			"roles": ["analyst"],
			"unit": "cyber-chennai",
			"district": "chennai",
			"recent_auth": true,
		},
		"resource": {},
	}
	not authz.allow with input as {
		"action": "indicator:collect",
		"user": {
			"id": "usr-ana-chn",
			"roles": ["analyst"],
			"unit": "cyber-chennai",
			"district": "chennai",
			"recent_auth": true,
		},
		"resource": {"unit": "cyber-madurai", "district": "madurai"},
	}
}

test_abac_unit_district_scoping_blocks_cross_district if {
	not authz.allow with input as {
		"action": "case:read",
		"user": {
			"id": "usr-ana-1",
			"roles": ["analyst"],
			"unit": "cyber-madurai",
			"district": "madurai",
			"recent_auth": true,
		},
		"resource": {"unit": "cyber-chennai", "district": "chennai"},
	}
	authz.allow with input as {
		"action": "case:read",
		"user": {
			"id": "usr-ana-1",
			"roles": ["analyst"],
			"unit": "cyber-madurai",
			"district": "madurai",
			"recent_auth": true,
		},
		"resource": {"unit": "cyber-madurai", "district": "madurai"},
	}
}

test_indicator_list_permission_does_not_allow_cross_district_record if {
	viewer := {"id": "district-analyst", "roles": ["analyst"], "unit": "lab", "district": "north"}
	authz.allow with input as {"action": "indicator:read", "user": viewer, "resource": {}}
	authz.allow with input as {"action": "indicator:read", "user": viewer, "resource": {"unit": "lab", "district": "north"}}
	not authz.allow with input as {"action": "indicator:read", "user": viewer, "resource": {"unit": "lab", "district": "south"}}
}

test_whitelist_conflict_blocks_approval_without_override if {
	not authz.allow with input as {
		"action": "notice:approve",
		"user": {
			"id": "usr-legal-2",
			"roles": ["legal_reviewer"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {
			"unit": "hq",
			"district": "statewide",
			"verified_by": "usr-sup-1",
			"whitelisted_conflict": true,
			"whitelist_override_approved": false,
		},
	}
}

test_agent_tools_allowlist_and_forbidden if {
	agents.allow_tool with input as {
		"zone": "core",
		"agent_name": "triage_agent",
		"tool_name": "run_deterministic_rules",
	}
	not agents.allow_tool with input as {
		"zone": "core",
		"agent_name": "triage_agent",
		"tool_name": "send_notice",
	}
	not agents.allow_tool with input as {
		"zone": "enclave",
		"agent_name": "triage_agent",
		"tool_name": "run_deterministic_rules",
	}
	agents.allow_tool with input as {
		"zone": "enclave",
		"agent_name": "navigation_agent",
		"tool_name": "click_nonsubmit",
	}
	not agents.allow_tool with input as {
		"zone": "enclave",
		"agent_name": "navigation_agent",
		"tool_name": "submit_form",
	}
}

test_whitelist_mutation_requires_supervisor_role if {
	not authz.allow with input as {
		"action": "whitelist:mutate",
		"user": {
			"id": "usr-ana-1",
			"roles": ["analyst"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {},
	}
	authz.allow with input as {
		"action": "whitelist:mutate",
		"user": {
			"id": "usr-sup-1",
			"roles": ["supervisor"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {},
	}
}

test_eval_export_denied_for_analyst_and_system_admin if {
	not authz.allow with input as {
		"action": "eval:export",
		"user": {
			"id": "usr-ana-1",
			"roles": ["analyst"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {},
	}
	not authz.allow with input as {
		"action": "eval:export",
		"user": {
			"id": "usr-sys-1",
			"roles": ["system_admin"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {},
	}
	authz.allow with input as {
		"action": "eval:export",
		"user": {
			"id": "usr-aud-1",
			"roles": ["auditor"],
			"unit": "hq",
			"district": "statewide",
			"recent_auth": true,
		},
		"resource": {},
	}
}

test_classification_agent_tools_readonly_enforced if {
	agents.allow_tool with input as {
		"zone": "core",
		"agent_name": "classification_agent",
		"tool_name": "fetch_evidence_manifest",
	}
	not agents.allow_tool with input as {
		"zone": "core",
		"agent_name": "classification_agent",
		"tool_name": "approve_notice",
	}
}

test_phase7_document_export_kpi_rbac if {
	authz.allow with input as {
		"action": "document:read",
		"user": {"id": "usr-aud-1", "roles": ["auditor"], "unit": "hq", "district": "statewide"},
		"resource": {"unit": "ccw-chennai", "district": "chennai"},
	}
	authz.allow with input as {
		"action": "export:read",
		"user": {"id": "usr-anl-1", "roles": ["analyst"], "unit": "ccw-chennai", "district": "chennai"},
		"resource": {},
	}
	not authz.allow with input as {
		"action": "export:read",
		"user": {"id": "usr-cfg-1", "roles": ["config_admin"], "unit": "hq", "district": "statewide"},
		"resource": {},
	}
	not authz.allow with input as {
		"action": "document:read",
		"user": {"id": "usr-sys-1", "roles": ["system_admin"], "unit": "hq", "district": "statewide"},
		"resource": {"unit": "hq", "district": "statewide"},
	}
}

test_correlation_agent_cannot_create_exact_edges if {
	agents.allow_tool with input as {
		"zone": "core",
		"agent_name": "correlation_agent",
		"tool_name": "propose_weak_edge_hypothesis",
	}
	not agents.allow_tool with input as {
		"zone": "core",
		"agent_name": "correlation_agent",
		"tool_name": "create_exact_edge",
	}
}

test_decryption_scope if {
    every role in ["analyst","supervisor","legal_reviewer","config_admin","system_admin","auditor"] {
        user := {"roles":[role],"unit":"u","district":"d"}
        decision := data.trace.authz.allow with input as {"user":user,"resource":{"unit":"u","district":"d"},"action":"complaint:decrypt"}
        decision == (role == "supervisor")
        not data.trace.authz.allow with input as {"user":user,"resource":{"unit":"u","district":"x"},"action":"complaint:decrypt"}
        data.trace.authz.allow with input as {"user":user,"action":"api:access"}
        not data.trace.authz.allow with input as {"user":{"roles":[role]},"action":"api:access"}
    }
}

test_notice_override_requires_four_eyes_and_recent_auth if {
	not authz.allow with input as {
		"action": "notice:override",
		"user": {"id": "usr-sup-1", "roles": ["supervisor"], "unit": "ccw-chennai", "district": "chennai", "recent_auth": true},
		"resource": {"unit": "ccw-chennai", "district": "chennai", "verified_by": "usr-sup-1"},
	}
	not authz.allow with input as {
		"action": "notice:override",
		"user": {"id": "usr-sup-2", "roles": ["supervisor"], "unit": "ccw-chennai", "district": "chennai", "recent_auth": false},
		"resource": {"unit": "ccw-chennai", "district": "chennai", "verified_by": "usr-sup-1"},
	}
	authz.allow with input as {
		"action": "notice:override",
		"user": {"id": "usr-sup-2", "roles": ["supervisor"], "unit": "ccw-chennai", "district": "chennai", "recent_auth": true},
		"resource": {"unit": "ccw-chennai", "district": "chennai", "verified_by": "usr-sup-1"},
	}
}
