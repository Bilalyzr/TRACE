package trace.authz

import rego.v1

# Default deny on every protected endpoint (REQ-RBAC-1)
default allow := false

# Role-based endpoint/action matrix for all 6 TRACE roles
role_permissions := {
	"analyst": {
		"case:read",
		"case:ingest",
		"ingest:read",
		"ingest:write",
		"indicator:read",
		"indicator:collect",
		"lookalike:read",
		"whitelist:read",
		"model:read",
		"prompt:read",
		"agent:attribute",
		"complaint:correct_mentions",
		"assessment:read",
		"evidence:read",
		"document:read",
		"export:read",
		"kpi:read",
		"action:draft",
		"alert:read",
		"alert:ack",
		"audit:read_own",
	},
	"supervisor": {
		"graph:review",
		"complaint:decrypt",
		"notice:override",
		"case:read",
		"case:ingest",
		"ingest:read",
		"ingest:write",
		"indicator:read",
		"indicator:collect",
		"indicator:verify",
		"registry:seed",
		"lookalike:read",
		"lookalike:scan",
		"whitelist:read",
		"whitelist:mutate",
		"model:read",
		"prompt:read",
		"eval:export",
		"agent:attribute",
		"agent:kill_switch",
		"complaint:correct_mentions",
		"assessment:read",
		"assessment:verify",
		"evidence:read",
		"document:read",
		"export:read",
		"kpi:read",
		"action:draft",
		"notice:approve",
		"monitor:manage",
		"alert:read",
		"alert:ack",
		"audit:read",
	},
	"legal_reviewer": {
		"case:read",
		"indicator:read",
		"whitelist:read",
		"assessment:read",
		"evidence:read",
		"document:read",
		"export:read",
		"kpi:read",
		"action:draft",
		"alert:read",
		"notice:approve",
	},
	"config_admin": {
		"config:read",
		"config:write",
		"model:read",
		"prompt:read",
		"eval:export",
		"agent:kill_switch",
	},
	"system_admin": {
		"system:health",
		"system:metrics",
		"system:admin",
		"config:read",
		"agent:kill_switch",
	},
	"auditor": {
		"audit:read",
		"audit:verify_chain",
		"ingest:read",
		"case:read",
		"indicator:read",
		"lookalike:read",
		"whitelist:read",
		"model:read",
		"prompt:read",
		"eval:export",
		"assessment:read",
		"evidence:read",
		"document:read",
		"export:read",
		"kpi:read",
		"alert:read",
		"config:read",
	},
}

# Actions that do not operate on unit/district-scoped case rows
global_actions := {
	"audit:read",
	"audit:read_own",
	"audit:verify_chain",
	"config:read",
	"config:write",
	"indicator:read",
	"indicator:collect",
	"lookalike:read",
	"lookalike:scan",
	"registry:seed",
	"whitelist:read",
	"whitelist:mutate",
	"model:read",
	"prompt:read",
	"eval:export",
	"agent:kill_switch",
	"system:health",
	"system:metrics",
	"system:admin",
	"alert:read",
	"export:read",
	"kpi:read",
}

# Unit / District ABAC row-scoping (REQ-RBAC-2)
same_scope if {
	input.action in global_actions
	# Collection-level permission does not authorize a concrete out-of-scope row.
	object.get(input.resource, "unit", null) == null
	object.get(input.resource, "district", null) == null
}

same_scope if {
	input.user.unit == "hq"
	input.user.district == "statewide"
}

same_scope if {
	input.user.unit != ""
	input.user.district != ""
	input.user.unit == input.resource.unit
	input.user.district == input.resource.district
}

has_role_permission if {
	some role in input.user.roles
	input.action in role_permissions[role]
}

# Standard non-approval actions
allow if {
	input.action != "notice:approve"
	input.action != "notice:override"
	has_role_permission
	same_scope
}

# Whitelist override requires supervisor permission, scope, recent auth, and four-eyes
allow if {
	input.action == "notice:override"
	has_role_permission
	same_scope
	input.user.recent_auth == true
	input.user.id != ""
	object.get(input.resource, "verified_by", "") != ""
	input.user.id != input.resource.verified_by
}

# Notice approval requires:
# 1. Role permission (supervisor or legal_reviewer)
# 2. ABAC scope match
# 3. Recent authentication / re-auth (AUTH-3)
# 4. Four-eyes rule: approver != verifier (REQ-RBAC-3)
# 5. Whitelist conflict guard
allow if {
	input.action == "notice:approve"
	has_role_permission
	same_scope
	input.user.recent_auth == true
	input.user.id != ""
	input.resource.verified_by != ""
	input.user.id != input.resource.verified_by
	whitelist_cleared
}

whitelist_cleared if {
	not input.resource.whitelisted_conflict
}

whitelist_cleared if {
	input.resource.whitelisted_conflict == true
	input.resource.whitelist_override_approved == true
}

allow if {
    input.action == "api:access"
    some role in input.user.roles
    role_permissions[role]
    trim_space(input.user.unit) != ""
    trim_space(input.user.district) != ""
}
