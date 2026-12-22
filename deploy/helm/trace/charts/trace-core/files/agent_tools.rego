package trace.agents

import rego.v1

# Default deny for all autonomous agent tool invocations
default allow_tool := false

# Per-agent tool allowlists (Core Zone read/triage/draft only)
agent_tool_allowlist := {
	"extraction_agent": {
		"normalize_text",
		"extract_regex_indicators",
		"validate_checksum",
	},
	"triage_agent": {
		"lookup_domain_graph",
		"run_deterministic_rules",
		"fetch_evidence_manifest",
		"search_similar_cases",
		"emit_draft_assessment",
	},
	"classification_agent": {
		"lookup_domain_graph",
		"fetch_evidence_manifest",
		"search_similar_cases",
	},
	"enrichment_agent": {
		"dispatch_collect_request",
		"dispatch_enrich_request",
		"fetch_evidence_manifest",
	},
	"graph_agent": {
		"lookup_domain_graph",
		"compute_cluster_edges",
	},
	"correlation_agent": {
		"lookup_domain_graph",
		"search_similar_cases",
		"fetch_evidence_manifest",
		"propose_weak_edge_hypothesis",
	},
	"change_triage_agent": {
		"lookup_domain_graph",
		"fetch_evidence_manifest",
	},
	"notice_draft_agent": {
		"fetch_evidence_manifest",
		"render_draft_notice",
	},
}

# Bounded Navigation Agent tools allowed in Enclave Zone (NAV-1..NAV-5)
navigation_agent_tools := {
	"click_nonsubmit",
	"goto_same_site",
	"scroll",
	"read_dom",
	"screenshot",
	"open_modal",
}

# Tools strictly forbidden to autonomous agents (human-only or prohibited)
forbidden_tools := {
	"submit_form",
	"send_notice",
	"initiate_payment",
	"bypass_captcha",
	"export_victim_pii_to_enclave",
	"train_model",
	"approve_notice",
	"create_exact_edge",
}

allow_tool if {
	input.zone == "core"
	allowed := agent_tool_allowlist[input.agent_name]
	input.tool_name in allowed
	not input.tool_name in forbidden_tools
}

allow_tool if {
	input.zone == "enclave"
	input.agent_name == "navigation_agent"
	input.tool_name in navigation_agent_tools
	not input.tool_name in forbidden_tools
}
