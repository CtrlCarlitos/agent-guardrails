package planecontract

import (
	"strings"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

var opencodeTools = []ToolSpec{
	{"bash", "Bash", policy.CapabilityCommand},
	{"read", "Read", policy.CapabilityReadDiscovery},
	{"glob", "Glob", policy.CapabilityReadDiscovery},
	{"grep", "Grep", policy.CapabilityReadDiscovery},
	{"lsp", "LSP", policy.CapabilityReadDiscovery},
	{"edit", "Edit", policy.CapabilityMutation},
	{"write", "Write", policy.CapabilityMutation},
	{"apply_patch", "apply_patch", policy.CapabilityMutation},
	{"webfetch", "webfetch", policy.CapabilityWebFetch},
	{"websearch", "websearch", policy.CapabilityWebSearch},
	{"question", "question", policy.CapabilitySafeControl},
	{"skill", "skill", policy.CapabilitySafeControl},
	{"todowrite", "todowrite", policy.CapabilitySafeControl},
	{"task", "task", policy.CapabilityDelegation},
	{"execute", "execute", policy.CapabilityDeny},
	// OpenCode's own Code Mode tools (#761). Since #760 the host lists them
	// directly, so each reaches the plugin by name; before, each asked as an
	// unclassified native tool. External: a per-call operator ask (ADR-0018)
	// for work that outlives the session, reaches a service, or moves a
	// worktree or session. Safe control: worktree_list reads the host's own
	// worktree table for the project. The two MCP listers are not
	// in-process: each asks the configured servers, live on every call, for
	// the resources or events they expose. They are allowed for what they
	// return, a server's metadata and never a body; the body read,
	// opencode_read_mcp_resource, is External. Claude and Antigravity ask for
	// the same listing and Codex denies it (ADR-0042 decision 5). Names as
	// the host registers them at v2.4.3: a namespaced tool is
	// `<namespace>_<name>`. A tool missing here still asks (unknown); at
	// that tag opencode_models and opencode_session_rename are.
	{"automation_create", "automation_create", policy.CapabilityExternal},
	{"automation_list", "automation_list", policy.CapabilityExternal},
	{"automation_pause", "automation_pause", policy.CapabilityExternal},
	{"automation_resume", "automation_resume", policy.CapabilityExternal},
	{"automation_delete", "automation_delete", policy.CapabilityExternal},
	{"generate_image", "generate_image", policy.CapabilityExternal},
	{"generate_video", "generate_video", policy.CapabilityExternal},
	{"opencode_worktree_create", "opencode_worktree_create", policy.CapabilityExternal},
	{"opencode_worktree_remove", "opencode_worktree_remove", policy.CapabilityExternal},
	{"opencode_session_move", "opencode_session_move", policy.CapabilityExternal},
	{"opencode_read_mcp_resource", "opencode_read_mcp_resource", policy.CapabilityExternal},
	{"opencode_worktree_list", "opencode_worktree_list", policy.CapabilitySafeControl},
	{"opencode_list_mcp_events", "opencode_list_mcp_events", policy.CapabilitySafeControl},
	{"opencode_list_mcp_resources", "opencode_list_mcp_resources", policy.CapabilitySafeControl},
}

func OpencodeTool(nativeTool string) (ToolSpec, bool) {
	name := strings.ToLower(nativeTool)
	if name == "custom" || strings.HasPrefix(name, "mcp") {
		return ToolSpec{NativeTool: nativeTool, Tool: nativeTool, Capability: policy.CapabilityDeny}, true
	}
	for _, spec := range opencodeTools {
		if spec.NativeTool == name {
			return spec, true
		}
	}
	return ToolSpec{}, false
}
