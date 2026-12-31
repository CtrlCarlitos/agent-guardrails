package planecontract

import (
	"bytes"
	"encoding/json"
	"io"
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
	// for work that outlives the session, reaches a service, moves a worktree
	// or session, or reaches an MCP server. The two listers reach one, live
	// on every call, though they return metadata and never a body, so they
	// ask like the body read and like Claude and Antigravity (Codex denies).
	// Safe control: what the host reads from its own state: the project's
	// worktree table and automations, and the provider and model catalog it
	// holds in memory. Names as the host registers them at v2.4.3: a
	// namespaced tool is `<namespace>_<name>`. A tool missing here still
	// asks (unknown), the ones a host flag adds included.
	{"automation_create", "automation_create", policy.CapabilityExternal},
	{"automation_list", "automation_list", policy.CapabilitySafeControl},
	{"automation_pause", "automation_pause", policy.CapabilityExternal},
	{"automation_resume", "automation_resume", policy.CapabilityExternal},
	{"automation_delete", "automation_delete", policy.CapabilityExternal},
	{"generate_image", "generate_image", policy.CapabilityExternal},
	{"generate_video", "generate_video", policy.CapabilityExternal},
	{"opencode_worktree_create", "opencode_worktree_create", policy.CapabilityExternal},
	{"opencode_worktree_remove", "opencode_worktree_remove", policy.CapabilityExternal},
	{"opencode_session_move", "opencode_session_move", policy.CapabilityExternal},
	{"opencode_session_rename", "opencode_session_rename", policy.CapabilityExternal},
	{"opencode_read_mcp_resource", "opencode_read_mcp_resource", policy.CapabilityExternal},
	{"opencode_list_mcp_events", "opencode_list_mcp_events", policy.CapabilityExternal},
	{"opencode_list_mcp_resources", "opencode_list_mcp_resources", policy.CapabilityExternal},
	{"opencode_worktree_list", "opencode_worktree_list", policy.CapabilitySafeControl},
	{"opencode_models", "opencode_models", policy.CapabilitySafeControl},
}

// openCodeFreshApprovalTools are the OpenCode tools whose ask an exact
// retry cannot answer (#777): a forced worktree removal discards files, and
// an automation can run a shell command or a code program unattended. The
// call's arguments narrow the mark; see FreshApprovalCall.
var openCodeFreshApprovalTools = map[string]bool{
	"opencode_worktree_remove": true,
	"automation_create":        true,
}

// FreshApprovalCall reports whether a call of spec with these arguments
// needs an approval that an exact retry cannot give (#777). The mark comes
// from the contract; the arguments only narrow it, and anything that cannot
// be read leaves the call marked. A worktree removal is marked only when it
// forces. An automation is unmarked only when it prompts a session, not a
// subagent, on a time trigger, which is mediated when it fires; a shell or
// code action, an event trigger, or a type this release does not know is
// marked.
//
// Keys are matched exactly, as the host matches them. encoding/json's struct
// decoding matches a key whatever its case and keeps the last of a repeat,
// so `"action":{"type":"shell"},"ACTION":{"type":"prompt"}` would read as a
// prompt here while the host runs the shell action. A case variant of a
// deciding key, or a repeated one, marks the call.
func FreshApprovalCall(spec ToolSpec, arguments json.RawMessage) bool {
	if !openCodeFreshApprovalTools[spec.NativeTool] {
		return false
	}
	args, ok := exactObject(arguments)
	if !ok || hasCaseVariant(args, "force", "trigger", "action") {
		return true
	}
	switch spec.NativeTool {
	case "opencode_worktree_remove":
		force, present := args["force"]
		if !present {
			return false
		}
		switch string(bytes.TrimSpace(force)) {
		case "true":
			return true
		case "false":
			return false
		}
		return true
	case "automation_create":
		return automationNeedsFreshApproval(args)
	}
	return true
}

// automationNeedsFreshApproval reads a marked automation's arguments, already
// an object with no case variant of a top-level deciding key.
func automationNeedsFreshApproval(args map[string]json.RawMessage) bool {
	trigger, ok := exactObject(args["trigger"])
	if !ok || hasCaseVariant(trigger, "type") {
		return true
	}
	action, ok := exactObject(args["action"])
	if !ok || hasCaseVariant(action, "type", "to") {
		return true
	}
	if raw, present := action["to"]; present {
		target, ok := exactObject(raw)
		if !ok || hasCaseVariant(target, "subagent", "session") {
			return true
		}
		if _, subagent := target["subagent"]; subagent {
			return true
		}
	}
	switch string(bytes.TrimSpace(trigger["type"])) {
	case `"at"`, `"every"`, `"cron"`:
		return string(bytes.TrimSpace(action["type"])) != `"prompt"`
	}
	return true
}

// exactObject decodes one JSON object into its members by exact key. It
// reports false when raw is not one object and nothing more, or when a key
// repeats.
func exactObject(raw []byte) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	members := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		key, ok := token.(string)
		if !ok {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		if _, repeated := members[key]; repeated {
			return nil, false
		}
		members[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	return members, true
}

// hasCaseVariant reports whether a key matches a deciding key without
// matching it exactly.
func hasCaseVariant(members map[string]json.RawMessage, deciding ...string) bool {
	for key := range members {
		for _, name := range deciding {
			if key != name && strings.EqualFold(key, name) {
				return true
			}
		}
	}
	return false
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
