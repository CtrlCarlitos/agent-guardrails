// Package adapter translates each plane's native hook payload/response and the engine.
package adapter

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/CtrlCarlitos/agent-guardrails/internal/engine"
	"github.com/CtrlCarlitos/agent-guardrails/internal/planecontract"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

type claudePayload struct {
	ToolUseID     string `json:"tool_use_id"`
	SessionID     string `json:"session_id"`
	CWD           string `json:"cwd"`
	HookEventName string `json:"hook_event_name"`
	ToolName      string `json:"tool_name"`
	ToolInput     struct {
		Command  string `json:"command"`
		FilePath string `json:"file_path"`
	} `json:"tool_input"`
	// Claude Code reports the session's permission posture on every call.
	// bypassPermissions and auto mean the host answers permission asks
	// itself, so a guardrail Ask would be rubber-stamped (#559/ADR-0035); the
	// engine denies those instead. Adapter-validated, never model-supplied.
	PermissionMode string `json:"permission_mode"`
}

// claudeHostAutoApproves reports the permission modes in which Claude Code
// answers a permission ask without the operator. Claude Code 2.1.325 reports
// auto mode as "auto" (#151); acceptEdits and plan still ask for tool
// permissions, and dontAsk denies them itself.
func claudeHostAutoApproves(mode string) bool {
	return mode == "bypassPermissions" || mode == "auto"
}

func ParseClaude(r io.Reader) (engine.ToolCall, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return engine.ToolCall{}, err
	}
	var p claudePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return engine.ToolCall{}, err
	}
	var native struct {
		ToolInput json.RawMessage `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &native); err != nil {
		return engine.ToolCall{}, err
	}
	event := "pre"
	switch p.HookEventName {
	case "PostToolUse":
		event = "post"
	case "SessionStart":
		event = "session-start"
	case "Stop", "SubagentStop":
		event = "session-completion"
	}
	var mcpPaths []string
	isMCP := false
	spec, known := planecontract.ClaudeTool(p.ToolName)
	if strings.HasPrefix(p.ToolName, "mcp__") {
		// Known MCP families are typed with projected paths (ADR-0017),
		// outranking the mcp__ prefix rule; unknown families keep its
		// External posture.
		if mcp, ok := planecontract.MatchMCPTool(p.ToolName); ok {
			spec = planecontract.ToolSpec{NativeTool: p.ToolName, Tool: mcp.Tool, Capability: mcp.Capability}
			known = true
			isMCP = true
			mcpPaths = projectMCPPaths(mcp, native.ToolInput)
		}
	}
	if !known {
		spec = planecontract.ToolSpec{NativeTool: p.ToolName, Tool: p.ToolName, Capability: policy.CapabilityUnknown}
	}
	tc := engine.ToolCall{
		Plane:              "claude",
		Event:              event,
		HostAutoApproves:   claudeHostAutoApproves(p.PermissionMode),
		HostPermissionMode: p.PermissionMode,
		Tool:               spec.Tool,
		NativeTool:         p.ToolName,
		Capability:         spec.Capability,
		Command:            p.ToolInput.Command,
		SessionID:          p.SessionID,
		CallID:             p.ToolUseID,
		CWD:                p.CWD,
		Arguments:          native.ToolInput,
		Raw:                raw,
	}
	var input map[string]any
	if len(native.ToolInput) != 0 {
		if err := json.Unmarshal(native.ToolInput, &input); err != nil {
			return engine.ToolCall{}, err
		}
	}
	if p.ToolName == "SendMessage" {
		tc.Capability = claudeSendMessageCapability(input)
		if tc.Capability == policy.CapabilityExternal {
			tc.PeerTargetKind = classifyClaudePeerTargetKind(input)
			tc.PeerMessage = resolveLocalClaudePeerMessage(input)
		}
	}
	if tc.Capability == policy.CapabilityCommand {
		tc.InputShape = "command"
	}
	if tc.Capability == policy.CapabilityReadDiscovery || tc.Capability == policy.CapabilityMutation {
		if isMCP {
			tc.Paths = mcpPaths
		} else {
			tc.Paths = claudeInputPaths(input)
		}
		tc.InputShape = "path"
	}
	if tc.Capability == policy.CapabilityWebFetch {
		if url, ok := input["url"].(string); ok {
			tc.URL = url
		}
		tc.InputShape = "url"
	}
	if tc.InputShape == "" {
		tc.InputShape = "opaque-object"
	}
	tc.RepoRoot = repoRoot(p.CWD)
	if scratchDir := orcaChatScratchDir(); scratchDir != "" {
		tc.PermittedRoots = []string{scratchDir}
	}
	tc.NativeWebResearch = nativeResearchCall(tc)
	return tc, nil
}

func orcaChatScratchDir() string {
	raw := strings.TrimSpace(os.Getenv("ORCA_CHAT_SCRATCH_DIR"))
	if raw == "" || !filepath.IsAbs(raw) {
		return ""
	}
	clean := filepath.Clean(raw)
	parent := filepath.Dir(clean)
	id := filepath.Base(clean)
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, `/\`) {
		return ""
	}
	var allowedParents []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		allowedParents = append(allowedParents, filepath.Join(home, ".orca", "chat-scratch"))
	}
	if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
		allowedParents = append(allowedParents, filepath.Join(cfg, "orca", "chat-scratch"))
	}
	for _, allowed := range allowedParents {
		if !samePathLexical(parent, allowed) {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(clean); err == nil {
			if resolvedAllowed, err := filepath.EvalSymlinks(allowed); err == nil {
				if !samePathLexical(filepath.Dir(resolved), resolvedAllowed) {
					return ""
				}
			}
		}
		return clean
	}
	return ""
}

func samePathLexical(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// claudeSubagentID is the shape of an id the Agent tool returns for a
// subagent of this session: "a", an optional "<label>-", 16 lowercase hex.
// It is a strict ASCII subset of the harness's own rule (which NFKC-folds
// and lowercases first), so every `to` matched here is one Claude Code
// itself tags recipient_kind "agent" (#541).
var claudeSubagentID = regexp.MustCompile(`^a(?:[A-Za-z0-9_-]{1,63}-)?[0-9a-f]{16}$`)

// claudeSendMessageCapability refines SendMessage by its target. A spawned
// subagent's id, or "main" (a subagent answering its parent), stays inside
// this session: delegation, like Agent. Any other target — a session name,
// a name with a ListAgents ref, a bridge:/uds:/did: address — may reach
// another local, Remote Control or cloud session: External, so the
// operator decides. A call with no string target fails closed. The target
// is recomputed from `to`; the harness's recipient_kind, when present, can
// only narrow the result, never widen it.
func claudeSendMessageCapability(input map[string]any) policy.Capability {
	to, ok := input["to"].(string)
	if !ok || to == "" {
		return policy.CapabilityDeny
	}
	kind, hasKind := input["recipient_kind"].(string)
	switch {
	case to == "main" && (!hasKind || kind == "main"):
		return policy.CapabilityDelegation
	case claudeSubagentID.MatchString(to) && (!hasKind || kind == "agent"):
		return policy.CapabilityDelegation
	default:
		return policy.CapabilityExternal
	}
}

func classifyClaudePeerTargetKind(input map[string]any) string {
	to, _ := input["to"].(string)
	lower := strings.ToLower(to)
	switch {
	case strings.HasPrefix(lower, "uds:"):
		return "uds"
	case strings.HasPrefix(lower, "bridge:"), strings.HasPrefix(lower, "did:"), strings.Contains(lower, "://"):
		return "remote"
	default:
		return "name"
	}
}

// resolveLocalClaudePeerMessage resolves a local Claude Code peer session
// target (`recipient_kind == "name"`, or a local `uds:...cc-socks/<pid>.sock`
// reply address, never bridge:/did:/URLs) via `~/.claude/sessions/*.json` to
// its repository root (#742, #744). Returns nil if the target is remote,
// ambiguous, or unresolvable so it stays External.
func resolveLocalClaudePeerMessage(input map[string]any) *engine.PeerMessage {
	to, _ := input["to"].(string)
	kind, _ := input["recipient_kind"].(string)
	if to == "" {
		return nil
	}
	lower := strings.ToLower(to)
	if strings.HasPrefix(lower, "bridge:") || strings.HasPrefix(lower, "did:") || strings.Contains(lower, "://") {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	sessDir := filepath.Join(home, ".claude", "sessions")
	type sessMeta struct {
		CWD  string `json:"cwd"`
		Name string `json:"name"`
	}
	readMeta := func(p string) (sessMeta, bool) {
		raw, err := os.ReadFile(p)
		if err != nil {
			return sessMeta{}, false
		}
		var m sessMeta
		if err := json.Unmarshal(raw, &m); err != nil || m.CWD == "" || !filepath.IsAbs(m.CWD) {
			return sessMeta{}, false
		}
		return m, true
	}
	var resolvedCWD string
	if strings.HasPrefix(lower, "uds:") {
		if kind == "agent" || kind == "main" {
			return nil
		}
		pid := udsLocalCCSockPID(to)
		if pid == "" {
			return nil
		}
		m, ok := readMeta(filepath.Join(sessDir, pid+".json"))
		if !ok {
			return nil
		}
		resolvedCWD = m.CWD
	} else {
		if kind != "name" {
			return nil
		}
		name, pid := splitClaudeSessionTarget(to)
		if pid != "" {
			m, ok := readMeta(filepath.Join(sessDir, pid+".json"))
			if !ok || (m.Name != "" && m.Name != name) {
				return nil
			}
			resolvedCWD = m.CWD
		} else {
			entries, err := os.ReadDir(sessDir)
			if err != nil {
				return nil
			}
			var matches []string
			for _, entry := range entries {
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
					continue
				}
				if m, ok := readMeta(filepath.Join(sessDir, entry.Name())); ok && m.Name == name {
					matches = append(matches, m.CWD)
				}
			}
			if len(matches) != 1 {
				return nil
			}
			resolvedCWD = matches[0]
		}
	}
	root := repoRoot(resolvedCWD)
	if root == "" {
		return nil
	}
	msg, _ := input["message"].(string)
	if msg == "" {
		msg, _ = input["content"].(string)
	}
	return &engine.PeerMessage{ReceiverRoot: filepath.Clean(root), Bytes: len(msg)}
}

func udsLocalCCSockPID(to string) string {
	raw := to[len("uds:"):]
	if !strings.HasPrefix(raw, "/") || strings.Contains(raw, "..") {
		return ""
	}
	clean := path.Clean(raw)
	if path.Base(path.Dir(clean)) != "cc-socks" {
		return ""
	}
	base := path.Base(clean)
	if !strings.HasSuffix(base, ".sock") {
		return ""
	}
	pid := strings.TrimSuffix(base, ".sock")
	if pid == "" {
		return ""
	}
	for i := 0; i < len(pid); i++ {
		if pid[i] < '0' || pid[i] > '9' {
			return ""
		}
	}
	return pid
}

func splitClaudeSessionTarget(to string) (name, pid string) {
	if strings.HasSuffix(to, "]") {
		if idx := strings.LastIndex(to, " ["); idx > 0 {
			candidate := to[idx+2 : len(to)-1]
			allDigits := candidate != ""
			for i := 0; i < len(candidate); i++ {
				if candidate[i] < '0' || candidate[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return to[:idx], candidate
			}
		}
	}
	return to, ""
}

var claudePathKeys = []string{"file_path", "path", "notebook_path"}

// claudeInputPaths collects every path a path-capability call names: each
// top-level path key, plus per-entry path keys inside an `edits` list
// (MultiEdit shape). Order is preserved and duplicates dropped, so the engine
// evaluates every distinct path exactly once; empty values are skipped and
// a call naming none fails closed in the engine.
func claudeInputPaths(input map[string]any) []string {
	var paths []string
	seen := make(map[string]bool)
	add := func(v any) {
		if path, ok := v.(string); ok && path != "" && !seen[path] {
			seen[path] = true
			paths = append(paths, path)
		}
	}
	for _, key := range claudePathKeys {
		add(input[key])
	}
	if edits, ok := input["edits"].([]any); ok {
		for _, entry := range edits {
			edit, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			for _, key := range claudePathKeys {
				add(edit[key])
			}
		}
	}
	return paths
}

func repoRoot(cwd string) string {
	if root, ok := policy.FindRepoRoot(cwd); ok {
		return root
	}
	return cwd
}

func nativeAction(tool string, arguments any) string {
	b, err := json.Marshal(arguments)
	if err != nil {
		return tool
	}
	return tool + " " + string(b)
}

func EmitClaude(v policy.Verdict, event string, tc engine.ToolCall, stdout, stderr io.Writer) int {
	switch v.Decision {
	case policy.Complete:
		guidance := operatorActionGuidance(v)
		output := map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "deny",
			"permissionDecisionReason": guidance,
			"additionalContext":        guidance,
			"operator_action":          v.OperatorAction,
			"request_id":               v.RequestID,
		}
		if v.ApprovalURL != "" {
			output["approval_url"] = v.ApprovalURL
		}
		b, _ := json.Marshal(map[string]any{"hookSpecificOutput": output})
		stdout.Write(append(b, '\n'))
		return 0
	case policy.Deny:
		fmt.Fprintf(stderr, "guardrail: %s\n", guidanceForModel(v, nativeAction(tc.NativeTool, tc.Arguments)))
		return 2
	case policy.Ask:
		hookEvent := "PreToolUse"
		if event == "post" {
			hookEvent = "PostToolUse"
		}
		payload := map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            hookEvent,
				"permissionDecision":       "ask",
				"permissionDecisionReason": guidanceForModel(v, nativeAction(tc.NativeTool, tc.Arguments)),
			},
		}
		b, _ := json.Marshal(payload)
		stdout.Write(append(b, '\n'))
		return 0
	default:
		return 0
	}
}

// operatorActionGuidance is the model-facing text for a brokered operator
// action. Claude Code shows the model only additionalContext and the reason,
// never the bare operator_action/request_id fields, so the text must carry
// the request identity, the approval URL, and what happens next: the broker
// applies the action on approval, so the command is never re-run.
func operatorActionGuidance(v policy.Verdict) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Operator approval requested for %s (request %s).", v.OperatorAction, v.RequestID)
	if v.ApprovalURL != "" {
		fmt.Fprintf(&b, " Approval URL: %s.", v.ApprovalURL)
	}
	b.WriteString(" The operator approves with their passkey and the action is applied at that moment; do not re-run this command (that files a new request). Continue other work meanwhile and use the granted capability once they confirm.")
	return sanitizeForModel(b.String())
}

func PostureText(waivers []string, warnings []string) string {
	var b strings.Builder
	b.WriteString("guardrail is active. Operate autonomously on routine development steps — " +
		"do not stop to ask conversational permission; guardrail enforces destructive-command " +
		"and secret-access boundaries deterministically. Pause only when guardrail returns an " +
		"explicit block/ask, or you face genuine ambiguity outside its scope. " +
		// #449: the posture said to pause but not how to proceed; agents
		// then handed the operator terminal commands instead of asking.
		"On an ask: tell the operator in one sentence what you need and why, wait for their " +
		"answer, then retry the exact call on its own. On a deny: follow the next step the " +
		"message gives; do not work around it. " +
		// #491: most asks were P3.unresolved on commands the agent could
		// have written so they resolve. Never suggest a script file here: its
		// contents are an unseen execution path (ADR-0033).
		"Write shell commands guardrail can resolve, or each one asks the operator: literal " +
		"absolute paths rather than variables or `$(...)` results as paths, redirect targets or " +
		"command names; `&&` or `git -C <dir>` rather than `cd dir;`; separate tool calls rather " +
		"than one long chain.")
	waivers = sanitizeWaiverIDs(waivers)
	if len(waivers) > 0 {
		b.WriteString("\n\nActive policy waivers in this repo (these rules are OFF): " + strings.Join(waivers, ", "))
	}
	for _, w := range sanitizeWarnings(warnings) {
		b.WriteString("\n\n" + w)
	}
	return b.String()
}

// PlaneLifecycleLine describes the plane's Guardrail integration as recorded
// in its global config, so the SessionStart posture reflects lifecycle state
// (registered, drifted, or absent) rather than only the fact that this hook
// happened to fire. The recovery step is always the operator's terminal
// command, never an in-session edit (self-config is P5-denied).
func PlaneLifecycleLine(plane, state string, unmarkedGroups int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s plane lifecycle: %s.", planeDisplayName(plane), sanitizeForModel(state))
	switch {
	case strings.HasPrefix(state, "guardrail hook registered") || strings.HasPrefix(state, "guardrail integration registered"):
		if unmarkedGroups > 0 {
			fmt.Fprintf(&b, " %d unmarked legacy guardrail hook group%s remain (drift): run `guardrail plane enable %s` on its own to absorb %s; the host asks the operator to approve.",
				unmarkedGroups, plural(unmarkedGroups), plane, pronoun(unmarkedGroups))
		}
	default:
		// #449: prompt mode (ADR-0033) lets the agent run the exact command;
		// the host asks the operator, instead of the agent handing it over.
		fmt.Fprintf(&b, " This session is guarded by the hook that launched it, but future sessions may not be: run `guardrail plane enable %s` on its own; the host asks the operator to approve.", plane)
	}
	return b.String()
}

func planeDisplayName(plane string) string {
	switch plane {
	case "claude":
		return "Claude"
	case "opencode":
		return "OpenCode"
	case "antigravity":
		return "Antigravity"
	}
	return plane
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func pronoun(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

func EmitClaudeSessionStart(text string, stdout io.Writer) int {
	payload := map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":     "SessionStart",
			"additionalContext": text,
		},
	}
	b, _ := json.Marshal(payload)
	stdout.Write(append(b, '\n'))
	return 0
}

// CoverageDriftLine is the advisory posture line for runtime tools the
// plane contract does not know. Empty when there is nothing to report:
// the posture is advisory, not a heartbeat.
func CoverageDriftLine(plane, runtime string, uncontracted []string) string {
	if len(uncontracted) == 0 {
		return ""
	}
	noun := "tool"
	if len(uncontracted) != 1 {
		noun = "tools"
	}
	return sanitizeForModel(fmt.Sprintf("%s coverage: %s — %d uncontracted %s (%s); run guardrail doctor --coverage %s",
		plane, runtime, len(uncontracted), noun, strings.Join(uncontracted, ", "), plane))
}
