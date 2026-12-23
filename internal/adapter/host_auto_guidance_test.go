package adapter

import (
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/engine"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

// #605: what the agent reads is the model-facing text after the 512-rune
// bound. The handoff must survive that bound, the rule ID must still be
// reportable, and the deny's next step must not contradict the handoff with
// the generic "involve the operator only if this exact step is required".
func TestEscalatedDenyGuidanceCarriesTheHandoffWithinTheModelBound(t *testing.T) {
	cases := []struct {
		plane, tool, cmd string
		want             []string
	}{
		{"claude", "Bash", "git worktree remove .worktrees/feature-x",
			[]string{"`! git worktree remove .worktrees/feature-x`", "default permission mode"}},
		{"opencode", "Bash", "git worktree remove .worktrees/feature-x",
			[]string{"in their terminal"}},
		{"claude", "PowerShell", `hostname; git status; $LASTEXITCODE; Write-Output "exit $LASTEXITCODE"`,
			[]string{"separate", "`!`"}},
		// The longest command quoted inline (48 runes) with the longest
		// common origin rule must still leave the rule ID reportable.
		{"claude", "Bash", "git worktree remove .worktrees/" + strings.Repeat("x", 48-len("git worktree remove .worktrees/")),
			[]string{"`! git worktree remove .worktrees/xxx", "default permission mode"}},
		// Past the bound the command is not quoted; the handoff still is.
		{"claude", "Bash", "git worktree remove .worktrees/" + strings.Repeat("y", 80),
			[]string{"`! <the exact command>`", "default permission mode"}},
		// Non-shell tool (SendMessage) drops `! <command>` and names mode + Shift+Tab.
		{"claude", "SendMessage", "",
			[]string{"auto permission mode", "Shift+Tab", "default mode", "guardrail session-messages grant --to <receiver-repo>"}},
	}
	for _, c := range cases {
		mode := ""
		if c.cmd == "" {
			mode = "auto"
		}
		tc := engine.ToolCall{Tool: c.tool, NativeTool: c.tool, Plane: c.plane, Command: c.cmd, CWD: "/repo", RepoRoot: "/repo", HostAutoApproves: true, HostPermissionMode: mode}
		if c.cmd == "" {
			tc.Capability = policy.CapabilityExternal
		}
		v := engine.Evaluate(tc, &policy.Policy{})
		if v.RuleID != "host-auto-ask-escalated" {
			t.Fatalf("%s %q: verdict %+v", c.plane, c.cmd, v)
		}
		got := guidanceForModel(v, c.cmd)
		for _, want := range append(c.want, "rule ID (host-auto-ask-escalated)") {
			if !strings.Contains(got, want) {
				t.Errorf("%s %q: model guidance lacks %q:\n%s", c.plane, c.cmd, want, got)
			}
		}
		if c.cmd == "" && strings.Contains(got, "! <the exact command>") {
			t.Errorf("%s non-shell tool should not suggest `! <the exact command>`:\n%s", c.plane, got)
		}
		if strings.Contains(got, "Complete the work by other means") {
			t.Errorf("%s: next step contradicts the handoff:\n%s", c.plane, got)
		}
	}

	// #744: unresolvable uds: and bridge: SendMessage must not suggest re-running
	// `guardrail session-messages grant`; uds: should point to from-name.
	for _, tc := range []struct {
		to     string
		want   string
		forbid string
	}{
		{"uds:/tmp/other.sock", "from-name", "session-messages grant"},
		{"bridge:session_01", "Shift+Tab", "session-messages grant"},
	} {
		payload := `{"cwd":"/repo","permission_mode":"bypassPermissions","hook_event_name":"PreToolUse","tool_name":"SendMessage","tool_input":{"to":` + strconvQuote(tc.to) + `,"message":"hi"}}`
		parsed, err := ParseClaude(strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		v := engine.Evaluate(parsed, &policy.Policy{})
		got := guidanceForModel(v, "")
		if !strings.Contains(got, tc.want) || strings.Contains(got, tc.forbid) {
			t.Errorf("SendMessage to %q guidance = %q (want %q, forbid %q)", tc.to, got, tc.want, tc.forbid)
		}
	}
}
