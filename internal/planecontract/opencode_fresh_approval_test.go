package planecontract

import (
	"encoding/json"
	"testing"
)

// #777: the contract says which OpenCode calls an exact retry cannot
// approve. The mark comes from this set; the arguments only narrow it.
func TestOpenCodeToolsMarkedForAFreshApproval(t *testing.T) {
	want := map[string]bool{"opencode_worktree_remove": true, "automation_create": true}
	for tool := range want {
		if _, ok := OpencodeTool(tool); !ok {
			t.Errorf("%s is not in the OpenCode table", tool)
		}
	}
	if len(openCodeFreshApprovalTools) != len(want) {
		t.Errorf("tools marked for a fresh approval = %v; want exactly %v", openCodeFreshApprovalTools, want)
	}
	for tool := range openCodeFreshApprovalTools {
		if !want[tool] {
			t.Errorf("%s is marked for a fresh approval; want only %v", tool, want)
		}
	}
}

func TestFreshApprovalCallForAWorktreeRemoval(t *testing.T) {
	spec, _ := OpencodeTool("opencode_worktree_remove")
	for _, tc := range []struct {
		args string
		want bool
	}{
		{`{"directory":"/w","force":true}`, true},
		{`{"directory":"/w","force":false}`, false},
		{`{"directory":"/w"}`, false},
		{`{}`, false},
		{`{"directory":"/w","force":"true"}`, true},
		{`{"directory":"/w","force":null}`, true},
		{`not json`, true},
		// The host matches keys exactly and keeps the last of a repeat. A
		// case variant must not read as the key here, and a repeat is marked.
		{`{"directory":"/w","force":true,"Force":false}`, true},
		{`{"directory":"/w","force":true,"force":false}`, true},
		{`{"directory":"/w","Force":true}`, true},
	} {
		if got := FreshApprovalCall(spec, json.RawMessage(tc.args)); got != tc.want {
			t.Errorf("FreshApprovalCall(%s) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestFreshApprovalCallForAnAutomation(t *testing.T) {
	spec, _ := OpencodeTool("automation_create")
	prompt := `"action":{"type":"prompt","prompt":"check the build"}`
	for _, tc := range []struct {
		name, args string
		want       bool
	}{
		{"prompt on every", `{"name":"n","trigger":{"type":"every","every":"1h"},` + prompt + `}`, false},
		{"prompt at a time", `{"name":"n","trigger":{"type":"at","at":"in 20 minutes"},` + prompt + `}`, false},
		{"prompt on cron", `{"name":"n","trigger":{"type":"cron","cron":"0 9 * * 1-5"},` + prompt + `}`, false},
		{"shell action", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"shell","command":"make"}}`, true},
		{"code action", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"code","code":"x"}}`, true},
		{"prompt on an event", `{"name":"n","trigger":{"type":"event","server":"s","event":"e"},` + prompt + `}`, true},
		{"no action", `{"name":"n","trigger":{"type":"every","every":"1h"}}`, true},
		{"unknown action type", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"agent"}}`, true},
		{"no trigger", `{"name":"n",` + prompt + `}`, true},
		{"unknown trigger type", `{"name":"n","trigger":{"type":"webhook"},` + prompt + `}`, true},
		{"unreadable", `not json`, true},
		// The host matches keys exactly. A case variant of a deciding key is
		// a second key to the host and must not read as the first here.
		{"case-variant action over a shell action", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"shell","command":"make"},"ACTION":{"type":"prompt","prompt":"x"}}`, true},
		{"case-variant trigger and action over an event shell", `{"name":"n","trigger":{"type":"event","server":"s","event":"e"},"action":{"type":"shell","command":"make"},"TRIGGER":{"type":"every","every":"1h"},"ACTION":{"type":"prompt","prompt":"x"}}`, true},
		{"case-variant type inside the trigger", `{"name":"n","trigger":{"type":"every","every":"1h","Type":"cron"},` + prompt + `}`, true},
		{"repeated action key", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"shell","command":"make"},"action":{"type":"prompt","prompt":"x"}}`, true},
		// A prompt to a subagent starts a child session per run: not a plain
		// prompt to a session.
		{"prompt to a subagent", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"prompt","prompt":"x","to":{"subagent":"general"}}}`, true},
		{"prompt to a session", `{"name":"n","trigger":{"type":"at","at":"in 20 minutes"},"action":{"type":"prompt","prompt":"check","to":{"session":"ses_1"}}}`, false},
		{"prompt to a subagent beside a session", `{"name":"n","trigger":{"type":"at","at":"in 20 minutes"},"action":{"type":"prompt","prompt":"check","to":{"subagent":"general","session":"ses_1"}}}`, true},
		{"case-variant subagent", `{"name":"n","trigger":{"type":"at","at":"in 20 minutes"},"action":{"type":"prompt","prompt":"check","to":{"SUBAGENT":"general"}}}`, true},
		{"unreadable target", `{"name":"n","trigger":{"type":"at","at":"in 20 minutes"},"action":{"type":"prompt","prompt":"check","to":"ses_1"}}`, true},
	} {
		if got := FreshApprovalCall(spec, json.RawMessage(tc.args)); got != tc.want {
			t.Errorf("%s: FreshApprovalCall = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFreshApprovalCallIgnoresUnmarkedTools(t *testing.T) {
	for _, tool := range []string{"opencode_worktree_create", "opencode_session_move", "bash"} {
		spec, _ := OpencodeTool(tool)
		if FreshApprovalCall(spec, json.RawMessage(`{"force":true,"action":{"type":"shell"}}`)) {
			t.Errorf("%s is not marked; its arguments must not mark it", tool)
		}
	}
}
