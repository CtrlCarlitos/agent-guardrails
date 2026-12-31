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
		{`not json`, true},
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
