package adapter

import (
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/engine"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

// #777: the adapter carries the contract's mark onto the call, and the
// verdict of an ask carries it from there.
func TestParseOpencodeMarksCallsThatNeedAFreshApproval(t *testing.T) {
	envelope := func(tool, args string) string {
		return `{"session_id":"s1","event":"pre","tool":"` + tool + `","cwd":"/repo","arguments":` + args + `}`
	}
	for _, tc := range []struct {
		tool, args string
		want       bool
	}{
		{"opencode_worktree_remove", `{"directory":"/w","force":true}`, true},
		{"opencode_worktree_remove", `{"directory":"/w"}`, false},
		{"automation_create", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"shell","command":"make"}}`, true},
		{"automation_create", `{"name":"n","trigger":{"type":"at","at":"in 20 minutes"},"action":{"type":"prompt","prompt":"check"}}`, false},
		{"opencode_worktree_create", `{"name":"x","force":true}`, false},
	} {
		call, err := ParseOpencode(strings.NewReader(envelope(tc.tool, tc.args)))
		if err != nil {
			t.Fatal(err)
		}
		if call.FreshApproval != tc.want {
			t.Errorf("%s %s: FreshApproval = %v, want %v", tc.tool, tc.args, call.FreshApproval, tc.want)
		}
		v := engine.Evaluate(call, &policy.Policy{})
		if v.Decision != policy.Ask || v.RuleID != "capability-external" || v.FreshApproval != tc.want {
			t.Errorf("%s %s: verdict %+v; want ask/capability-external, FreshApproval %v", tc.tool, tc.args, v, tc.want)
		}
	}
}

// A marked ask names the host prompt and hands the call to the operator; it
// never offers the retry. An unmarked External ask keeps it.
func TestFreshApprovalToolCallGuidanceOffersNoRetry(t *testing.T) {
	v := policy.Verdict{Decision: policy.Ask, RuleID: "capability-external", Reason: "reaches outside the session", FreshApproval: true}
	action := `opencode_worktree_remove {"directory":"/w","force":true}`
	got := Guidance(v, action)
	for _, want := range []string{action, "host permission prompt", "do it themselves"} {
		if !strings.Contains(got, want) {
			t.Errorf("guidance lacks %q: %s", want, got)
		}
	}
	for _, obsolete := range []string{"retry this exact tool call", "conversational", "single-use grant"} {
		if strings.Contains(got, obsolete) {
			t.Errorf("guidance offers %q: %s", obsolete, got)
		}
	}
	if next := NextStep(v); !strings.Contains(next, "do it themselves") || strings.Contains(next, "retry this exact tool call") {
		t.Errorf("NextStep = %q; want the operator handoff and no retry", next)
	}
	v.FreshApproval = false
	if got := Guidance(v, action); !strings.Contains(got, "retry this exact tool call within 10 minutes") {
		t.Errorf("an unmarked External ask keeps the retry instruction: %s", got)
	}
}
