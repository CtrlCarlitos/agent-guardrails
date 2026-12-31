package engine

import (
	"testing"
	"time"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
	"github.com/CtrlCarlitos/agent-guardrails/internal/session"
)

// #777: a call the plane contract marks needs an approval an exact retry
// cannot give. The verdict carries the mark, and only an ask.
func TestEvaluateMarksAFreshApprovalAsk(t *testing.T) {
	call := ToolCall{Plane: "opencode", Tool: "opencode_worktree_remove", NativeTool: "opencode_worktree_remove", Capability: policy.CapabilityExternal, CWD: "/repo", RepoRoot: "/repo"}
	call.FreshApproval = true
	if v := Evaluate(call, &policy.Policy{}); v.Decision != policy.Ask || v.RuleID != "capability-external" || !v.FreshApproval {
		t.Fatalf("marked call: %+v; want ask/capability-external with FreshApproval", v)
	}
	call.FreshApproval = false
	if v := Evaluate(call, &policy.Policy{}); v.FreshApproval {
		t.Fatalf("unmarked call carries the mark: %+v", v)
	}
	call.FreshApproval = true
	call.Capability, call.Tool, call.NativeTool = policy.CapabilityDeny, "execute", "execute"
	if v := Evaluate(call, &policy.Policy{}); v.Decision != policy.Deny || v.FreshApproval {
		t.Fatalf("a deny is never marked: %+v", v)
	}
}

func TestAMarkedAskIsNotAnsweredByARetry(t *testing.T) {
	ask := policy.Verdict{Decision: policy.Ask, RuleID: "capability-external", Reason: "reaches outside the session", FreshApproval: true}
	now := time.Now()
	st := &session.State{}
	for _, stage := range []string{"first call", "exact retry", "second retry"} {
		if got := ApplyOpenCodeApproval(ask, "key", st, now); got != ask {
			t.Errorf("%s: %+v; want the ask unchanged", stage, got)
		}
	}
	if len(st.PendingApprovals) != 0 {
		t.Errorf("a marked ask must record nothing a retry could cash in: %+v", st.PendingApprovals)
	}
	if got := ApplyNightMode(ask, true); got != ask {
		t.Errorf("night mode relaxed a marked ask: %+v", got)
	}
	got := ApplyOpenCodeHostApproval(ask, "key", st, now)
	if got.Decision != policy.Allow || got.RuleID != "ask-approved-by-host" || got.OriginRuleID != "capability-external" {
		t.Errorf("the host dialog still approves a marked ask: %+v", got)
	}
}

func TestAnUnmarkedExternalAskIsStillAnsweredByARetry(t *testing.T) {
	ask := policy.Verdict{Decision: policy.Ask, RuleID: "capability-external", Reason: "reaches outside the session"}
	now := time.Now()
	st := &session.State{}
	if got := ApplyOpenCodeApproval(ask, "key", st, now); got != ask {
		t.Fatalf("first call: %+v; want the ask", got)
	}
	if got := ApplyOpenCodeApproval(ask, "key", st, now); got.Decision != policy.Allow || got.RuleID != "ask-approved-by-retry" {
		t.Fatalf("retry: %+v; want allow/ask-approved-by-retry", got)
	}
}
