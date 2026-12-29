package adapter

import (
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/engine"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

func TestGuidanceAskRequiresAuthorizationForExactAction(t *testing.T) {
	v := policy.Verdict{Decision: policy.Ask, Reason: "external egress needs approval"}
	got := Guidance(v, `bash {"command":"curl https://example.test"}`)
	for _, want := range []string{
		"Operator authorization required: external egress needs approval.",
		`Request authorization for this exact action: bash {"command":"curl https://example.test"}.`,
		"If the operator approves, retry this exact tool call within 10 minutes. If the authorization expires, stop and wait for the operator to return — say what you were doing and that approval expired; do not keep retrying.",
		"Do not alter or broaden the action.",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("Guidance() = %q, missing %q", got, want)
		}
	}
}

func TestGuidanceAskIncludesRuleIDAndExplainReportCommands(t *testing.T) {
	for _, ruleID := range []string{"P3.unresolved", "P1.rm-rf", "unknown-native-tool"} {
		v := policy.Verdict{Decision: policy.Ask, RuleID: ruleID, Reason: "needs review"}
		got := Guidance(v, `bash {"command":"x"}`)
		for _, want := range []string{ruleID, "guardrail explain", "guardrail report"} {
			if !strings.Contains(got, want) {
				t.Fatalf("Guidance(%s) = %q, missing %q", ruleID, got, want)
			}
		}
	}
}

func TestGuidanceDenyIsActionablePerRule(t *testing.T) {
	cases := []struct {
		ruleID string
		reason string
		wants  []string
	}{
		{
			ruleID: "capability-deny",
			wants:  []string{"outside the Guardrail boundary on this plane", "Do not retry it", "in-session tools", "tell the operator", "continue"},
		},
		{
			// #760: the Code Mode deny names the route this plane does offer.
			ruleID: "capability-deny",
			reason: engine.OpencodeCodeModeReason,
			wants:  []string{"Do not retry execute", "<server>_<tool>", "guardrail doctor", "continue"},
		},
		{
			ruleID: "capability-delegation-unverified",
			wants:  []string{"Do not delegate", "perform the work yourself in this session", "continue"},
		},
		{
			ruleID: "unknown-native-tool",
			wants:  []string{"unclassified", "supported tool", "continue"},
		},
		{
			ruleID: "capability-input-missing",
			wants:  []string{"could not be projected", "explicit file paths", "continue"},
		},
		{
			ruleID: "capability-input-invalid",
			wants:  []string{"could not be projected", "full HTTP URL", "continue"},
		},
		{
			ruleID: "P4.secret-path",
			wants:  []string{"secret_allow", "Exclude this path", "continue the rest of the task"},
		},
		{
			ruleID: "P5.self-config",
			wants:  []string{"Guardrail-protected", "operator", "Continue other work"},
		},
		{
			ruleID: "P6.egress",
			// #125 replaced the placeholder-host batch grant, which never
			// unblocked curl, with the fetch path; the grant and the offline
			// continuation stay.
			wants: []string{"guardrail fetch <url>", "not curl or wget", "guardrail egress grant", "continue offline work"},
		},
		{
			ruleID: "P1.rm-rf",
			wants:  []string{"Destructive", "do not retry", "reversible alternative", "continue the task"},
		},
		{
			ruleID: "P1.git-push-force",
			wants:  []string{"Destructive", "do not retry", "continue the task"},
		},
		{
			ruleID: "P2.git-reset-hard",
			wants:  []string{"Protected git state", "git revert", "continue"},
		},
		{
			ruleID: "P2.git-protected-path",
			wants:  []string{"Protected git state", "continue"},
		},
		{
			ruleID: "P4.symlink-escape",
			wants:  []string{"Symlink escape", "real target path", "continue"},
		},
		{
			ruleID: "P6.download-pipe-shell",
			wants:  []string{"piped into a shell", "Download to a file", "separate reviewed step"},
		},
		{
			ruleID: "P4.secret-in-text",
			wants:  []string{"mentioned in the command's text", "not a shell literal", "Write or Edit tool", "continue"},
		},
		{
			ruleID: "P5.self-config",
			reason: "interpreter input mentions guardrail night control; Guardrail cannot tell a mention from an invocation",
			wants:  []string{"mention", "Write or Edit tool", "continue"},
		},
	}
	for _, tc := range cases {
		reason := tc.reason
		if reason == "" {
			reason = "unit-test reason"
		}
		v := policy.Verdict{Decision: policy.Deny, RuleID: tc.ruleID, Reason: reason}
		got := Guidance(v, `bash {"command":"x"}`)
		prefix := "Guardrail denied this action: " + reason + "."
		if !strings.HasPrefix(got, prefix) {
			t.Errorf("%s: Guidance() = %q, want prefix %q", tc.ruleID, got, prefix)
		}
		if strings.Contains(got, "Choose a safe alternative") {
			t.Errorf("%s: Guidance() = %q contains dead-end phrase", tc.ruleID, got)
		}
		for _, want := range tc.wants {
			if !strings.Contains(got, want) {
				t.Errorf("%s: Guidance() = %q, missing %q", tc.ruleID, got, want)
			}
		}
	}
}

// The Code Mode deny carries its own next step, and both must reach the
// model whole: an oversized reason is elided in the middle (#616), which
// would drop the route the plane does offer.
func TestOpencodeCodeModeDenyGuidanceFitsTheModelBudget(t *testing.T) {
	tc, err := ParseOpencode(strings.NewReader(`{"session_id":"s1","event":"pre","tool":"execute","cwd":"/repo","arguments":{"code":"return 1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := modelDeny(engine.Evaluate(tc, &policy.Policy{}))
	for _, want := range []string{engine.OpencodeCodeModeReason, "<server>_<tool>", "guardrail doctor", "capability-deny"} {
		if !strings.Contains(got, want) {
			t.Errorf("model-facing deny lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "…") || strings.Contains(got, "[...]") {
		t.Errorf("the deny was elided:\n%s", got)
	}
	if n := len([]rune(got)); n > maxModelFacingRunes {
		t.Errorf("model-facing deny is %d runes, cap %d", n, maxModelFacingRunes)
	}
}

func TestGuidanceDenyFallbackStillDirectsWork(t *testing.T) {
	v := policy.Verdict{Decision: policy.Deny, RuleID: "P9.something-new", Reason: "future rule"}
	got := Guidance(v, `bash {"command":"x"}`)
	if !strings.Contains(got, "Guardrail denied this action: future rule.") {
		t.Fatalf("Guidance() = %q, missing denial prefix", got)
	}
	if strings.Contains(got, "Choose a safe alternative") || strings.Contains(got, "It cannot be authorized.") {
		t.Fatalf("Guidance() = %q, fallback is a dead end", got)
	}
	for _, want := range []string{"Do not retry this exact call", "other means", "operator"} {
		if !strings.Contains(got, want) {
			t.Fatalf("Guidance() = %q, missing %q", got, want)
		}
	}
}

// #616: a long reason used to push everything after it past the 512-rune
// model cut, so the agent lost exactly the parts that say what to report
// (the rule ID) and what to do next. The reason is bounded, never the tail.
func TestDenyTailSurvivesLongReasons(t *testing.T) {
	v := policy.Verdict{Decision: policy.Deny, RuleID: "P1.rm-rf", Reason: strings.Repeat("r", 400)}
	got := guidanceForModel(v, `bash {"command":"x"}`)
	for _, want := range []string{"rule ID (P1.rm-rf)", "Do not work around it silently.", "…"} {
		if !strings.Contains(got, want) {
			t.Errorf("long reason pushed %q past the bound:\n%s", want, got)
		}
	}
	if n := len([]rune(got)); n > 512 {
		t.Errorf("composed deny is %d runes, over the model budget", n)
	}
}
