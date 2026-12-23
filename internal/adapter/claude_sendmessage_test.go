package adapter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/engine"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

// Payloads are the PreToolUse tool_input shapes captured from Claude Code
// 2.1.325 (#541): the harness backfills recipient/recipient_kind from `to`.
func TestParseClaudeSendMessageClassifiesByTarget(t *testing.T) {
	cases := []struct {
		name       string
		input      string
		capability policy.Capability
		decision   policy.Decision
		rule       string
	}{
		{"spawned subagent id (captured)",
			`{"to":"ad1e02b482a45705f","summary":"s","message":"probe 1","type":"message","recipient":"ad1e02b482a45705f","recipient_kind":"agent","content":"probe 1"}`,
			policy.CapabilityDelegation, policy.Allow, "delegation-inherited"},
		{"labelled subagent id",
			`{"to":"areviewer-0123456789abcdef","message":"m"}`,
			policy.CapabilityDelegation, policy.Allow, "delegation-inherited"},
		{"subagent to its parent",
			`{"to":"main","message":"m","recipient_kind":"main"}`,
			policy.CapabilityDelegation, policy.Allow, "delegation-inherited"},
		{"subagent id without backfill (older builds)",
			`{"to":"a0caa7adade7d0075","message":"m"}`,
			policy.CapabilityDelegation, policy.Allow, "delegation-inherited"},
		{"local session by name (captured)",
			`{"to":"agent-guardrails-5a","summary":"s","message":"probe 2","type":"message","recipient":"agent-guardrails-5a","recipient_kind":"name","content":"probe 2"}`,
			policy.CapabilityExternal, policy.Ask, "capability-external"},
		{"session name with ref (captured)",
			`{"to":"agent-guardrails-5a [384338]","message":"probe 3","recipient_kind":"name"}`,
			policy.CapabilityExternal, policy.Ask, "capability-external"},
		{"remote control bridge address",
			`{"to":"bridge:session_01abc","message":"m","recipient_kind":"session"}`,
			policy.CapabilityExternal, policy.Ask, "capability-external"},
		{"agent-shaped to the harness did not tag as agent",
			`{"to":"a0caa7adade7d0075","message":"m","recipient_kind":"name"}`,
			policy.CapabilityExternal, policy.Ask, "capability-external"},
		{"uppercase hex is not a spawned id",
			`{"to":"a0CAA7ADADE7D0075","message":"m"}`,
			policy.CapabilityExternal, policy.Ask, "capability-external"},
		{"surrounding space is not a spawned id",
			`{"to":" a0caa7adade7d0075","message":"m"}`,
			policy.CapabilityExternal, policy.Ask, "capability-external"},
		{"missing to fails closed",
			`{"message":"m"}`,
			policy.CapabilityDeny, policy.Deny, "capability-deny"},
		{"empty to fails closed",
			`{"to":"","message":"m"}`,
			policy.CapabilityDeny, policy.Deny, "capability-deny"},
		{"non-string to fails closed",
			`{"to":["a0caa7adade7d0075"],"message":"m"}`,
			policy.CapabilityDeny, policy.Deny, "capability-deny"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			payload := `{"cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"SendMessage","tool_input":` + c.input + `}`
			tc, err := ParseClaude(strings.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			if tc.Capability != c.capability {
				t.Fatalf("capability = %q, want %q", tc.Capability, c.capability)
			}
			v := engine.Evaluate(tc, &policy.Policy{})
			if v.Decision != c.decision || v.RuleID != c.rule {
				t.Fatalf("verdict = %s/%s, want %s/%s", v.Decision, v.RuleID, c.decision, c.rule)
			}
		})
	}
}

func TestParseClaudeSendMessageResolvesLocalSessionAndAllowsGrantedRepo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	senderRepo := filepath.Join(home, "sender")
	receiverRepo := filepath.Join(home, "receiver")
	if err := os.MkdirAll(filepath.Join(receiverRepo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	sessDir := filepath.Join(home, ".claude", "sessions")
	if err := os.MkdirAll(sessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessDir, "384338.json"), []byte(`{"pid":384338,"cwd":`+strconvQuote(receiverRepo)+`,"name":"agent-guardrails-5a"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	payload := `{"cwd":` + strconvQuote(senderRepo) + `,"permission_mode":"auto","hook_event_name":"PreToolUse","tool_name":"SendMessage","tool_input":{"to":"agent-guardrails-5a [384338]","recipient_kind":"name","message":"secret-body-text"}}`
	tc, err := ParseClaude(strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if tc.PeerMessage == nil || tc.PeerMessage.ReceiverRoot != receiverRepo {
		t.Fatalf("PeerMessage = %+v, want ReceiverRoot=%s", tc.PeerMessage, receiverRepo)
	}

	// Ungranted: stays capability-external -> host-auto-ask-escalated in auto mode.
	denied := engine.Evaluate(tc, &policy.Policy{})
	if denied.Decision != policy.Deny || denied.RuleID != "host-auto-ask-escalated" {
		t.Fatalf("ungranted = %+v, want deny/host-auto-ask-escalated", denied)
	}

	// Granted: allowed with audit metadata (sender, receiver, bytes) and no content.
	allowed := engine.Evaluate(tc, &policy.Policy{SessionMessageRepos: []string{receiverRepo}})
	if allowed.Decision != policy.Allow || allowed.RuleID != "local-session-message-allowed" {
		t.Fatalf("granted = %+v, want allow/local-session-message-allowed", allowed)
	}
	if !strings.Contains(allowed.Reason, receiverRepo) || strings.Contains(allowed.Reason, "secret-body-text") {
		t.Fatalf("reason = %q, want receiverRoot without message content", allowed.Reason)
	}

	// Bridge target never resolves as local even if granted.
	bridgePayload := `{"cwd":` + strconvQuote(senderRepo) + `,"hook_event_name":"PreToolUse","tool_name":"SendMessage","tool_input":{"to":"bridge:session_01","recipient_kind":"name","message":"hi"}}`
	btc, err := ParseClaude(strings.NewReader(bridgePayload))
	if err != nil {
		t.Fatal(err)
	}
	if btc.PeerMessage != nil {
		t.Fatalf("bridge target must not set PeerMessage: %+v", btc.PeerMessage)
	}

	// Local cc-socks/<pid>.sock uds: reply resolves to receiverRepo and is allowed when granted.
	udsPayload := `{"cwd":` + strconvQuote(senderRepo) + `,"permission_mode":"bypassPermissions","hook_event_name":"PreToolUse","tool_name":"SendMessage","tool_input":{"to":"uds:/run/user/1000/cc-socks/384338.sock","recipient_kind":"uds","message":"reply-secret"}}`
	utc, err := ParseClaude(strings.NewReader(udsPayload))
	if err != nil {
		t.Fatal(err)
	}
	if utc.PeerMessage == nil || utc.PeerMessage.ReceiverRoot != receiverRepo {
		t.Fatalf("uds PeerMessage = %+v, want ReceiverRoot=%s", utc.PeerMessage, receiverRepo)
	}
	udsAllowed := engine.Evaluate(utc, &policy.Policy{SessionMessageRepos: []string{receiverRepo}})
	if udsAllowed.Decision != policy.Allow || udsAllowed.RuleID != "local-session-message-allowed" {
		t.Fatalf("granted uds reply = %+v, want allow/local-session-message-allowed", udsAllowed)
	}

	// Arbitrary non-cc-socks uds socket must NOT resolve as a local session.
	evilUds := `{"cwd":` + strconvQuote(senderRepo) + `,"permission_mode":"bypassPermissions","hook_event_name":"PreToolUse","tool_name":"SendMessage","tool_input":{"to":"uds:/tmp/other.sock","recipient_kind":"uds","message":"hi"}}`
	etc, err := ParseClaude(strings.NewReader(evilUds))
	if err != nil {
		t.Fatal(err)
	}
	if etc.PeerMessage != nil {
		t.Fatalf("non-cc-socks uds must not set PeerMessage: %+v", etc.PeerMessage)
	}
}

func strconvQuote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
