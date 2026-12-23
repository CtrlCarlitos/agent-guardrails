package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

func TestSessionMessagesCLIGrantListRevokeAndPostureWarning(t *testing.T) {
	setOperatorEnv(t)
	sender := gitRepo(t)
	receiver := gitRepo(t)
	senderRoot, _ := policy.FindRepoRoot(sender)
	receiverRoot, _ := policy.FindRepoRoot(receiver)
	receiverRoot = filepath.Clean(receiverRoot)

	// Non-terminal is refused.
	var out, errb bytes.Buffer
	if code := cmdSessionMessages([]string{"grant", "--to", receiverRoot}, false, senderRoot, &out, &errb); code != 2 {
		t.Fatalf("non-terminal code=%d err=%q", code, errb.String())
	}

	// Looser posture on receiver warns loudly.
	if err := os.WriteFile(filepath.Join(receiverRoot, "guardrail.toml"), []byte("waive = [\"P6.egress\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := cmdSessionMessages([]string{"grant", "--to", receiverRoot}, true, senderRoot, &out, &errb); code != 0 {
		t.Fatalf("grant code=%d err=%q", code, errb.String())
	}
	if !strings.Contains(errb.String(), "warning:") {
		t.Fatalf("expected looser-posture warning in stderr, got %q", errb.String())
	}

	op, err := policy.LoadOperatorConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !op.AllowsSessionMessage(senderRoot, receiverRoot) {
		t.Fatal("waivers.toml did not persist session_message_repos")
	}

	out.Reset()
	if code := cmdSessionMessages([]string{"list"}, true, senderRoot, &out, &errb); code != 0 || !strings.Contains(out.String(), receiverRoot) {
		t.Fatalf("list code=%d out=%q", code, out.String())
	}

	out.Reset()
	if code := cmdSessionMessages([]string{"revoke", "--to", receiverRoot}, true, senderRoot, &out, &errb); code != 0 {
		t.Fatalf("revoke code=%d err=%q", code, errb.String())
	}
	op, _ = policy.LoadOperatorConfig()
	if op.AllowsSessionMessage(senderRoot, receiverRoot) {
		t.Fatal("revoke did not remove session_message_repos")
	}
}
