package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/audit"
	"github.com/CtrlCarlitos/agent-guardrails/internal/testenv"
)

// forcedRemoval is an OpenCode envelope the plane contract marks: a worktree
// removal that forces (#777). Its ask is never answered by a retry, and the
// mark must survive every path the hook takes to the guidance and the audit.
const forcedRemoval = `{"session_id":"s1","event":"pre","tool":"opencode_worktree_remove","cwd":"/repo","call_id":"c1","arguments":{"directory":"/w","force":true}}`

// assertMarkedAsk checks one hook answer for the marked call: an ask whose
// guidance hands the call to the operator and offers no retry.
func assertMarkedAsk(t *testing.T, stage, out string) {
	t.Helper()
	if !strings.Contains(out, `"decision":"ask"`) || !strings.Contains(out, "do it themselves") {
		t.Errorf("%s: want an ask that hands the call to the operator:\n%s", stage, out)
	}
	for _, obsolete := range []string{"retry this exact tool call", "conversational approval"} {
		if strings.Contains(out, obsolete) {
			t.Errorf("%s: the guidance offers %q:\n%s", stage, obsolete, out)
		}
	}
}

// assertMarkedRecord checks that the audit carries the mark for the marked
// call. An empty transport accepts any.
func assertMarkedRecord(t *testing.T, transport string) {
	t.Helper()
	for _, rec := range auditRecords(t) {
		if rec.Tool != "opencode_worktree_remove" || (transport != "" && rec.Transport != transport) {
			continue
		}
		if rec.Decision != "ask" || rec.RuleID != "capability-external" || !rec.FreshApproval {
			t.Errorf("audit record = %+v; want ask/capability-external with FreshApproval", rec)
		}
		return
	}
	t.Fatalf("no audit record for the marked call (transport %q)", transport)
}

func TestHookCarriesTheFreshApprovalMark(t *testing.T) {
	testenv.SetState(t, t.TempDir())
	testenv.SetConfig(t, t.TempDir())
	t.Setenv("GUARDRAIL_CONFIG", "")
	var out, errb bytes.Buffer
	if code := run([]string{"hook", "opencode"}, strings.NewReader(forcedRemoval), &out, &errb); code != 0 {
		t.Fatalf("exit %d, want the ask's exit 0; stderr %s", code, errb.String())
	}
	assertMarkedAsk(t, "in-process", out.String()+errb.String())
	assertMarkedRecord(t, "")
}

// A hook answered by the resident engine daemon (ADR-0025) must carry the
// mark too. The daemon round-trips the verdict as JSON, on which the mark
// does not travel.
func TestHookThroughEngineDaemonKeepsTheFreshApprovalMark(t *testing.T) {
	testenv.SetState(t, t.TempDir())
	testenv.SetConfig(t, t.TempDir())
	t.Setenv("GUARDRAIL_CONFIG", "")
	useEngineDaemon(t)
	var out, errb bytes.Buffer
	if code := run([]string{"hook", "opencode"}, strings.NewReader(forcedRemoval), &out, &errb); code != 0 {
		t.Fatalf("exit %d, want the ask's exit 0; stderr %s", code, errb.String())
	}
	assertMarkedAsk(t, "daemon", out.String()+errb.String())
	assertMarkedRecord(t, "named-pipe-daemon")
}

// The operator reads the next step the agent was given. A marked ask hands
// the call to the operator and offers no retry.
func TestExplainGivesAMarkedAskTheFreshApprovalNextStep(t *testing.T) {
	t.Setenv("GUARDRAIL_CONFIG", "")
	repo := t.TempDir()
	path := writeExplainLog(t, audit.Record{TS: "2026-12-31T10:00:00Z", SessionID: "s1", Plane: "opencode", Tool: "opencode_worktree_remove", NativeTool: "opencode_worktree_remove", Event: "pre", Decision: "ask", RuleID: "capability-external", Reason: "reaches outside the session", RepoRoot: repo, FreshApproval: true})
	code, out, errOut := runExplain(t, repo, "--path", path)
	if code != 0 {
		t.Fatalf("exit = %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "do it themselves") {
		t.Errorf("explain does not hand the call to the operator:\n%s", out)
	}
	for _, obsolete := range []string{"retry this exact tool call", "conversational approval", "retry the exact call"} {
		if strings.Contains(out, obsolete) {
			t.Errorf("explain offers %q for a marked ask:\n%s", obsolete, out)
		}
	}
}
