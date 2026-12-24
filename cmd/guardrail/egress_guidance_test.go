package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
	"github.com/CtrlCarlitos/agent-guardrails/internal/testenv"
)

// #125: agents skipped web fetches because nothing told them the path exists
// before their first deny. The session posture names it up front.
func TestSessionStartPostureNamesTheWebAccessPath(t *testing.T) {
	testenv.SetState(t, t.TempDir())
	testenv.SetConfig(t, t.TempDir())
	t.Setenv("GUARDRAIL_CONFIG", "")
	payload := `{"session_id":"s1","cwd":"/tmp","hook_event_name":"SessionStart"}`
	var out, errb bytes.Buffer
	if code := run([]string{"hook", "claude"}, strings.NewReader(payload), &out, &errb); code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errb.String())
	}
	var got struct {
		HookSpecificOutput struct {
			AdditionalContext string `json:"additionalContext"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode %q: %v", out.String(), err)
	}
	posture := got.HookSpecificOutput.AdditionalContext
	for _, want := range []string{"guardrail fetch <url>", "guardrail egress grant --scope repo --host", "passkey", "hand the operator the line", "instead of assuming it will be denied", "guardrail explain"} {
		if !strings.Contains(posture, want) {
			t.Errorf("SessionStart posture missing %q:\n%s", want, posture)
		}
	}
}

// `guardrail fetch` to an unapproved host must print the exact grant to run.
func TestFetchUnapprovedHostPrintsTheExactGrant(t *testing.T) {
	testenv.SetState(t, t.TempDir())
	testenv.SetConfig(t, t.TempDir())
	t.Setenv("GUARDRAIL_CONFIG", "")
	t.Chdir(t.TempDir())
	var out, errb bytes.Buffer
	if code := run([]string{"fetch", "https://starship.rs/presets/"}, strings.NewReader(""), &out, &errb); code != 1 {
		t.Fatalf("exit=%d stderr=%q", code, errb.String())
	}
	if want := policy.WebHostGrantCommand("starship.rs"); !strings.Contains(errb.String(), want) {
		t.Fatalf("stderr %q does not name %q", errb.String(), want)
	}
}

func TestSSHDenyGuidanceNamesSSHGrantInsteadOfFetch(t *testing.T) {
	testenv.SetState(t, t.TempDir())
	testenv.SetConfig(t, t.TempDir())
	t.Setenv("GUARDRAIL_CONFIG", "")
	payload := `{"session_id":"s1","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ssh user@bastion.example.test ls"}}`
	var out, errb bytes.Buffer
	code := run([]string{"hook", "claude"}, strings.NewReader(payload), &out, &errb)
	if code != 2 {
		t.Fatalf("exit=%d out=%q stderr=%q", code, out.String(), errb.String())
	}
	got := errb.String()
	if !strings.Contains(got, "--ssh") || !strings.Contains(got, "Git over SSH") {
		t.Fatalf("ssh deny guidance %q should name --ssh grant and git-over-SSH exemption", got)
	}
}

func TestFetchHelpExitsZero(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"fetch", "--help"}, strings.NewReader(""), &out, &errb); code != 0 {
		t.Fatalf("fetch --help exit=%d stderr=%q", code, errb.String())
	}
	if !strings.Contains(out.String(), "guardrail fetch <url>") {
		t.Fatalf("fetch --help stdout = %q, want usage", out.String())
	}
}

func TestFetchRefusalIncludesRuleID(t *testing.T) {
	testenv.SetState(t, t.TempDir())
	testenv.SetConfig(t, t.TempDir())
	t.Setenv("GUARDRAIL_CONFIG", "")
	t.Chdir(t.TempDir())
	var out, errb bytes.Buffer
	if code := run([]string{"fetch", "https://starship.rs/presets/"}, strings.NewReader(""), &out, &errb); code != 1 {
		t.Fatalf("exit=%d stderr=%q", code, errb.String())
	}
	if !strings.Contains(errb.String(), "fetch-host") {
		t.Fatalf("stderr %q does not include RuleID fetch-host", errb.String())
	}
}

func TestUsageMentionsSSHEgressOption(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--help"}, strings.NewReader(""), &out, &errb); code != 0 {
		t.Fatalf("--help exit=%d", code)
	}
	if !strings.Contains(out.String(), "[--ssh]") || !strings.Contains(out.String(), "egress_allowlist") {
		t.Fatalf("top-level usage missing [--ssh] / egress_allowlist:\n%s", out.String())
	}
}
