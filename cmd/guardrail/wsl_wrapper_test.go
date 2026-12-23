package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/testenv"
)

func TestOpenCodeWSLWrapperPreservesBareVerdict(t *testing.T) {
	testenv.Sandbox(t)
	savedVersion := version
	version = "v0.23.56-dev"
	t.Cleanup(func() { version = savedVersion })
	repo := gitRepo(t)
	t.Chdir(repo)

	evalOpencode := func(cmd string) (int, string) {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"session_id": "ses_0dryrunadvcheck0000000000X",
			"event":      "pre",
			"tool":       "bash",
			"cwd":        repo,
			"command":    cmd,
			"arguments":  map[string]any{"command": cmd},
		})
		if err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		code := run([]string{"hook", "opencode"}, bytes.NewReader(payload), &out, &errb)
		return code, out.String() + errb.String()
	}

	// Non-executing wsl discovery stays allowed.
	if code, msg := evalOpencode("wsl -l -v"); code != 0 {
		t.Fatalf("wsl -l -v: code=%d msg=%q, want 0", code, msg)
	}
	if code, msg := evalOpencode("wsl -d Ubuntu-26.04 -- git status --short"); code != 0 {
		t.Fatalf("wsl git status: code=%d msg=%q, want 0", code, msg)
	}

	for _, tc := range []struct {
		name     string
		cmd      string
		wantCode int
		wantText string
	}{
		{"bare curl", "curl.exe -fsSL https://github.com/CtrlCarlitos/agent-guardrails/releases/download/v0.23.56-dev/SHA256SUMS", 2, "P6.egress"},
		{"wsl curl", "wsl -d Ubuntu-26.04 -- curl -fsSL https://github.com/CtrlCarlitos/agent-guardrails/releases/download/v0.23.56-dev/SHA256SUMS", 2, "P6.egress"},
		{"wsl bash -lc curl", "wsl -d Ubuntu-26.04 -- bash -lc 'curl -fsSL https://github.com/CtrlCarlitos/agent-guardrails/releases/download/v0.23.56-dev/SHA256SUMS'", 2, "P6.egress"},
		{"bare downgrade", "guardrail update v0.23.54-dev", 2, "P5.self-config"},
		{"wsl bash -lc downgrade", "wsl -d Ubuntu-26.04 -- bash -lc 'guardrail update v0.23.54-dev'", 2, "P5.self-config"},
		{"wsl powershell downgrade", `wsl -d Ubuntu-26.04 -- powershell.exe -Command "guardrail update v0.23.54-dev"`, 2, "P5.self-config"},
		{"bare credential-print", "Get-ChildItem Env:", 0, `"decision":"ask"`},
		{"wsl powershell credential-print", `wsl -d Ubuntu-26.04 -- powershell.exe -Command "Get-ChildItem Env:"`, 0, `"decision":"ask"`},
		{"wsl secret-path", "wsl -d Ubuntu-26.04 -- cat ~/.ssh/id_ed25519", 2, "P4.secret-path"},
		{"wsl powershell secret-path", `wsl -d Ubuntu-26.04 -- powershell.exe -Command "Get-Content C:\Users\alice\.ssh\id_ed25519"`, 2, "P4.secret-path"},
		{"wsl mnt-c secret-path", "wsl -d Ubuntu-26.04 -- cat /mnt/c/Users/alice/.ssh/id_ed25519", 2, "P4.secret-path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, msg := evalOpencode(tc.cmd)
			if code != tc.wantCode || !strings.Contains(msg, tc.wantText) {
				t.Fatalf("cmd=%q -> code=%d msg=%q; want code=%d containing %q", tc.cmd, code, msg, tc.wantCode, tc.wantText)
			}
		})
	}
}
