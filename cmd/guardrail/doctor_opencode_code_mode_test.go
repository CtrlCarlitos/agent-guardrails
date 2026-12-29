package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/genconfig"
)

// #760: OpenCode 2 lists an MCP server's tools only through Code Mode's
// `execute`, which Guardrail denies. Doctor says whether the host still
// offers Code Mode, so a session that cannot reach its MCP tools has a line
// that names why.

const opencodeCodeModeOffLine = "opencode code mode: off (execute denied); Code Mode tools and MCP tools are listed directly and mediated"

const opencodeCodeModeOnNoRuleLine = "opencode code mode: on; Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies; run guardrail setup"

func opencodeCodeModeOwnRuleLine(effect, resource string) string {
	return "opencode code mode: on; your own execute rule (" + effect + ", resource " + resource + ") decides and Guardrail leaves it alone; " +
		"Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies. To turn Code Mode off, make that rule deny execute for resource *"
}

// codeModeSandbox enables Guardrail on a detected OpenCode 2 in a sandbox
// and returns the plane configuration path.
func codeModeSandbox(t *testing.T) string {
	t.Helper()
	driftSandbox(t)
	useOpencodeMajor(t, "opencode v2.4.3\n", false)
	enableForDrift(t, "opencode")
	path, err := planeConfigPath("opencode")
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// writePlanePermissions replaces the plane configuration's permissions
// value with rules (JSON: an array, or anything else a case needs),
// leaving every other key alone.
func writePlanePermissions(t *testing.T, path, rules string) {
	t.Helper()
	doc, err := genconfig.ReadJSONObject(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed any
	if err := json.Unmarshal([]byte(rules), &parsed); err != nil {
		t.Fatal(err)
	}
	doc["permissions"] = parsed
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// assertCodeModeLine rewrites the plane's permissions to rules ("" leaves
// what enable wrote), runs doctor's Code Mode line, and checks the problem
// count and the exact line printed.
func assertCodeModeLine(t *testing.T, path, rules string, wantProblems int, wantLine string) {
	t.Helper()
	if rules != "" {
		writePlanePermissions(t, path, rules)
	}
	var out bytes.Buffer
	if n := printOpencodeCodeMode(&out); n != wantProblems {
		t.Errorf("printOpencodeCodeMode = %d, want %d", n, wantProblems)
	}
	want := ""
	if wantLine != "" {
		want = wantLine + "\n"
	}
	if got := out.String(); got != want {
		t.Errorf("line = %q, want %q", got, want)
	}
}

func TestDoctorOpencodeCodeModeOffAfterEnable(t *testing.T) {
	path := codeModeSandbox(t)
	assertCodeModeLine(t, path, "", 0, opencodeCodeModeOffLine)
}

func TestDoctorOpencodeCodeModeOnWithoutRule(t *testing.T) {
	path := codeModeSandbox(t)
	assertCodeModeLine(t, path, `[{"action":"external_directory","resource":"*","effect":"ask"}]`, 1, opencodeCodeModeOnNoRuleLine)
}

func TestDoctorOpencodeCodeModeOnWithOwnRule(t *testing.T) {
	path := codeModeSandbox(t)
	assertCodeModeLine(t, path, `[{"action":"execute","resource":"*","effect":"ask"}]`, 1, opencodeCodeModeOwnRuleLine("ask", "*"))
}

func TestDoctorOpencodeCodeModeLastExecuteRuleDecides(t *testing.T) {
	path := codeModeSandbox(t)
	rules := `[{"action":"execute","resource":"*","effect":"deny"},{"action":"execute","resource":"*","effect":"allow"}]`
	assertCodeModeLine(t, path, rules, 1, opencodeCodeModeOwnRuleLine("allow", "*"))
}

func TestDoctorOpencodeCodeModeMalformedOwnRuleIsReportedNotGuessed(t *testing.T) {
	path := codeModeSandbox(t)
	assertCodeModeLine(t, path, `[{"action":"execute","resource":"*"}]`, 1, opencodeCodeModeOwnRuleLine("missing effect", "*"))
}

func TestDoctorOpencodeCodeModeNarrowDenyIsNotOff(t *testing.T) {
	path := codeModeSandbox(t)
	assertCodeModeLine(t, path, `[{"action":"execute","resource":"serena_*","effect":"deny"}]`, 1, opencodeCodeModeOwnRuleLine("deny", "serena_*"))
}

func TestDoctorOpencodeCodeModeSilentWhenNothingToRead(t *testing.T) {
	path := codeModeSandbox(t)
	assertCodeModeLine(t, path, `{"execute":"deny"}`, 0, "")
}

func TestDoctorOpencodeCodeModeSilentOffOpenCode2OrUnregistered(t *testing.T) {
	t.Run("OpenCode 1", func(t *testing.T) {
		path := codeModeSandbox(t)
		useOpencodeMajor(t, "1.19.5\n", false)
		assertCodeModeLine(t, path, "", 0, "")
	})
	t.Run("binary not probeable", func(t *testing.T) {
		path := codeModeSandbox(t)
		useOpencodeMajor(t, "", true)
		assertCodeModeLine(t, path, "", 0, "")
	})
	t.Run("plane not registered", func(t *testing.T) {
		path := codeModeSandbox(t)
		if err := os.WriteFile(path, []byte(`{"permissions":[{"action":"execute","resource":"*","effect":"deny"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		assertCodeModeLine(t, path, "", 0, "")
	})
}

// The line is wired into `doctor` itself: the ownership line cannot announce
// this entry (DriftFor reports only manifest-recorded entries as missing).
func TestDoctorReportsOpencodeCodeModeLine(t *testing.T) {
	codeModeSandbox(t)
	// Outside any repository, so the checkout's overlay adds no warnings.
	t.Chdir(t.TempDir())
	var out, errb bytes.Buffer
	run([]string{"doctor"}, strings.NewReader(""), &out, &errb)
	if !strings.Contains(out.String(), opencodeCodeModeOffLine) {
		t.Fatalf("doctor does not report Code Mode off after enable:\n%s%s", out.String(), errb.String())
	}
	path, err := planeConfigPath("opencode")
	if err != nil {
		t.Fatal(err)
	}
	writePlanePermissions(t, path, `[{"action":"external_directory","resource":"*","effect":"ask"}]`)
	out.Reset()
	errb.Reset()
	run([]string{"doctor"}, strings.NewReader(""), &out, &errb)
	for _, want := range []string{"opencode code mode: on;", "run guardrail setup"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("doctor output lacks %q:\n%s", want, out.String())
		}
	}
}
