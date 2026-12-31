package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
		"Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies. " +
		"To turn Code Mode off, make that rule deny execute for resource *, then run guardrail setup so the manifest records it as yours " +
		"(plane disable leaves it in place)"
}

// opencodeCodeModeOwnRuleLineTaken is the own-rule line when the next setup
// will not record the rule as the operator's: no manifest covers it, or an
// earlier setup already recorded it as Guardrail's. Plane disable takes it.
func opencodeCodeModeOwnRuleLineTaken(effect, resource string) string {
	return "opencode code mode: on; your own execute rule (" + effect + ", resource " + resource + ") decides and Guardrail leaves it alone; " +
		"Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies. " +
		"To turn Code Mode off, make that rule deny execute for resource *, then run guardrail setup so the manifest records it " +
		"(it is recorded as Guardrail's this time, so plane disable takes it)"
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
	// The operator's rule predates any record of a deny.
	forgetRecordedExecuteDeny(t, path)
	assertCodeModeLine(t, path, `[{"action":"execute","resource":"*","effect":"ask"}]`, 1, opencodeCodeModeOwnRuleLine("ask", "*"))
}

func TestDoctorOpencodeCodeModeLastExecuteRuleDecides(t *testing.T) {
	path := codeModeSandbox(t)
	forgetRecordedExecuteDeny(t, path)
	rules := `[{"action":"execute","resource":"*","effect":"deny"},{"action":"execute","resource":"*","effect":"allow"}]`
	assertCodeModeLine(t, path, rules, 1, opencodeCodeModeOwnRuleLine("allow", "*"))
}

func TestDoctorOpencodeCodeModeMalformedOwnRuleIsReportedNotGuessed(t *testing.T) {
	path := codeModeSandbox(t)
	forgetRecordedExecuteDeny(t, path)
	assertCodeModeLine(t, path, `[{"action":"execute","resource":"*"}]`, 1, opencodeCodeModeOwnRuleLine("missing effect", "*"))
}

func TestDoctorOpencodeCodeModeNarrowDenyIsNotOff(t *testing.T) {
	path := codeModeSandbox(t)
	forgetRecordedExecuteDeny(t, path)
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

// forgetRecordedExecuteDeny removes the execute deny from the opencode
// ownership manifest: the state a machine is in right after upgrading from a
// release that did not write it.
func forgetRecordedExecuteDeny(t *testing.T, path string) {
	t.Helper()
	m, err := genconfig.LoadManifest("opencode", path)
	if err != nil || m == nil {
		t.Fatalf("manifest not written: %v", err)
	}
	kept := m.Entries[:0]
	dropped := 0
	for _, entry := range m.Entries {
		if rule, ok := entry.Value.(map[string]any); ok && rule["action"] == "execute" {
			dropped++
			continue
		}
		kept = append(kept, entry)
	}
	if dropped != 1 {
		t.Fatalf("dropped %d execute entries from the manifest, want 1", dropped)
	}
	m.Entries = kept
	record, err := genconfig.ManifestPath("opencode", path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// deletePlaneKey removes one key from the plane configuration, leaving
// every other key alone.
func deletePlaneKey(t *testing.T, path, key string) {
	t.Helper()
	doc, err := genconfig.ReadJSONObject(path)
	if err != nil {
		t.Fatal(err)
	}
	delete(doc, key)
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A registered OpenCode 2 whose configuration has no permissions key at all
// offers Code Mode exactly as one with no execute rule does.
func TestDoctorOpencodeCodeModeOnWithoutPermissionsKey(t *testing.T) {
	path := codeModeSandbox(t)
	deletePlaneKey(t, path, "permissions")
	assertCodeModeLine(t, path, "", 1, opencodeCodeModeOnNoRuleLine)
}

// The upgrade shape: a manifest written by a release without the execute
// deny, so no ownership record can report it missing. The repair the doctor
// line names must be real. setupEnableReason gates `guardrail setup`,
// `plane enable` and the next-steps block, so it owes a re-enable here and
// nothing once the deny is written.
func TestSetupEnableReasonOwesAReenableUntilTheExecuteDenyIsWritten(t *testing.T) {
	path := codeModeSandbox(t)
	forgetRecordedExecuteDeny(t, path)
	writePlanePermissions(t, path, `[{"action":"external_directory","resource":"*","effect":"ask"}]`)

	reason, err := setupEnableReason("opencode")
	if err != nil {
		t.Fatal(err)
	}
	if reason == "" {
		t.Fatal("setupEnableReason owes nothing on a registered OpenCode 2 without an execute rule; guardrail setup would answer already enabled")
	}
	enableForDrift(t, "opencode")
	if reason, err := setupEnableReason("opencode"); err != nil || reason != "" {
		t.Fatalf("after the re-enable: reason = %q, %v; want none", reason, err)
	}
	assertCodeModeLine(t, path, "", 0, opencodeCodeModeOffLine)
}

// The other doctor states owe nothing: with the deny written there is nothing
// to do, and beside an execute rule of the operator's own the merge changes
// nothing, which setup's convergence check would report as "still differs".
func TestSetupEnableReasonOwesNothingForOffOrAnOperatorsExecuteRule(t *testing.T) {
	t.Run("off after enable", func(t *testing.T) {
		codeModeSandbox(t)
		if reason, err := setupEnableReason("opencode"); err != nil || reason != "" {
			t.Fatalf("reason = %q, %v; want none", reason, err)
		}
	})
	t.Run("operator's own execute rule", func(t *testing.T) {
		path := codeModeSandbox(t)
		forgetRecordedExecuteDeny(t, path)
		rules := `[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"ask"}]`
		writePlanePermissions(t, path, rules)
		if reason, err := setupEnableReason("opencode"); err != nil || reason != "" {
			t.Fatalf("reason = %q, %v; want none", reason, err)
		}
	})
}

// The own-rule line's advice is a real repair. Once the operator's rule
// denies execute for resource *, doctor reads off, but the rule now matches
// what Guardrail generates and no manifest records it, so the ownership
// line calls it stale. `guardrail setup` then submits a reconcile re-enable
// for the registered plane, which adopts the rule: drift is clean
// afterwards. An adopted rule is the operator's, and disable leaves it.
func TestDoctorOpencodeCodeModeOwnRuleAdviceEndsRecordedAndOff(t *testing.T) {
	path := codeModeSandbox(t)
	forgetRecordedExecuteDeny(t, path)
	const ownAsk = `[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"ask"}]`
	writePlanePermissions(t, path, ownAsk)
	assertCodeModeLine(t, path, "", 1, opencodeCodeModeOwnRuleLine("ask", "*"))
	if reason, err := setupEnableReason("opencode"); err != nil || reason != "" {
		t.Fatalf("with the operator's ask rule: reason = %q, %v; want none", reason, err)
	}

	// The operator follows the line's advice.
	const ownDeny = `[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"deny"}]`
	writePlanePermissions(t, path, ownDeny)
	assertCodeModeLine(t, path, "", 0, opencodeCodeModeOffLine)
	if report, err := planeOwnershipDrift("opencode"); err != nil || len(report.Stale) != 1 {
		t.Fatalf("after the edit: stale = %v, %v; want the edited rule unclaimed", report.Stale, err)
	}

	// `guardrail setup` submits a reconcile re-enable for the registered
	// plane, and nothing else: that is the merge which adopts the rule.
	useInstalledPlanes(t, "opencode")
	useTransport(t, []string{"approved"})
	stubSetupGates(t, false, 0, 0)
	seen := countSubmits(t)
	code, out, errb := runSetup(t, "--planes", "opencode")
	if code != 0 {
		t.Fatalf("setup: exit = %d; stdout=%q stderr=%q", code, out, errb)
	}
	if len(*seen) != 1 || (*seen)[0].Action != "plane-enable" || (*seen)[0].Parameters["reconcile_ownership"] != "opencode" {
		t.Fatalf("setup submitted %d request(s); want one plane-enable with reconcile_ownership=opencode: %+v", len(*seen), *seen)
	}
	if reason, err := setupEnableReason("opencode"); err != nil || reason != "" {
		t.Fatalf("after setup: reason = %q, %v; want none", reason, err)
	}
	doc, err := genconfig.ReadJSONObject(path)
	if err != nil {
		t.Fatal(err)
	}
	perms, _ := doc["permissions"].([]any)
	if len(perms) != 2 {
		t.Fatalf("setup must adopt the operator's deny rule, not remove it: %#v", perms)
	}
	if rule, ok := perms[1].(map[string]any); !ok || rule["action"] != "execute" || rule["effect"] != "deny" {
		t.Fatalf("the adopted rule must still be the operator's execute deny: %#v", perms[1])
	}

	// An adopted rule is the operator's: disable leaves it, and takes
	// Guardrail's own entries.
	if _, err := genconfig.RemovePlaneFromReporting(path, "opencode"); err != nil {
		t.Fatal(err)
	}
	doc, err = genconfig.ReadJSONObject(path)
	if err != nil {
		t.Fatal(err)
	}
	perms, _ = doc["permissions"].([]any)
	if len(perms) != 1 {
		t.Fatalf("after disable: permissions = %#v, want only the operator's execute deny", perms)
	}
	if rule, ok := perms[0].(map[string]any); !ok || rule["action"] != "execute" || rule["effect"] != "deny" {
		t.Fatalf("after disable: the operator's rule must stay: %#v", perms)
	}
	if _, has := doc["plugins"]; has {
		t.Fatalf("after disable: Guardrail's plugin entry must go: %#v", doc["plugins"])
	}
}

// Malformed entries never become a verdict: a non-string effect or resource
// is named as missing, a non-map element is skipped, a non-string action is
// no execute rule, and a null array is not read (#764, M3).
func TestReadOpencodeCodeModeIgnoresMalformedEntries(t *testing.T) {
	cases := []struct {
		name                     string
		body                     string
		wantMode                 opencodeCodeMode
		wantEffect, wantResource string
	}{
		{"non-string effect", `{"permissions":[{"action":"execute","resource":"*","effect":1}]}`, opencodeCodeModeOnOwnRule, "missing effect", "*"},
		{"non-string resource", `{"permissions":[{"action":"execute","resource":7,"effect":"deny"}]}`, opencodeCodeModeOnOwnRule, "deny", "missing resource"},
		{"non-map elements around the rule", `{"permissions":["x",42,null,["y"],{"action":"execute","resource":"*","effect":"allow"},false]}`, opencodeCodeModeOnOwnRule, "allow", "*"},
		{"non-string action is no execute rule", `{"permissions":[{"action":5,"resource":"*","effect":"deny"}]}`, opencodeCodeModeOnNoRule, "", ""},
		{"null permissions", `{"permissions":null}`, opencodeCodeModeUnknown, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "opencode.json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			mode, effect, resource := readOpencodeCodeMode(path)
			if mode != tc.wantMode || effect != tc.wantEffect || resource != tc.wantResource {
				t.Fatalf("readOpencodeCodeMode = (%d, %q, %q), want (%d, %q, %q)",
					mode, effect, resource, tc.wantMode, tc.wantEffect, tc.wantResource)
			}
		})
	}
}

// Without a record of the permission rules — no manifest, or one that
// records only the plugins entry — setup adopts the rule unmarked and
// `plane disable` takes it. The line says so instead of promising otherwise.
func TestDoctorOpencodeCodeModeOwnRuleLineSaysWhenDisableTakesTheRule(t *testing.T) {
	const ownAsk = `[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"ask"}]`
	t.Run("Guardrail's deny on record, replaced by the operator", func(t *testing.T) {
		path := codeModeSandbox(t)
		writePlanePermissions(t, path, ownAsk)
		assertCodeModeLine(t, path, "", 1, opencodeCodeModeOwnRuleLineTaken("ask", "*"))
	})
	t.Run("no manifest", func(t *testing.T) {
		path := codeModeSandbox(t)
		record, err := genconfig.ManifestPath("opencode", path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(record); err != nil {
			t.Fatal(err)
		}
		writePlanePermissions(t, path, ownAsk)
		assertCodeModeLine(t, path, "", 1, opencodeCodeModeOwnRuleLineTaken("ask", "*"))
	})
	t.Run("manifest records only the plugins entry", func(t *testing.T) {
		path := codeModeSandbox(t)
		m, err := genconfig.LoadManifest("opencode", path)
		if err != nil || m == nil {
			t.Fatalf("manifest not written: %v", err)
		}
		kept := m.Entries[:0]
		for _, entry := range m.Entries {
			if len(entry.Path) == 1 && entry.Path[0] == "plugins" {
				kept = append(kept, entry)
			}
		}
		m.Entries = kept
		record, err := genconfig.ManifestPath("opencode", path)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(record, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		writePlanePermissions(t, path, ownAsk)
		assertCodeModeLine(t, path, "", 1, opencodeCodeModeOwnRuleLineTaken("ask", "*"))
	})
	t.Run("recorded as Guardrail's by an earlier setup", func(t *testing.T) {
		path := codeModeSandbox(t)
		// No manifest, as after a cleared state: the reconcile adopts the
		// deny unmarked, and records it from then on. A container-level
		// promise would be wrong for that very rule.
		record, err := genconfig.ManifestPath("opencode", path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(record); err != nil {
			t.Fatal(err)
		}
		writePlanePermissions(t, path, `[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"deny"}]`)
		if err := enablePlaneIntegrationMode("opencode", true, false); err != nil {
			t.Fatal(err)
		}
		m, err := genconfig.LoadManifest("opencode", path)
		if err != nil || m == nil {
			t.Fatalf("manifest not written: %v", err)
		}
		onRecord := false
		for _, entry := range m.Entries {
			if rule, ok := entry.Value.(map[string]any); ok && rule["action"] == "execute" {
				onRecord = true
				if entry.Adopted {
					t.Fatal("the fixture expects the deny on record unmarked")
				}
			}
		}
		if !onRecord {
			t.Fatal("the fixture expects the deny on record")
		}
		writePlanePermissions(t, path, ownAsk)
		assertCodeModeLine(t, path, "", 1, opencodeCodeModeOwnRuleLineTaken("ask", "*"))
	})
}
