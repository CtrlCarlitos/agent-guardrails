package genconfig

import (
	"path/filepath"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

// preManifestClaudeWithRetiredDeny writes a Claude document holding the
// generated fragment plus a floor entry an earlier release wrote (#297),
// with no manifest, and returns its path and the fragment.
func preManifestClaudeWithRetiredDeny(t *testing.T) (string, Fragment) {
	t.Helper()
	base, err := policy.LoadBase()
	if err != nil {
		t.Fatal(err)
	}
	frag := ClaudeConfig(base, "guardrail")
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := MergeInto(path, frag); err != nil {
		t.Fatal(err)
	}
	doc := readDoc(t, path)
	perms, _ := doc["permissions"].(map[string]any)
	deny, _ := perms["deny"].([]any)
	perms["deny"] = append(deny, "Bash(dd *)")
	writeJSON(t, path, doc)
	return path, frag
}

// The legacy list follows the merged fragment, for entries a release
// retired from it: a reconcile still adopts one that is on disk.
func TestReconcileStillAdoptsARetiredEntryFromTheLegacyList(t *testing.T) {
	manifestEnv(t)
	path, frag := preManifestClaudeWithRetiredDeny(t)
	if err := ReconcilePlaneInto(path, "claude", frag); err != nil {
		t.Fatal(err)
	}
	m, err := LoadManifest("claude", path)
	if err != nil || m == nil {
		t.Fatalf("manifest not written: %v", err)
	}
	for _, entry := range m.Entries {
		if s, ok := entry.Value.(string); ok && s == "Bash(dd *)" {
			return
		}
	}
	t.Fatalf("the retired deny is on disk and in the legacy list, though not in the merged fragment; a reconcile must adopt it: %+v", m.Entries)
}

// The prune that removes a retired entry leaves a record of what Guardrail
// owns in the document.
func TestPruneLegacyFloorLeavesARecord(t *testing.T) {
	manifestEnv(t)
	path, _ := preManifestClaudeWithRetiredDeny(t)
	removed, err := PruneLegacyFloor(path, "claude")
	if err != nil || removed != 1 {
		t.Fatalf("PruneLegacyFloor removed %d, %v; want the one retired deny", removed, err)
	}
	m, err := LoadManifest("claude", path)
	if err != nil || m == nil || len(m.Entries) == 0 {
		t.Fatalf("PruneLegacyFloor must leave a record of what Guardrail owns here: %v, %+v", err, m)
	}
}

// soleGroupCommand returns the command of a hook event's only group, or ""
// when the event does not hold exactly one group with one command.
func soleGroupCommand(doc map[string]any, event string) string {
	groups, _ := doc["hooks"].(map[string]any)[event].([]any)
	if len(groups) != 1 {
		return ""
	}
	hooks, _ := groups[0].(map[string]any)["hooks"].([]any)
	if len(hooks) != 1 {
		return ""
	}
	command, _ := hooks[0].(map[string]any)["command"].(string)
	return command
}

// #770: a reconcile adopts what the merge itself generates, on every plane.
// It used to read a legacy list that spelled the binary and the plugin by
// bare name, so on a real host, whose settings carry the installed absolute
// paths, it matched next to nothing. Measured on main: a reconcile recorded
// 1 of Claude's 6 entries, 0 of OpenCode 1's, OpenCode 2's permission rules
// but not its plugins entry, and nothing on Codex or Antigravity. Doctor
// read the ownership as clean, and `plane disable` left the hooks or the
// plugin registered. The seeds below pass absolute paths, as production
// does.
func TestReconcileAdoptsWhatTheMergeWritesOnEveryPlane(t *testing.T) {
	onlyOperatorStop := func(doc map[string]any) bool {
		return soleGroupCommand(doc, "Stop") == "operator-stop"
	}
	onlyOperatorSession := func(doc map[string]any) bool {
		return soleGroupCommand(doc, "SessionStart") == "operator-session"
	}
	cases := []struct {
		name  string
		plane string
		// want is how many entries the fragment generates, written out: an
		// entry walker that dropped a class of entries must not take the
		// expected count down with it.
		want int
		// seed writes a document with an entry of the operator's and returns
		// its path, the fragment a merge of this plane passes, and a check
		// that the operator's entry is still there.
		seed func(t *testing.T) (path string, frag Fragment, operatorKept func(map[string]any) bool)
	}{
		{"claude", "claude", 6, func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			base, err := policy.LoadBase()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "settings.json")
			writeJSON(t, path, map[string]any{"hooks": map[string]any{
				"Stop": []any{hookGroup("", "operator-stop")},
			}})
			// An absolute binary path, as production passes it. The legacy
			// list spells a bare "guardrail", so before #770 it matched none
			// of these hook groups.
			binary := filepath.Join(t.TempDir(), "guardrail")
			return path, ClaudeConfig(base, binary), onlyOperatorStop
		}},
		{"opencode 1", "opencode", 1, func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			base, err := policy.LoadBase()
			if err != nil {
				t.Fatal(err)
			}
			// A real plugin path, as production passes it; the legacy list
			// spells a bare "guardrail.js".
			plugin := filepath.Join(t.TempDir(), "guardrail.js")
			// Marshalled, not spliced into a literal: a Windows path holds
			// backslashes that a JSON string must escape.
			path := filepath.Join(t.TempDir(), "opencode.json")
			writeJSON(t, path, map[string]any{"model": "mine", "plugin": []string{plugin}})
			return path, OpencodeConfig(base, plugin), func(doc map[string]any) bool {
				_, plugin := doc["plugin"]
				return doc["model"] == "mine" && !plugin
			}
		}},
		{"opencode 2", "opencode", 3, func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			path := writeOpencodeDoc(t, `{"model":"mine","plugins":["/state/guardrail"],"permissions":[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"deny"}]}`)
			return path, OpencodeConfigV2("/state/guardrail"), func(doc map[string]any) bool {
				_, plugins := doc["plugins"]
				_, permissions := doc["permissions"]
				return doc["model"] == "mine" && !plugins && !permissions
			}
		}},
		{"codex", "codex", 3, func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			path := filepath.Join(t.TempDir(), "hooks.json")
			writeJSON(t, path, map[string]any{"hooks": map[string]any{
				"SessionStart": []any{hookGroup("", "operator-session")},
			}})
			binary := filepath.Join(t.TempDir(), "guardrail")
			return path, CodexConfigFor(path, binary), onlyOperatorSession
		}},
		{"antigravity", "antigravity", 3, func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			path := filepath.Join(t.TempDir(), "hooks.json")
			writeJSON(t, path, map[string]any{"operator_setting": true})
			return path, AntigravityConfig(filepath.Join(t.TempDir(), "guardrail")), func(doc map[string]any) bool {
				_, guardrail := doc["guardrail"]
				return doc["operator_setting"] == true && !guardrail
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manifestEnv(t)
			path, frag, operatorKept := tc.seed(t)
			// A pre-manifest install or a cleared state: the entries are all
			// there and nothing records them.
			if err := MergeInto(path, frag); err != nil {
				t.Fatal(err)
			}
			if m, _ := LoadManifest(tc.plane, path); m != nil {
				t.Fatalf("the fixture wrote a manifest: %+v", m)
			}
			if err := ReconcilePlaneInto(path, tc.plane, frag); err != nil {
				t.Fatal(err)
			}
			m, err := LoadManifest(tc.plane, path)
			if err != nil || m == nil || len(m.Entries) != tc.want {
				t.Fatalf("after the reconcile: recorded %d entries, want the %d the merge generates (%v)", len(m.Entries), tc.want, err)
			}
			if report, err := DriftFor(tc.plane, path); err != nil || !report.Clean() {
				t.Fatalf("after the reconcile: drift = %+v, %v; want clean", report, err)
			}
			report, err := RemovePlaneFromReporting(path, tc.plane)
			if err != nil || report.Fallback || report.Removed != tc.want {
				t.Fatalf("disable: %+v, %v; want the manifest path taking all %d entries", report, tc.want, err)
			}
			if doc := readDoc(t, path); !operatorKept(doc) {
				t.Fatalf("disable must leave the operator's entry alone: %s", path)
			}
		})
	}
}
