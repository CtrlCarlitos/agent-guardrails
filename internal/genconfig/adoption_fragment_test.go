package genconfig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

// #770: a reconcile adopts what the merge itself generates, on every plane.
// It used to read a legacy list that existed for Claude and OpenCode only,
// so on Codex and Antigravity a cleared-state host stayed unrecorded and
// `plane disable` removed nothing; OpenCode 2's plugins entry was outside
// the list as well.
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

func TestReconcileAdoptsWhatTheMergeWritesOnEveryPlane(t *testing.T) {
	onlyOperatorStop := func(doc map[string]any) bool {
		return soleGroupCommand(doc, "Stop") == "operator-stop"
	}
	onlyOperatorSession := func(doc map[string]any) bool {
		return soleGroupCommand(doc, "SessionStart") == "operator-session"
	}
	cases := []struct {
		plane string
		// seed writes a document with an entry of the operator's and returns
		// its path, the fragment a merge of this plane passes, and a check
		// that the operator's entry is still there.
		seed func(t *testing.T) (path string, frag Fragment, operatorKept func(map[string]any) bool)
	}{
		{"claude", func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			base, err := policy.LoadBase()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "settings.json")
			writeJSON(t, path, map[string]any{"hooks": map[string]any{
				"Stop": []any{hookGroup("", "operator-stop")},
			}})
			return path, ClaudeConfig(base, "guardrail"), onlyOperatorStop
		}},
		{"opencode", func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			path := filepath.Join(t.TempDir(), "opencode.json")
			body := `{"model":"mine","plugins":["/state/guardrail"],"permissions":[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"deny"}]}`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			return path, OpencodeConfigV2("/state/guardrail"), func(doc map[string]any) bool {
				_, plugins := doc["plugins"]
				_, permissions := doc["permissions"]
				return doc["model"] == "mine" && !plugins && !permissions
			}
		}},
		{"codex", func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			path := filepath.Join(t.TempDir(), "hooks.json")
			writeJSON(t, path, map[string]any{"hooks": map[string]any{
				"SessionStart": []any{hookGroup("", "operator-session")},
			}})
			return path, CodexConfigFor(path, "guardrail"), onlyOperatorSession
		}},
		{"antigravity", func(t *testing.T) (string, Fragment, func(map[string]any) bool) {
			path := filepath.Join(t.TempDir(), "hooks.json")
			writeJSON(t, path, map[string]any{"operator_setting": true})
			return path, AntigravityConfig("guardrail"), func(doc map[string]any) bool {
				_, guardrail := doc["guardrail"]
				return doc["operator_setting"] == true && !guardrail
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.plane, func(t *testing.T) {
			manifestEnv(t)
			path, frag, operatorKept := tc.seed(t)
			// A pre-manifest install or a cleared state: the entries are all
			// there and nothing records them.
			if err := MergeInto(path, frag); err != nil {
				t.Fatal(err)
			}
			if m, _ := LoadManifest(tc.plane); m != nil {
				t.Fatalf("the fixture wrote a manifest: %+v", m)
			}
			if err := ReconcilePlaneInto(path, tc.plane, frag); err != nil {
				t.Fatal(err)
			}
			want := len(ownershipEntries(map[string]any{}, frag, nil))
			m, err := LoadManifest(tc.plane)
			if err != nil || m == nil || len(m.Entries) != want {
				t.Fatalf("after the reconcile: recorded %d entries, want the %d the merge generates (%v)", len(m.Entries), want, err)
			}
			if report, err := DriftFor(tc.plane, path); err != nil || !report.Clean() {
				t.Fatalf("after the reconcile: drift = %+v, %v; want clean", report, err)
			}
			report, err := RemovePlaneFromReporting(path, tc.plane)
			if err != nil || report.Fallback || report.Removed != want {
				t.Fatalf("disable: %+v, %v; want the manifest path taking all %d entries", report, want, err)
			}
			if doc := readDoc(t, path); !operatorKept(doc) {
				t.Fatalf("disable must leave the operator's entry alone: %s", path)
			}
		})
	}
}
