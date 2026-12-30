package genconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

// preManifestV2 is an OpenCode 2 document holding everything Guardrail
// generates, as a pre-manifest install or a cleared state leaves it.
const preManifestV2 = `{"plugins":["/state/guardrail"],"permissions":[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"deny"}]}`

// #766: a reconcile adopts a rule that matches what guardrail generates
// when no manifest records it (#521). The adoption must say whose it is:
// an entry the operator already had is marked, and a marked entry is left
// in place on removal.

// entriesByAction loads the opencode manifest and indexes its permission
// entries by the rule's action.
func entriesByAction(t *testing.T) map[string]ManifestEntry {
	t.Helper()
	m, err := LoadManifest("opencode")
	if err != nil || m == nil {
		t.Fatalf("manifest not written: %v", err)
	}
	out := map[string]ManifestEntry{}
	for _, entry := range m.Entries {
		rule, ok := entry.Value.(map[string]any)
		if !ok {
			continue
		}
		if action, ok := rule["action"].(string); ok {
			out[action] = entry
		}
	}
	return out
}

func assertAdopted(t *testing.T, action string, want bool) {
	t.Helper()
	entry, ok := entriesByAction(t)[action]
	if !ok {
		t.Fatalf("no manifest entry for the %s rule", action)
	}
	if entry.Adopted != want {
		t.Fatalf("%s entry Adopted = %v, want %v", action, entry.Adopted, want)
	}
}

func assertCleanDrift(t *testing.T, path, when string) {
	t.Helper()
	report, err := DriftFor("opencode", path)
	if err != nil || !report.Clean() {
		t.Fatalf("%s: drift = %+v, %v; want clean", when, report, err)
	}
}

// A manifest existed, and the operator's deny was never recorded: the
// reconcile that adopts it marks it as theirs.
func TestReconcileMarksAnEntryTheOperatorAlreadyHad(t *testing.T) {
	manifestEnv(t)
	path := writeOpencodeDoc(t, `{"plugins":["/opt/acme"],"permissions":[{"action":"execute","resource":"*","effect":"deny"}]}`)
	if err := MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if report, err := DriftFor("opencode", path); err != nil || len(report.Stale) != 1 {
		t.Fatalf("after the plain merge: stale = %v, %v; want the operator's deny unclaimed", report.Stale, err)
	}
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, "execute", true)
	assertAdopted(t, "external_directory", false)
	assertCleanDrift(t, path, "after the reconcile")
}

func TestReconcileAdoptsUnmarkedWhenNoManifestExists(t *testing.T) {
	// A pre-manifest install (#521): the entries are there and nothing
	// claims them. They are most likely guardrail's, so removal may take them.
	t.Run("pre-manifest install", func(t *testing.T) {
		manifestEnv(t)
		path := writeOpencodeDoc(t, preManifestV2)
		if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
			t.Fatal(err)
		}
		assertAdopted(t, "execute", false)
		assertAdopted(t, "external_directory", false)
		assertCleanDrift(t, path, "after the reconcile")
	})
	// A manifest recorded for another document is not "a manifest existed"
	// for this one.
	t.Run("manifest for another target", func(t *testing.T) {
		manifestEnv(t)
		first := writeOpencodeDoc(t, `{}`)
		if err := MergePlaneInto(first, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
			t.Fatal(err)
		}
		second := writeOpencodeDoc(t, preManifestV2)
		if err := ReconcilePlaneInto(second, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
			t.Fatal(err)
		}
		assertAdopted(t, "execute", false)
		assertAdopted(t, "external_directory", false)
	})
}

// An entry guardrail appended is guardrail's, whatever later merges do.
func TestAnEntryGuardrailAppendedIsNeverMarked(t *testing.T) {
	manifestEnv(t)
	path := writeOpencodeDoc(t, `{}`)
	frag := OpencodeConfigV2("/state/guardrail")
	if err := MergePlaneInto(path, "opencode", frag); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, "external_directory", false)
	assertAdopted(t, "execute", false)
	if err := ReconcilePlaneInto(path, "opencode", frag); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, "external_directory", false)
	assertAdopted(t, "execute", false)
}

func TestMergeOwnershipCarriesTheMark(t *testing.T) {
	value := map[string]any{"action": "execute", "resource": "*", "effect": "deny"}
	recorded := []ManifestEntry{{Kind: "permission", Path: []string{"permissions"}, Value: value, Adopted: true}}
	fresh := []ManifestEntry{{Kind: "permission", Path: []string{"permissions"}, Value: value}}
	got := mergeOwnership(recorded, fresh)
	if len(got) != 1 || !got[0].Adopted {
		t.Fatalf("mergeOwnership = %+v, want one entry that keeps its mark", got)
	}
}

// A manifest written before the field existed reads as unmarked.
func TestManifestWithoutTheAdoptedFieldReadsAsUnmarked(t *testing.T) {
	manifestEnv(t)
	path := writeOpencodeDoc(t, `{}`)
	if err := MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	dir, err := ManifestDir()
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "opencode.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	entries, _ := doc["entries"].([]any)
	for _, entry := range entries {
		if record, ok := entry.(map[string]any); ok {
			delete(record, "adopted")
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, "external_directory", false)
	assertAdopted(t, "execute", false)
}

// adoptedOpenCode reaches the state #766 is about: a manifest exists, the
// operator's execute deny was never recorded, and a reconcile has adopted
// and marked it. The document keeps the operator's own plugin, /opt/acme.
// It returns the document path.
func adoptedOpenCode(t *testing.T) string {
	t.Helper()
	manifestEnv(t)
	path := writeOpencodeDoc(t, `{"plugins":["/opt/acme"],"permissions":[{"action":"execute","resource":"*","effect":"deny"}]}`)
	if err := MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, "execute", true)
	return path
}

// assertOnlyRule fails unless the document's permissions are exactly one
// rule with the given action and effect, and its plugins are the operator's.
func assertOnlyRule(t *testing.T, path, action, effect string) {
	t.Helper()
	doc := readDoc(t, path)
	if plugins, _ := doc["plugins"].([]any); len(plugins) != 1 || plugins[0] != "/opt/acme" {
		t.Fatalf("plugins = %#v, want only the operator's /opt/acme", doc["plugins"])
	}
	perms, _ := doc["permissions"].([]any)
	if len(perms) != 1 {
		t.Fatalf("permissions = %#v, want only the %s rule", perms, action)
	}
	if rule, _ := perms[0].(map[string]any); rule["action"] != action || rule["effect"] != effect {
		t.Fatalf("permissions = %#v, want only %s %s", perms, action, effect)
	}
}

func TestDisableLeavesAdoptedEntriesAndRemovesGuardrailsOwn(t *testing.T) {
	path := adoptedOpenCode(t)
	report, err := RemovePlaneFromReporting(path, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	if report.Fallback || report.LeftAdopted != 1 || report.Removed != 2 {
		t.Fatalf("report = %+v; want no fallback, 1 left adopted, 2 removed (plugins entry and the external_directory ask)", report)
	}
	assertOnlyRule(t, path, "execute", "deny")
	if m, _ := LoadManifest("opencode"); m != nil {
		t.Fatalf("the manifest must be cleared after removal: %+v", m)
	}
}

// A marked entry is the operator's whatever its value is now.
func TestDisableLeavesAnAdoptedEntryTheOperatorEditedAgain(t *testing.T) {
	path := adoptedOpenCode(t)
	doc := readDoc(t, path)
	doc["permissions"] = []any{
		map[string]any{"action": "external_directory", "resource": "*", "effect": "ask"},
		map[string]any{"action": "execute", "resource": "*", "effect": "allow"},
	}
	writeJSON(t, path, doc)
	report, err := RemovePlaneFromReporting(path, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	if report.Fallback || report.LeftAdopted != 1 || report.Removed != 2 {
		t.Fatalf("report = %+v; want no fallback, 1 left adopted, 2 removed", report)
	}
	assertOnlyRule(t, path, "execute", "allow")
}

// Without a manifest, removal cannot tell whose an entry is: entries shaped
// like current output go, as ADR-0028 amendment 1 records for the fallback.
func TestFallbackRemovalStillRemovesGeneratedShapedEntries(t *testing.T) {
	path := adoptedOpenCode(t)
	dir, err := ManifestDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "opencode.json")); err != nil {
		t.Fatal(err)
	}
	report, err := RemovePlaneFromReporting(path, "opencode")
	if err != nil {
		t.Fatal(err)
	}
	if !report.Fallback || report.LeftAdopted != 0 {
		t.Fatalf("report = %+v; want the fallback, nothing left adopted", report)
	}
	doc := readDoc(t, path)
	if plugins, _ := doc["plugins"].([]any); len(plugins) != 1 || plugins[0] != "/opt/acme" {
		t.Fatalf("plugins = %#v, want only the operator's /opt/acme", doc["plugins"])
	}
	if perms, _ := doc["permissions"].([]any); len(perms) != 0 {
		t.Fatalf("the fallback removes generated-shaped entries: %#v", perms)
	}
}

// The accepted wrinkle: after a disable and a later enable the rule is
// unclaimed once, until a reconcile adopts it again.
func TestAfterDisableAndEnableAnAdoptedRuleIsStaleUntilReconcile(t *testing.T) {
	path := adoptedOpenCode(t)
	if _, err := RemovePlaneFromReporting(path, "opencode"); err != nil {
		t.Fatal(err)
	}
	if err := MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if report, err := DriftFor("opencode", path); err != nil || len(report.Stale) != 1 {
		t.Fatalf("after disable and enable: stale = %v, %v; want the operator's deny unclaimed once", report.Stale, err)
	}
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertCleanDrift(t, path, "after the reconcile")
	assertAdopted(t, "execute", true)
}

// What the line promises follows the record for that very rule. An entry
// already on record keeps the mark it has, because a reconcile skips claimed
// identities; an unrecorded one is marked only when the manifest already
// records that container.
func TestAdoptionOutcomeFollowsTheRecord(t *testing.T) {
	deny := map[string]any{"action": "execute", "resource": "*", "effect": "deny"}
	permissions := []string{"permissions"}
	path := adoptedOpenCode(t)
	if !AdoptionOutcome("opencode", path, permissions, deny) {
		t.Fatal("a marked record of the rule: the rule stays the operator's")
	}
	// The same rule adopted while nothing covered it is on record unmarked,
	// and the next reconcile will not mark it, whatever the container records.
	manifestEnv(t)
	unmarked := writeOpencodeDoc(t, preManifestV2)
	if err := ReconcilePlaneInto(unmarked, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if AdoptionOutcome("opencode", unmarked, permissions, deny) {
		t.Fatal("an unmarked record of the rule must not promise that disable leaves it")
	}
	// No record of the deny, in a container the manifest records: the plain
	// merge appended the external_directory ask, and the operator's ask rule
	// is still in place.
	manifestEnv(t)
	ask := writeOpencodeDoc(t, `{"plugins":["/opt/acme"],"permissions":[{"action":"execute","resource":"*","effect":"ask"}]}`)
	if err := MergePlaneInto(ask, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if !AdoptionOutcome("opencode", ask, permissions, deny) {
		t.Fatal("an unrecorded rule in a recorded container is marked when adopted")
	}
	// No record of the rule, in a container the manifest does not record.
	manifestEnv(t)
	pluginsOnly := writeOpencodeDoc(t, `{"plugins":["/opt/acme"],"permissions":[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"deny"}]}`)
	if err := MergePlaneInto(pluginsOnly, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if AdoptionOutcome("opencode", pluginsOnly, permissions, deny) {
		t.Fatal("a manifest recording only the plugins entry says nothing about the permission rules")
	}
	// No manifest at all.
	manifestEnv(t)
	none := writeOpencodeDoc(t, `{}`)
	if AdoptionOutcome("opencode", none, permissions, deny) {
		t.Fatal("with no manifest nothing can be marked")
	}
}

// A plain merge on a host whose entries predate the manifest records
// nothing, because it changes nothing. That is not proof Guardrail was
// recording: the entries are still, most likely, its own from a pre-manifest
// install, and the reconcile must not hand them to the operator.
func TestReconcileStaysUnmarkedAfterAPlainMergeOnAnUnrecordedHost(t *testing.T) {
	manifestEnv(t)
	path := writeOpencodeDoc(t, preManifestV2)
	if err := MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if m, _ := LoadManifest("opencode"); m == nil || len(m.Entries) != 0 {
		t.Fatalf("the plain merge must record nothing: %+v", m)
	}
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, "execute", false)
	assertAdopted(t, "external_directory", false)
	// The adoption fragment carries the permission rules, not the V2 plugins
	// entry (pre-existing, outside #766): two entries are adopted and taken.
	report, err := RemovePlaneFromReporting(path, "opencode")
	if err != nil || report.Fallback || report.LeftAdopted != 0 || report.Removed != 2 {
		t.Fatalf("disable must take the adopted entries, Guardrail's here: %+v, %v", report, err)
	}
}

// The same on Claude, where a wrong mark is most harmful: five Guardrail
// hook groups would stay registered after `claude disabled`.
func TestClaudeReconcileStaysUnmarkedAfterAPlainMergeOnAnUnrecordedHost(t *testing.T) {
	manifestEnv(t)
	base, err := policy.LoadBase()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "settings.json")
	frag := ClaudeConfig(base, "guardrail")
	// A pre-manifest install: the hooks are written, nothing records them.
	if err := MergeInto(path, frag); err != nil {
		t.Fatal(err)
	}
	if err := MergePlaneInto(path, "claude", frag); err != nil {
		t.Fatal(err)
	}
	if m, _ := LoadManifest("claude"); m == nil || len(m.Entries) != 0 {
		t.Fatalf("the plain merge must record nothing: %+v", m)
	}
	if err := ReconcilePlaneInto(path, "claude", frag); err != nil {
		t.Fatal(err)
	}
	m, err := LoadManifest("claude")
	if err != nil || m == nil || len(m.Entries) == 0 {
		t.Fatalf("the reconcile must adopt the pre-manifest hooks: %v, %+v", err, m)
	}
	for _, entry := range m.Entries {
		if entry.Adopted {
			t.Fatalf("a pre-manifest hook group was marked as the operator's: %+v", entry)
		}
	}
	recorded := len(m.Entries)
	report, err := RemovePlaneFromReporting(path, "claude")
	if err != nil || report.Fallback || report.LeftAdopted != 0 || report.Removed != recorded {
		t.Fatalf("disable must take Guardrail's hooks: %+v (recorded %d), %v", report, recorded, err)
	}
}

// A manifest that records only the plugins entry says nothing about who
// wrote the permission rules.
func TestReconcileMarksOnlyContainersTheManifestAlreadyRecords(t *testing.T) {
	manifestEnv(t)
	path := writeOpencodeDoc(t, `{"plugins":["/opt/acme"],"permissions":[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"deny"}]}`)
	if err := MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if m, _ := LoadManifest("opencode"); m == nil || len(m.Entries) != 1 {
		t.Fatalf("the plain merge must record only the plugins entry: %+v", m)
	}
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, "execute", false)
	assertAdopted(t, "external_directory", false)
}

// An adopted entry is the operator's: doctor must not call it missing or
// edited when they change or remove it.
func TestDriftIgnoresAnAdoptedEntryTheOperatorChanged(t *testing.T) {
	t.Run("edited", func(t *testing.T) {
		path := adoptedOpenCode(t)
		doc := readDoc(t, path)
		doc["permissions"] = []any{
			map[string]any{"action": "external_directory", "resource": "*", "effect": "ask"},
			map[string]any{"action": "execute", "resource": "*", "effect": "allow"},
		}
		writeJSON(t, path, doc)
		assertCleanDrift(t, path, "after the operator's edit")
	})
	t.Run("deleted", func(t *testing.T) {
		path := adoptedOpenCode(t)
		doc := readDoc(t, path)
		doc["permissions"] = []any{map[string]any{"action": "external_directory", "resource": "*", "effect": "ask"}}
		writeJSON(t, path, doc)
		assertCleanDrift(t, path, "after the operator deleted their rule")
	})
}

// The operator deletes their adopted rule, and a later merge appends
// Guardrail's deny in its place. That entry is Guardrail's: the record of
// the operator's rule must not lend it the mark, or `plane disable` would
// leave Guardrail's rule behind.
func TestAGuardrailRuleReappendedAfterTheOperatorDeletedTheirsIsNotMarked(t *testing.T) {
	deleteTheRule := func(t *testing.T) string {
		t.Helper()
		path := adoptedOpenCode(t)
		doc := readDoc(t, path)
		doc["permissions"] = []any{map[string]any{"action": "external_directory", "resource": "*", "effect": "ask"}}
		writeJSON(t, path, doc)
		return path
	}
	for _, tc := range []struct {
		name  string
		merge func(string, string, Fragment) error
	}{
		{"reconcile", ReconcilePlaneInto},
		{"plain merge", MergePlaneInto},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := deleteTheRule(t)
			if err := tc.merge(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
				t.Fatal(err)
			}
			assertAdopted(t, "execute", false)
			report, err := RemovePlaneFromReporting(path, "opencode")
			if err != nil || report.Fallback || report.LeftAdopted != 0 || report.Removed != 3 {
				t.Fatalf("disable must take every recorded entry, the re-appended rule included: %+v, %v", report, err)
			}
		})
	}
}

// One manifest per plane: a merge into another document, which is what
// `guardrail sync` does for a repository's own settings, moves the record
// there, and the first document's adopted rule loses its mark. Pinned as
// the red test for per-target manifests.
func TestAMergeIntoAnotherDocumentRetiresTheMark(t *testing.T) {
	path := adoptedOpenCode(t)
	other := writeOpencodeDoc(t, `{}`)
	if err := MergePlaneInto(other, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if report, err := DriftFor("opencode", path); err != nil || !report.NoManifest {
		t.Fatalf("the first document's record is gone: %+v, %v", report, err)
	}
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, "execute", false)
	report, err := RemovePlaneFromReporting(path, "opencode")
	if err != nil || report.LeftAdopted != 0 {
		t.Fatalf("without its record the rule is Guardrail's again: %+v, %v", report, err)
	}
}
