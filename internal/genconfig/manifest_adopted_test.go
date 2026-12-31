package genconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

// entriesByAction loads the record for the document at path and indexes its
// permission entries by the rule's action.
func entriesByAction(t *testing.T, path string) map[string]ManifestEntry {
	t.Helper()
	m, err := LoadManifest("opencode", path)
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

func assertAdopted(t *testing.T, path, action string, want bool) {
	t.Helper()
	entry, ok := entriesByAction(t, path)[action]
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
	assertAdopted(t, path, "execute", true)
	assertAdopted(t, path, "external_directory", false)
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
		assertAdopted(t, path, "execute", false)
		assertAdopted(t, path, "external_directory", false)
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
		assertAdopted(t, second, "execute", false)
		assertAdopted(t, second, "external_directory", false)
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
	assertAdopted(t, path, "external_directory", false)
	assertAdopted(t, path, "execute", false)
	if err := ReconcilePlaneInto(path, "opencode", frag); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, path, "external_directory", false)
	assertAdopted(t, path, "execute", false)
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
	record, err := ManifestPath("opencode", path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	entries, _ := doc["entries"].([]any)
	for _, entry := range entries {
		if entryDoc, ok := entry.(map[string]any); ok {
			delete(entryDoc, "adopted")
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, path, "external_directory", false)
	assertAdopted(t, path, "execute", false)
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
	assertAdopted(t, path, "execute", true)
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
	if m, _ := LoadManifest("opencode", path); m != nil {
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
	record, err := ManifestPath("opencode", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(record); err != nil {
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
	assertAdopted(t, path, "execute", true)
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
	if m, _ := LoadManifest("opencode", path); m == nil || len(m.Entries) != 0 {
		t.Fatalf("the plain merge must record nothing: %+v", m)
	}
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, path, "execute", false)
	assertAdopted(t, path, "external_directory", false)
	// Everything the merge generates is adopted on this unrecorded host,
	// the plugins entry included since #770: three entries, all Guardrail's.
	report, err := RemovePlaneFromReporting(path, "opencode")
	if err != nil || report.Fallback || report.LeftAdopted != 0 || report.Removed != 3 {
		t.Fatalf("disable must take every adopted entry, Guardrail's here: %+v, %v", report, err)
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
	if m, _ := LoadManifest("claude", path); m == nil || len(m.Entries) != 0 {
		t.Fatalf("the plain merge must record nothing: %+v", m)
	}
	if err := ReconcilePlaneInto(path, "claude", frag); err != nil {
		t.Fatal(err)
	}
	m, err := LoadManifest("claude", path)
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
	if m, _ := LoadManifest("opencode", path); m == nil || len(m.Entries) != 1 {
		t.Fatalf("the plain merge must record only the plugins entry: %+v", m)
	}
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, path, "execute", false)
	assertAdopted(t, path, "external_directory", false)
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
			assertAdopted(t, path, "execute", false)
			report, err := RemovePlaneFromReporting(path, "opencode")
			if err != nil || report.Fallback || report.LeftAdopted != 0 || report.Removed != 3 {
				t.Fatalf("disable must take every recorded entry, the re-appended rule included: %+v, %v", report, err)
			}
		})
	}
}

// #769: one record per plane and target. A merge into another document,
// which is what `guardrail sync` does for a repository's own settings, used
// to move the record there, and the first document's adopted rule lost its
// mark. It now leaves both in place, and each document disables on its own.
func TestAMergeIntoAnotherDocumentLeavesTheMark(t *testing.T) {
	path := adoptedOpenCode(t)
	other := writeOpencodeDoc(t, `{}`)
	if err := MergePlaneInto(other, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertCleanDrift(t, path, "after a merge into another document")
	assertAdopted(t, path, "execute", true)
	if err := ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	assertAdopted(t, path, "execute", true)
	report, err := RemovePlaneFromReporting(path, "opencode")
	if err != nil || report.LeftAdopted != 1 {
		t.Fatalf("the first document's disable must leave the adopted rule: %+v, %v", report, err)
	}
	assertCleanDrift(t, other, "after the first document's disable")
	if report, err := RemovePlaneFromReporting(other, "opencode"); err != nil || report.Fallback || report.Removed != 3 {
		t.Fatalf("the other document's disable must use its own record: %+v, %v; want the manifest path taking all 3 entries", report, err)
	}
}

// The record's file is named for the plane and for its document: the first
// sixteen hex characters of SHA-256 over the cleaned target path, the
// cleaning sameTarget compares by.
func TestManifestPathIsPerTarget(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	pa, err := ManifestPath("opencode", a)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := ManifestPath("opencode", b)
	if err != nil {
		t.Fatal(err)
	}
	if pa == pb {
		t.Fatalf("two documents share one record file: %q", pa)
	}
	sum := sha256.Sum256([]byte(filepath.Clean(a)))
	want := filepath.Join(filepath.Dir(pa), "opencode-"+hex.EncodeToString(sum[:8])+".json")
	if pa != want {
		t.Fatalf("ManifestPath = %q, want %q", pa, want)
	}
	if base := filepath.Base(pb); !strings.HasPrefix(base, "opencode-") || len(base) != len("opencode-")+16+len(".json") {
		t.Fatalf("record file = %q, want opencode-<16 hex>.json", base)
	}
	unclean := filepath.Join(dir, "sub", "..", "a.json")
	if got, err := ManifestPath("opencode", unclean); err != nil || got != pa {
		t.Fatalf("ManifestPath of %q = %q, %v; want %q", unclean, got, err, pa)
	}
}

// writeLegacyManifest writes a record into the per-plane file, as every
// release before #769 did, and returns that file.
func writeLegacyManifest(t *testing.T, plane, target string, entries []ManifestEntry) string {
	t.Helper()
	file, err := manifestPath(plane)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(Manifest{Version: manifestVersion, Plane: plane, Target: target, WrittenAt: "2026-12-01T00:00:00Z", Entries: entries}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// A record written before #769 is read for the document it names and for no
// other. A save for another document leaves it alone; a save for its own
// document writes the per-target file and retires it.
func TestALegacyRecordMigratesForItsOwnDocument(t *testing.T) {
	manifestEnv(t)
	path := writeOpencodeDoc(t, preManifestV2)
	other := writeOpencodeDoc(t, `{}`)
	legacy := writeLegacyManifest(t, "opencode", path, []ManifestEntry{{
		Kind: "permission", Path: []string{"permissions"},
		Value: map[string]any{"action": "execute", "resource": "*", "effect": "deny"},
	}})
	if m, _ := LoadManifest("opencode", path); m == nil || len(m.Entries) != 1 {
		t.Fatalf("the legacy record must be read for the document it names: %+v", m)
	}
	if m, _ := LoadManifest("opencode", other); m != nil {
		t.Fatalf("a legacy record for another document is not this one's: %+v", m)
	}
	if report, err := DriftFor("opencode", other); err != nil || !report.NoManifest {
		t.Fatalf("drift on the other document: %+v, %v; want no manifest", report, err)
	}

	if err := MergePlaneInto(other, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("a save for another document must leave the legacy record: %v", err)
	}
	if m, _ := LoadManifest("opencode", path); m == nil {
		t.Fatal("the legacy record must still be read for its document")
	}

	if err := MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("a save for its own document must retire the legacy record; stat error = %v", err)
	}
	record, err := ManifestPath("opencode", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(record); err != nil {
		t.Fatalf("the per-target record must exist: %v", err)
	}
	if m, _ := LoadManifest("opencode", path); m == nil || len(m.Entries) != 1 {
		t.Fatalf("after the migration the document's record must hold what the legacy one did: %+v", m)
	}
}

// A disable clears the legacy record only when it names the document. The
// other document gets a record of its own first, so that its disable takes
// the manifest path and reaches the clear: before #769 that clear removed
// the plane's only file, this legacy record included.
func TestDisableClearsALegacyRecordOnlyForItsDocument(t *testing.T) {
	manifestEnv(t)
	path := writeOpencodeDoc(t, preManifestV2)
	other := writeOpencodeDoc(t, `{}`)
	legacy := writeLegacyManifest(t, "opencode", path, []ManifestEntry{{
		Kind: "permission", Path: []string{"permissions"},
		Value: map[string]any{"action": "execute", "resource": "*", "effect": "deny"},
	}})
	if err := MergePlaneInto(other, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
		t.Fatal(err)
	}
	report, err := RemovePlaneFromReporting(other, "opencode")
	if err != nil || report.Fallback {
		t.Fatalf("the other document's disable must use its own record: %+v, %v", report, err)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("a disable of another document must leave the legacy record: %v", err)
	}
	if _, err := RemovePlaneFromReporting(path, "opencode"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("the disable must clear the legacy record for its document; stat error = %v", err)
	}
}
