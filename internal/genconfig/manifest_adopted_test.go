package genconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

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
	const installed = `{"plugins":["/state/guardrail"],"permissions":[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"deny"}]}`
	// A pre-manifest install (#521): the entries are there and nothing
	// claims them. They are most likely guardrail's, so removal may take them.
	t.Run("pre-manifest install", func(t *testing.T) {
		manifestEnv(t)
		path := writeOpencodeDoc(t, installed)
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
		second := writeOpencodeDoc(t, installed)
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
