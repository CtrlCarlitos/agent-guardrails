package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/genconfig"
)

// #521: an installation whose entries predate the ownership manifest never
// gets one — setupEnableReason treats "no manifest" as consistent, so setup
// answers "already enabled" forever while doctor keeps saying the removal
// would fall back. A registered plane with no manifest is a state the
// ordinary operator path can fix: re-enable reconciles, and reconcile mode
// adopts entries that exactly match current generated output.
func TestSetupReEnablesToAdoptMissingManifest(t *testing.T) {
	a, _ := driftSandbox(t)
	reconcilePlanes(t, filepath.Dir(filepath.Dir(a)), "codex")

	// Simulate the pre-manifest install: same settings, record gone.
	path, err := planeConfigPath("codex")
	if err != nil {
		t.Fatal(err)
	}
	record, err := genconfig.ManifestPath("codex", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(record); err != nil {
		t.Fatalf("removing the manifest: %v", err)
	}

	reason, err := setupEnableReason("codex")
	if err != nil {
		t.Fatal(err)
	}
	if reason == "" || !strings.Contains(reason, "manifest") {
		t.Fatalf("setupEnableReason(codex) = %q, want a reason that adopts the missing manifest", reason)
	}

	// The ordinary re-enable (reconcile, as both lifecycle paths compute for
	// a registered plane) writes the manifest and converges doctor.
	if err := enablePlaneIntegrationMode("codex", true, false); err != nil {
		t.Fatal(err)
	}
	report, err := planeOwnershipDrift("codex")
	if err != nil {
		t.Fatal(err)
	}
	if report.NoManifest {
		t.Fatalf("manifest still missing after re-enable: %+v", report)
	}
	if !report.Clean() {
		t.Fatalf("ownership not clean after adoption: %+v", report)
	}
	if reason, err := setupEnableReason("codex"); err != nil || reason != "" {
		t.Fatalf("after adoption setupEnableReason = %q, %v; want nothing left to do", reason, err)
	}
}

// A clean manifest state stays "already enabled": the adoption reason fires
// only when the record is actually missing.
func TestSetupStaysQuietWhenManifestExists(t *testing.T) {
	a, _ := driftSandbox(t)
	reconcilePlanes(t, filepath.Dir(filepath.Dir(a)), "codex")
	reason, err := setupEnableReason("codex")
	if err != nil {
		t.Fatal(err)
	}
	if reason != "" {
		t.Fatalf("setupEnableReason(codex) = %q, want \"\"", reason)
	}
}

// applyPlaneLifecycle runs a lifecycle action the way it runs for an
// operator: the request cmdPlane builds, applied by the step the approval
// daemon runs. cmdPlane itself only submits and polls.
func applyPlaneLifecycle(t *testing.T, plane, action string) {
	t.Helper()
	var out, errb strings.Builder
	request, code := planeLifecycleRequest([]string{plane}, action, &out, &errb)
	if code != 0 {
		t.Fatalf("%s %s: exit %d, %q %q", action, plane, code, out.String(), errb.String())
	}
	if err := executePlaneApproval(request); err != nil {
		t.Fatalf("%s %s: %v", action, plane, err)
	}
}

// #770: a host the released reconcile already recorded holds a manifest
// that records next to nothing, and upgrading repairs none of it, because a
// manifest that exists owes no reconcile. The release note promises that
// `plane disable` then `plane enable` repairs it: the disable clears the
// record, so the enable owes the reconcile, which adopts every entry.
func TestPlaneDisableThenEnableRepairsAHostTheReleasedReconcileRecorded(t *testing.T) {
	for _, plane := range supportedPlanes {
		t.Run(plane, func(t *testing.T) {
			a, _ := driftSandbox(t)
			reconcilePlanes(t, filepath.Dir(filepath.Dir(a)), plane)
			path, err := planeConfigPath(plane)
			if err != nil {
				t.Fatal(err)
			}
			full, err := genconfig.LoadManifest(plane, path)
			if err != nil || full == nil || len(full.Entries) == 0 {
				t.Fatalf("the reconciled host records nothing: %v, %+v", err, full)
			}
			want := len(full.Entries)
			// What the released reconcile left, measured under main's
			// sources: nothing on OpenCode 1, Codex and Antigravity, whose
			// list spelled the plugin and the binary by bare name or did not
			// exist; on Claude, the one allow entry, the only generated
			// entry that carries no installed path.
			var kept []genconfig.ManifestEntry
			if plane == "claude" {
				for _, entry := range full.Entries {
					if strings.Join(entry.Path, ".") == "permissions.allow" {
						kept = append(kept, entry)
					}
				}
			}
			if len(kept) == want {
				t.Fatalf("the fixture would record every entry; it must thin the manifest")
			}
			full.Entries = kept
			raw, err := json.Marshal(full)
			if err != nil {
				t.Fatal(err)
			}
			record, err := genconfig.ManifestPath(plane, path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(record, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if reason, err := setupEnableReason(plane); err != nil || reason != "" {
				t.Fatalf("on the unrepaired host setupEnableReason = %q, %v; a manifest that exists owes nothing", reason, err)
			}

			applyPlaneLifecycle(t, plane, "plane-disable")
			if reason, err := setupEnableReason(plane); err != nil || reason == "" {
				t.Fatalf("after the disable setupEnableReason = %q, %v; want the reconcile owed", reason, err)
			}
			applyPlaneLifecycle(t, plane, "plane-enable")

			repaired, err := genconfig.LoadManifest(plane, path)
			if err != nil || repaired == nil || len(repaired.Entries) != want {
				t.Fatalf("after disable and enable: recorded %d entries (%v); want the %d a reconcile adopts", len(repaired.Entries), err, want)
			}
			if reason, err := setupEnableReason(plane); err != nil || reason != "" {
				t.Fatalf("after the repair setupEnableReason = %q, %v; want nothing left to do", reason, err)
			}
			if report, err := planeOwnershipDrift(plane); err != nil || !report.Clean() {
				t.Fatalf("after the repair: ownership drift %+v, %v; want clean", report, err)
			}
		})
	}
}
