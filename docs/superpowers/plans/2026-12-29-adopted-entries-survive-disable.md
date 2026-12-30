# Adopted entries keep their provenance — Implementation Plan (#766)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A rule that a reconcile re-enable adopted because it matches what Guardrail generates survives `plane disable`; entries Guardrail appended are removed as today.

**Architecture:** One optional field on the ownership manifest's entry records that the reconcile path sets at adoption; the manifest removal skips marked entries and counts them. The doctor line, two ADRs and the runbook say what happens.

**Tech Stack:** Go 1.26. `internal/genconfig` (ownership manifest, removal); `cmd/guardrail` (doctor line, one test).

**Spec:** `docs/superpowers/specs/2026-12-29-adopted-entries-survive-disable-design.md`

## Global Constraints

- Work in the worktree `.worktrees/766-adopted-entries` on branch `fix/766-adopted-entries-survive-disable`, off main `8e6e8bf`. One PR for #766.
- TDD: the failing test is written and seen failing before the code that makes it pass. Never make a test green by loosening what it asserts.
- Before every push: `gofmt -l .` prints nothing, `go vet ./...` is clean, `go test ./... -count=1` is green on Windows. No local Linux on this host: CI is the Linux and macOS gate.
- Conventional commits, one per task, `(#766)` suffix, no attribution trailers.
- A shell line with `;`, `&&` or `$_` asks the operator (P3). One statement per shell call.
- Issue two `edit` calls to the same file in one parallel block only if you are willing to see one denied with `capability-input-missing` (#763); keep edits to one file sequential.
- `manifestVersion` does not change: the new field is optional, and a manifest without it reads as unmarked.
- An entry Guardrail appended through a merge's diff is never marked, whatever later merges do.
- The no-manifest fallback removal (`removeGeneratedMatches`) is not changed.

## Review Focus

1. A manifest written by a previous release has no `adopted` field: it must read as unmarked and removal must behave exactly as today (Task 1, `TestManifestWithoutTheAdoptedFieldReadsAsUnmarked`).
2. An adopted entry the operator edits again after adoption: `plane disable` must leave the edited rule alone (Task 2, `TestDisableLeavesAnAdoptedEntryTheOperatorEditedAgain`).
3. A manifest recorded for a different target path is not "a manifest existed": adoption stays unmarked (Task 1, `TestReconcileAdoptsUnmarkedWhenNoManifestExists`, second case).
4. The manifest is lost after adoption (state cleared): the fallback removes the rule, as ADR-0028 amendment 1 records for every entry (Task 2, `TestFallbackRemovalStillRemovesGeneratedShapedEntries`).
5. After a disable and a later enable the rule is stale once until a reconcile (the spec's accepted wrinkle) (Task 2, `TestAfterDisableAndEnableAnAdoptedRuleIsStaleUntilReconcile`).

---

### Task 1: The manifest marks what a reconcile adopts

**Files:**
- Modify: `internal/genconfig/manifest.go` (`ManifestEntry`, `recordOwnership`, `mergeOwnership`)
- Test: `internal/genconfig/manifest_adopted_test.go` (new)

**Interfaces:**
- Produces: `ManifestEntry.Adopted bool` with JSON tag `adopted,omitempty`. Set only in `recordOwnership`'s adoption loop, only for an identity no entry already records, and only when a manifest for the same target existed before the merge. `mergeOwnership` carries `Adopted` over from the recorded entry when it replaces one. `recordOwnership` and `mergeOwnership` signatures do not change.
- Later tasks read `entry.Adopted` (`internal/genconfig`) and `genconfig.ManifestEntry.Adopted` (`cmd/guardrail`).

- [ ] **Step 1: Write the failing tests in `internal/genconfig/manifest_adopted_test.go`**

  Helper used by every test:

  ```go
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
  ```

  Tests, each asserting with `t.Fatalf` naming the entry and its `Adopted` value:

  - `TestReconcileMarksAnEntryTheOperatorAlreadyHad`: `manifestEnv(t)`; `writeOpencodeDoc` with `{"plugins":["/opt/acme"],"permissions":[{"action":"execute","resource":"*","effect":"deny"}]}`; `MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail"))` (plain: appends the plugins entry and the `external_directory` ask, leaves the operator's deny alone); assert `DriftFor` reports one `Stale`. Then `ReconcilePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail"))`. Want: `entriesByAction(t)["execute"].Adopted == true`; `["external_directory"].Adopted == false`; `DriftFor` clean.
  - `TestReconcileAdoptsUnmarkedWhenNoManifestExists`: two cases. (a) Pre-manifest install: `manifestEnv(t)`; `writeOpencodeDoc` with the plugins entry and both generated rules already present, and no merge beforehand; `ReconcilePlaneInto` → `DriftFor` clean and both entries `Adopted == false`. (b) A manifest for another target: `manifestEnv(t)`; merge into a first document to write a manifest; then `writeOpencodeDoc` a second document holding the plugins entry and both rules; `ReconcilePlaneInto` on the second → both entries `Adopted == false`.
  - `TestAnEntryGuardrailAppendedIsNeverMarked`: `manifestEnv(t)`; plain merge into `{}` → every permission entry `Adopted == false`; `ReconcilePlaneInto` once more → still false for every entry.
  - `TestMergeOwnershipCarriesTheMark`: call `mergeOwnership` directly with a recorded slice holding one entry with `Adopted: true` and `Path: []string{"permissions"}`, `Value: map[string]any{"action":"execute","resource":"*","effect":"deny"}`, and a fresh slice holding the same value with `Adopted: false`; want one entry, `Adopted == true`.
  - `TestManifestWithoutTheAdoptedFieldReadsAsUnmarked`: after a plain merge, read the manifest file (`ManifestDir()` then `opencode.json`), unmarshal into `map[string]any`, delete `adopted` from every entry, write it back; `LoadManifest` → every entry `Adopted == false`.

- [ ] **Step 2: Run the tests to verify they fail**

  Run: `go test ./internal/genconfig -run 'TestReconcileMarks|TestReconcileAdoptsUnmarked|TestAnEntryGuardrailAppended|TestMergeOwnershipCarriesTheMark|TestManifestWithoutTheAdoptedField' -count=1`
  Expected: FAIL to build — `entry.Adopted undefined`.

- [ ] **Step 3: Implement in `internal/genconfig/manifest.go`**

  - `ManifestEntry`: add `Adopted bool \`json:"adopted,omitempty"\`` with a comment: set only when a reconcile adopts an entry no manifest recorded and a manifest already existed; the operator had it first, so removal leaves it (#766, ADR-0043).
  - `recordOwnership`: keep the existing-manifest condition's result in a local `hadManifest` (true only when `LoadManifest` returns a manifest whose `Target` is the same target). In the adoption loop, skip any generated entry whose `entryIdentity` is already among `fresh` after the `mergeOwnership` call; otherwise append it with `Adopted = hadManifest`.
  - `mergeOwnership`: when a fresh entry replaces a recorded one, carry `Adopted` over with `Prior` and `HadPrior`.

- [ ] **Step 4: Run the tests to verify they pass**

  Run: `go test ./internal/genconfig -count=1`
  Expected: PASS.

- [ ] **Step 5: Commit** `feat(genconfig): mark the entries a reconcile adopts as the operator's (#766)`

---

### Task 2: `plane disable` leaves marked entries

**Files:**
- Modify: `internal/genconfig/manifest.go` (`RemovalReport`, `applyManifestRemoval`)
- Test: `internal/genconfig/manifest_adopted_test.go`

**Interfaces:**
- Consumes: Task 1's `ManifestEntry.Adopted`.
- Produces: `RemovalReport.LeftAdopted int` — the recorded entries left in place because they were adopted. `RemovePlaneFromReporting(path, plane string) (RemovalReport, error)` is unchanged.

- [ ] **Step 1: Write the failing tests**

  A helper that reaches the adopted state: `adoptedOpenCode(t) string` — the first test of Task 1 up to and including the `ReconcilePlaneInto`, returning the document path.

  - `TestDisableLeavesAdoptedEntriesAndRemovesGuardrailsOwn`: `path := adoptedOpenCode(t)`; `report, err := RemovePlaneFromReporting(path, "opencode")`. Want: `err == nil`, `report.Fallback == false`, `report.LeftAdopted == 1`, `report.Removed == 2` (the plugins entry and the `external_directory` ask); the document afterwards has no `plugins` key and `permissions` equal to `[{"action":"execute","resource":"*","effect":"deny"}]`; `LoadManifest("opencode")` returns nil.
  - `TestDisableLeavesAnAdoptedEntryTheOperatorEditedAgain`: `path := adoptedOpenCode(t)`; rewrite `permissions` to `[{"action":"external_directory","resource":"*","effect":"ask"},{"action":"execute","resource":"*","effect":"allow"}]`; remove. Want: the `execute` rule is still in the document with effect `allow`; `report.Removed == 2`; `report.LeftAdopted == 1` (a marked entry is left whatever its value is now).
  - `TestFallbackRemovalStillRemovesGeneratedShapedEntries`: `path := adoptedOpenCode(t)`; delete the manifest file (`ManifestDir()`, `opencode.json`); remove. Want: `report.Fallback == true`, `report.LeftAdopted == 0`, the document has no `plugins` key and an empty or absent `permissions`.
  - `TestAfterDisableAndEnableAnAdoptedRuleIsStaleUntilReconcile`: `path := adoptedOpenCode(t)`; `RemovePlaneFromReporting`; `MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail"))` (what `plane enable` does for the now unregistered plane). Want: `DriftFor` reports one `Stale`; then `ReconcilePlaneInto` → clean, and `entriesByAction(t)["execute"].Adopted == true`.

- [ ] **Step 2: Run the tests to verify they fail**

  Run: `go test ./internal/genconfig -run 'TestDisableLeavesAdopted|TestDisableLeavesAnAdoptedEntry|TestFallbackRemovalStillRemoves|TestAfterDisableAndEnable' -count=1`
  Expected: FAIL to build — `report.LeftAdopted undefined`.

- [ ] **Step 3: Implement in `internal/genconfig/manifest.go`**

  - `RemovalReport`: add `LeftAdopted int` with a comment: recorded entries left in place because a reconcile adopted them; the operator had them first.
  - `applyManifestRemoval`: at the top of each iteration, an entry with `Adopted` increments `LeftAdopted` and continues, before the keyed and element branches.

- [ ] **Step 4: Run the tests to verify they pass**

  Run: `go test ./internal/genconfig -count=1`
  Expected: PASS.

- [ ] **Step 5: Commit** `feat(genconfig): plane disable leaves adopted entries in place (#766)`

---

### Task 3: The doctor line says disable leaves the rule

**Files:**
- Modify: `cmd/guardrail/doctor_opencode_code_mode.go`
- Test: `cmd/guardrail/doctor_opencode_code_mode_test.go`

**Interfaces:**
- Consumes: Tasks 1 and 2 through the real `guardrail setup` and `genconfig.RemovePlaneFromReporting`.

- [ ] **Step 1: Write the failing test changes**

  - `opencodeCodeModeOwnRuleLine`: the last part becomes `"To turn Code Mode off, make that rule deny execute for resource *, then run guardrail setup so the manifest records it as yours (plane disable leaves it in place)"`.
  - `TestDoctorOpencodeCodeModeOwnRuleAdviceEndsRecordedAndOff`: rewrite the comment's last sentence to "an adopted rule is the operator's, and disable leaves it"; replace the final block with: after `genconfig.RemovePlaneFromReporting(path, "opencode")`, read the document and assert `permissions` is exactly one rule, `action == "execute"` and `effect == "deny"`, and that there is no `plugins` key.

- [ ] **Step 2: Run the tests to verify they fail**

  Run: `go test ./cmd/guardrail -run 'OpencodeCodeMode' -count=1`
  Expected: FAIL on the line text in the own-rule tests, and in the advice test on what is left in `permissions` after the disable (today the rule is gone).

- [ ] **Step 3: Implement the line in `cmd/guardrail/doctor_opencode_code_mode.go`**

  The `opencodeCodeModeOnOwnRule` text ends exactly as the test helper does.

- [ ] **Step 4: Run the tests to verify they pass**

  Run: `go test ./cmd/guardrail -count=1`
  Expected: PASS.

- [ ] **Step 5: Commit** `fix(doctor): say that plane disable leaves a recorded rule (#766)`

---

### Task 4: ADRs, runbook, changelog

**Files:**
- Create: `docs/adr/0043-adopted-entries-keep-their-provenance.md`
- Modify: `docs/adr/0042-opencode-code-mode-off-at-the-host.md`, `docs/OPERATIONS.md`, `CHANGELOG.md`, `docs/superpowers/specs/2026-12-28-opencode-code-mode-off-design.md`

- [ ] **Step 1: Write ADR-0043** in the house shape. Status: Accepted (operator, 2026-12-29, #766); amends ADR-0028 amendment 1. Context: the spec's six facts. Decision: an entry a reconcile adopts is marked `adopted` when a manifest for the same target already existed; removal leaves marked entries and counts them; with no manifest, adoption stays unmarked (#521's pre-manifest install); the fallback is unchanged; `manifestVersion` is unchanged. Rejected alternatives: leave as documented; stop advising setup. Consequences: a rule the operator typed survives `plane disable`; a pre-manifest entry the operator wrote may survive a disable it should not have; after a disable and enable the rule is stale once.
- [ ] **Step 2: Rewrite ADR-0042 decision 4's cost paragraph**: setup records the rule as the operator's and `plane disable` leaves it (ADR-0043); remove the sentence about re-adding the rule and the "whether it should survive" clause.
- [ ] **Step 3: Update the runbook row** in `docs/OPERATIONS.md`: "A recorded rule is yours from then on: `plane disable opencode` leaves it in place (#760, ADR-0042, ADR-0043)."
- [ ] **Step 4: Update the CHANGELOG** under `## Unreleased`: one entry under a new `### Ownership manifest` heading naming the field, the rule for the mark, `LeftAdopted`, and the doctor line's new ending; adjust the existing `#764` entry's "(once recorded, the rule goes with Guardrail's own on plane disable)" quote to the new text.
- [ ] **Step 5: Update the #760 design spec's own-rule table row** to the new line text.
- [ ] **Step 6: Run the full gates**

  Run: `gofmt -l .` — Expected: no output.
  Run: `go vet ./...` — Expected: no output.
  Run: `go test ./... -count=1` — Expected: `ok` for every package.

- [ ] **Step 7: Commit** `docs: ADR-0043, runbook and changelog for adopted entries (#766)`

---

### Task 5: Push and open the PR

- [ ] **Step 1:** `git log --oneline origin/main..HEAD` shows this plan's commits and the two docs commits; `git status --short` is empty.
- [ ] **Step 2:** `git push -u origin fix/766-adopted-entries-survive-disable`.
- [ ] **Step 3:** Write the body to `C:\Users\carlitos\AppData\Local\Temp\opencode\pr-766.md` and `gh pr create --title "feat(genconfig): plane disable leaves entries a reconcile adopted (#766)" --body-file <that file>`. The body carries root cause, what changed, verification per OS (Windows measured; Linux and macOS via CI), docs, and a Review section filled in after the branch review.
- [ ] **Step 4:** Watch the checks with output kept to a file; on a macOS job that fails near 15 minutes with no step log, read its check-run annotations, and rerun the failed set when they say the job was not acquired by a runner.
