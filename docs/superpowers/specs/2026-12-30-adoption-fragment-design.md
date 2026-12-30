# Reconcile adoption covers what the merge writes — design (#770)

**Status:** approach approved by the operator, 2026-12-30, in the proposal
for the five open issues ("adopt from the fragment the merge itself just
wrote, plus the legacy list"). Size: small, one PR. Amended after the
branch review and a probe of the released code (2026-12-30): fact 6, the
second non-goal, the tests, the limits and the doc reference below.

## Intent

A reconcile re-enable adopts settings entries that match what Guardrail
generates but that no manifest records (#521), so that a pre-manifest install
or a cleared state stops being unrecorded. The adoption loop reads a
hand-kept legacy list that exists for Claude and OpenCode only. So on Codex
and Antigravity a reconcile after a cleared state records nothing, `doctor`
reads the ownership as clean, and `plane disable` removes nothing. OpenCode
2's `plugins` entry is outside the list as well.

## Verified facts

Measured 2026-12-30 against main `c6e8a0e`.

1. **The list.** `recordOwnership` (`internal/genconfig/manifest.go`) adopts
   from `fallbackFragment(plane)`, which returns `legacyFloorFragment`, and
   that returns a fragment for `claude` and `opencode` only
   (`internal/genconfig/legacy_floor.go`).
2. **The merge has the real fragment.** `mergeInto`
   (`internal/genconfig/merge.go`) holds the `Fragment` it is merging when it
   calls `recordOwnership(plane, path, before, existing, reconcileOwnership)`.
3. **One other caller.** `PruneLegacyFloor` (`legacy_floor.go`) calls
   `recordOwnership(plane, path, before, doc, true)` after pruning, for
   Claude and OpenCode.
4. **Two readers without a fragment.** The no-manifest fallback removal
   (`removeGeneratedMatches`) and `DriftFor`'s stale detection also read
   `legacyFloorFragment`, and have no fragment in scope.
5. **#766's mark.** An adopted entry is marked only when the manifest for
   that document already records an entry in the same container; with no
   manifest it is adopted unmarked. That rule does not depend on which list
   the entry came from.
6. **What the released list matched on a real host.** It spells the binary
   and the plugin by bare name (`ClaudeConfig(base, "guardrail")`,
   `OpencodeConfig(base, "guardrail.js")`), where `plane enable` passes the
   installed absolute paths. Measured under main's three sources with a
   sandboxed binary path, through the real lifecycle: a reconcile on a
   pre-manifest install recorded 1 of Claude's 6 entries
   (`permissions.allow`), 0 of OpenCode 1's 1, and nothing on Codex or
   Antigravity; OpenCode 2's two permission rules and not `plugins` (2 of
   3, package test). `setupEnableReason` then owed nothing on every plane.

## Goals

- A reconcile on any plane adopts every generated entry that is present and
  unclaimed, so `plane disable` can remove what Guardrail wrote.
- OpenCode 2's `plugins` entry is adopted like its permission rules.

## Non-goals

- `DriftFor`'s stale detection and the no-manifest fallback removal: they
  keep reading the legacy list. Changing them needs a generated fragment
  built from the installed binary and state paths, which neither has.
- Repairing a host the earlier reconcile already recorded, by itself. Its
  manifest exists, `setupEnableReason` owes a reconcile only when the record
  is missing, so this fix never runs there unasked. `plane disable` takes 1
  entry on Claude and 0 on OpenCode 1, Codex and Antigravity and clears the
  record, so the `plane enable` after it owes the reconcile, which records
  6, 1, 3 and 3; a deleted `manifests/<plane>.json` and `guardrail setup`
  do the same. Measured through the lifecycle's request and apply steps
  (`TestPlaneDisableThenEnableRepairsAHostTheReleasedReconcileRecorded`);
  under main's sources the same steps record 1, 0, 0 and 0 again. #776
  tracks a repair that runs by itself. A first probe drove `cmdPlane`, which
  only submits and polls, and concluded the opposite; the closure check
  caught it.
- What `plane disable` removes for an operator's own entry.

## Anti-goals

- Adopting an entry the merge does not generate.
- An entry Guardrail appended being marked as adopted (#766's rule stands).

## Approaches

1. **Adopt from the merged fragment (chosen).** `recordOwnership` takes the
   `Fragment` the merge wrote and adopts from it, then from the legacy list
   for entries a release retired. Every plane and every generated entry is
   covered by construction. Cost: one parameter on an unexported function
   and its two call sites.
2. **Hand-maintain a fragment per plane.** Rejected: a second list to keep
   in step, which is the defect.
3. **Leave it, and document that Codex and Antigravity do not reconcile.**
   Rejected: a `plane disable` that silently does nothing is worse than the
   friction it avoids.

## Design

- `recordOwnership(plane, target string, before, after map[string]any,
  reconcile bool, merged Fragment)`. The adoption loop walks the entries of
  `merged` first and then those of `legacyFloorFragment(plane)`, skipping an
  identity it has already seen.
- `mergeInto` passes its `frag`. `PruneLegacyFloor` passes `nil`, which keeps
  its adoption on the legacy list, as today.
- Nothing else changes.

### Tests first

- `internal/genconfig`, one test per plane (Claude, OpenCode 2, Codex,
  Antigravity): a document holding exactly the generated fragment and an
  operator entry of their own, with no manifest; `ReconcilePlaneInto`; then
  `DriftFor` is clean, every generated entry is recorded, and
  `RemovePlaneFromReporting` removes all of them and leaves the operator's.
- OpenCode 2: the `plugins` entry is among the adopted entries.
- OpenCode 1: the plugin entry, with an absolute plugin path.
- A reconcile still adopts a retired entry from the legacy list
  (`TestReconcileStillAdoptsARetiredEntryFromTheLegacyList`).
- `PruneLegacyFloor` still records (`TestPruneLegacyFloorLeavesARecord`).
  The earlier `PruneLegacyFloor` tests assert removal counts and the
  document, never the manifest.
- The entry count per plane is written out (6, 1, 3, 3, 3). Run under
  main's three sources, the per-plane test fails on every plane: 1, 0, 2,
  0, 0.
- The repair the release note promises:
  `cmd/guardrail`'s `TestPlaneDisableThenEnableRepairsAHostTheReleasedReconcileRecorded`
  thins a manifest to what the released reconcile left, applies a disable
  and then an enable through `planeLifecycleRequest` and
  `executePlaneApproval`, and requires every entry recorded. Under main's
  three sources it fails on every plane (1, 0, 0, 0).

### Docs

A CHANGELOG entry under `## Unreleased`; a new decision 8 in ADR-0043 saying
adoption covers every plane's generated entries as of #770, what the
released list matched, and which hosts upgrading does not repair.

### Limits

- Antigravity's `guardrail.enabled` is the one keyed candidate. A wrapper
  named `guardrail` that also holds a group of the operator's loses its
  `enabled` flag on `plane disable`: adoption records the key as
  Guardrail's, and removal restores a prior that was not there. Contrived,
  and the milder of the two errors (ADR-0043); left as is, and recorded.

## Verification

`gofmt -l .`, `go vet ./...`, `go test ./... -count=1` on Windows; Linux and
macOS via CI. No hook dry run: no Engine change.
