# Reconcile adoption covers what the merge writes — design (#770)

**Status:** approach approved by the operator, 2026-12-30, in the proposal
for the five open issues ("adopt from the fragment the merge itself just
wrote, plus the legacy list"). Size: small, one PR.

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

## Goals

- A reconcile on any plane adopts every generated entry that is present and
  unclaimed, so `plane disable` can remove what Guardrail wrote.
- OpenCode 2's `plugins` entry is adopted like its permission rules.

## Non-goals

- `DriftFor`'s stale detection and the no-manifest fallback removal: they
  keep reading the legacy list. Changing them needs a generated fragment
  built from the installed binary and state paths, which neither has.
- What `plane disable` removes for an operator's own entry.

## Anti-goals

- Adopting an entry the merge does not generate.
- An entry Guardrail appended being marked as adopted (#766's rule stands).

## Approaches

1. **Adopt from the merged fragment (chosen).** `recordOwnership` takes the
   `Fragment` the merge wrote and adopts from it, then from the legacy list
   for entries a release retired. Every plane and every generated entry is
   covered by construction. Cost: one parameter on an unexported function
   and its three call sites.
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
- `PruneLegacyFloor` still records (the existing tests).

### Docs

A CHANGELOG entry under `## Unreleased`; one sentence in ADR-0043's decision
3 saying adoption covers every plane's generated entries as of #770.

## Verification

`gofmt -l .`, `go vet ./...`, `go test ./... -count=1` on Windows; Linux and
macOS via CI. No hook dry run: no Engine change.
