# Adopted entries keep their provenance: `plane disable` leaves them — design (#766)

**Status:** approach 1 chosen by the operator, 2026-12-29. Awaiting approval
of this document. Size: small, one PR.

## Intent

A reconcile re-enable adopts a rule that matches what Guardrail generates
when no manifest records it (#521). An adopted rule was recorded exactly
like one Guardrail appended, so `plane disable` deleted it — a rule the
operator typed. Record which entries were adopted, and leave those on
disable.

## Verified facts

Measured 2026-12-29 against main `8e6e8bf`.

1. **Adoption.** `recordOwnership` (`internal/genconfig/manifest.go`,
   lines 180–235) adopts, in reconcile mode only, every generated entry that
   is present with the same value (lines 216–227). It is recorded like an
   appended one: `ManifestEntry{Kind, Path, Key: "", Value}`, no prior.
2. **Removal.** `applyManifestRemoval` (lines 410–457) drops every array
   element equal to a recorded value (lines 415–433). Priors are restored
   for keyed entries only.
3. **Merging records.** `mergeOwnership` (lines 253–269) replaces a
   recorded entry with the fresh one for the same identity, carrying over
   only `Prior` and `HadPrior`.
4. **No manifest.** The fallback removal (`removeGeneratedMatches`,
   `internal/genconfig/merge.go` lines 152–199) removes entries equal to
   generated output, whatever wrote them. ADR-0028 amendment 1 records it as
   narrower and reported as a fallback.
5. **No operator-facing report.** `plane disable` prints `opencode
   disabled`. `RemovePlaneFromReporting`'s report reaches tests only; the
   daemon executes approved disables and has no stdout to print to.
6. **After a disable.** The manifest is cleared (`clearManifest`), so the
   next `plane enable` of the unregistered plane is a plain merge: a rule
   that is already there is unclaimed, the ownership line calls it stale,
   and the next `guardrail setup` re-enables in reconcile mode.

## Goals

- A rule adopted because it matches generated output survives `plane
  disable`.
- An entry Guardrail appended is removed on disable, as today.
- The pre-manifest install case (#521) behaves as today.

## Non-goals

- Printing removal reports in `plane disable` output.
- Restoring the operator's rule from before they edited it: nobody recorded
  it.
- Changing when adoption happens, or the doctor line's advice to run
  `guardrail setup`.

## Anti-goals

- An entry Guardrail appended ever being left behind on disable.
- A manifest that a previous release cannot read.
- A second prompt to reconcile after every enable.

## Approaches

1. **Record provenance at adoption (chosen).** An `adopted` mark on the
   manifest entry, set only when a reconcile adopts an unclaimed match and
   the manifest already records an entry in that container. Disable leaves
   marked entries. With no manifest, or one that records nothing there,
   keep adopting as Guardrail's: that is #521's pre-manifest install, where
   the entry most likely is Guardrail's. Cost: one optional manifest field,
   one branch in removal, a report count. If the heuristic is wrong, a
   pre-manifest entry the operator wrote is treated as Guardrail's and a
   disable takes it — the milder of the two errors.
2. **Leave as documented.** Rejected: an operator who follows the doctor
   line's advice and later disables loses a rule they typed.
3. **Stop advising setup.** Rejected: the ownership line calls the rule
   stale forever.

## Design

### Manifest — `internal/genconfig/manifest.go`

- `ManifestEntry` gains `Adopted bool` with the JSON tag
  `adopted,omitempty`. A manifest without the field reads as not adopted, so
  `manifestVersion` does not change and a previous release still reads the
  file.
- The adoption loop sets `Adopted` only when both hold:
  - no entry for that identity is already recorded — neither among the live
    recorded entries nor in this merge's diff;
  - the manifest for this document already records an entry in that
    container (`AdoptionOutcome`, which doctor also asks about the very rule
    the advice produces). Guardrail was recording there, so an unclaimed
    entry appeared without it.
  Otherwise adoption records the entry unmarked: with no manifest, or with
  one that records nothing there. A manifest that records nothing is what a
  plain merge writes on a host whose entries predate the record, and those
  entries are most likely Guardrail's own from a pre-manifest install. The
  first draft of this rule said "a manifest for this target existed"; branch
  review showed that after a plain `gen-config --merge` or `recover` it
  marked every entry on a pre-manifest host, Claude's five hook groups
  included (2026-12-29).
- `DriftFor` treats a marked entry as the operator's: not missing or edited
  when they change or remove it, and never stale.
- `mergeOwnership` carries `Adopted` over from the recorded entry when it
  replaces one, as it carries `Prior`. An entry Guardrail appended is never
  marked.

### Removal — `applyManifestRemoval`

- A marked entry is left in place and counted in a new `RemovalReport`
  field, `LeftAdopted int`. It is not counted as removed or edited.
- The no-manifest fallback is unchanged.

### Lines and documents

- `guardrail doctor`'s own-rule Code Mode line ends: "To turn Code Mode off,
  make that rule deny execute for resource *, then run guardrail setup so
  the manifest records it as yours (plane disable leaves it in place)" when
  the next setup would record that rule as the operator's, and "… so the
  manifest records it (it is recorded as Guardrail's this time, so plane
  disable takes it)" otherwise. Both texts come from `AdoptionOutcome`,
  asked about the very rule the advice produces, so the line and the mark
  cannot disagree.
- ADR-0042 decision 4's cost paragraph is rewritten: setup records the rule
  as the operator's; disable leaves it.
- A new ADR amends ADR-0028 amendment 1: an adopted entry keeps its
  provenance and is not Guardrail's to remove.
- The `docs/OPERATIONS.md` row and the CHANGELOG say the same.

### Tests first

- `internal/genconfig`: adoption with a manifest marks the entry; adoption
  with no manifest leaves it unmarked; an entry Guardrail appended stays
  unmarked across a later reconcile; `mergeOwnership` carries the mark;
  removal leaves a marked entry, removes Guardrail's own, and reports
  `LeftAdopted`; fallback removal still removes an exact match; a manifest
  JSON without the field reads as unmarked.
- `cmd/guardrail`: the own-rule advice test's last step flips — after setup,
  `plane disable` leaves the rule — and the doctor line reads as above.

### Accepted wrinkle

After a disable and a later enable, the ownership line calls the rule stale
once and `guardrail setup` re-enables in reconcile mode once before it is
clean again (fact 6). That is today's behavior for any identical
pre-existing rule, and the re-enable marks the rule again.

### What is left to the builder

- Test names.
- Whether `DriftFor` needs any change for marked entries (it should not:
  a marked entry is claimed).

## Verification

- `gofmt -l .`, `go vet ./...`, `go test ./... -count=1` on Windows; Linux
  and macOS via CI.
- No Engine change, so no hook dry run. The sandboxed sequence test covers
  setup, disable and the file's contents.
