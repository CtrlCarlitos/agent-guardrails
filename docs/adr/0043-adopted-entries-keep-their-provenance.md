# ADR-0043: Adopted entries keep their provenance: `plane disable` leaves them

## Status

Accepted (operator, 2026-12-29, #766). Amends ADR-0028 amendment 1 (the
ownership manifest): an entry may be recorded as adopted, and removal leaves
such an entry in place.

## Context

ADR-0028 amendment 1 made the manifest "the diff of the target document
across a merge", so that removal restores rather than deletes and never
touches what Guardrail did not write. #521 added the one exception: a
reconcile re-enable adopts entries that match current output but that no
manifest records, so that a pre-manifest install stops reporting stale
forever.

An adopted entry was recorded exactly like one Guardrail appended: the same
fields, no prior. Removal drops every array element equal to a recorded
value, and restores priors for keyed entries only. So a rule the operator
typed, an `execute` deny byte-identical to what Guardrail generates, became
Guardrail's the moment a reconcile saw it, and `plane disable` deleted it.
ADR-0042's doctor line began advising that path in #764, which is what made
the consequence matter: the line said "Guardrail leaves it alone".

Facts, measured 2026-12-29 against main `8e6e8bf`:

1. **Adoption.** `recordOwnership` (`internal/genconfig/manifest.go`)
   adopts, in reconcile mode only, every generated entry that is present
   with the same value.
2. **Removal.** `applyManifestRemoval` drops every array element equal to a
   recorded value. Priors are restored for keyed entries only.
3. **Merging records.** `mergeOwnership` carries only `Prior` and
   `HadPrior` over when it replaces an entry.
4. **No manifest.** The fallback removal (`removeGeneratedMatches`,
   `internal/genconfig/merge.go`) removes entries equal to generated output,
   whatever wrote them (ADR-0028 amendment 1).
5. **No operator-facing report.** `plane disable` prints `<plane>
   disabled`. The removal report reaches tests only; the daemon executes
   approved disables and has no stdout.
6. **After a disable.** The manifest is cleared, so the next `plane enable`
   is a plain merge, and a rule already in the file is unclaimed until a
   reconcile.

## Decision

1. **`ManifestEntry.Adopted`** (JSON `adopted,omitempty`) marks an entry a
   reconcile adopted.
2. **When it is set.** Only when no entry for that identity is already
   recorded, and a manifest for the same target existed before the merge.
   The entry appeared after the manifest did, so the operator had it first.
3. **When it is not.** With no manifest before the merge, adoption records
   the entry unmarked. That is #521's pre-manifest install, where the entry
   most likely is Guardrail's own.
4. **Guardrail's own entries are never marked.** An entry Guardrail appended
   is recorded through the diff; the adoption loop skips claimed identities;
   and `mergeOwnership` carries the mark over the way it carries a prior.
5. **Removal.** `applyManifestRemoval` leaves a marked entry in place,
   whatever its value is now, and counts it in `RemovalReport.LeftAdopted`.
6. **Unchanged.** The no-manifest fallback, and `manifestVersion`: the field
   is optional, and a manifest written before it existed reads as unmarked.

## Rejected alternatives

- **Leave as documented.** An operator who follows the doctor line's advice
  and later disables loses a rule they typed.
- **Stop advising `guardrail setup`.** The ownership line calls the rule
  stale forever.
- **Record the operator's earlier rule and restore it on disable.** Nobody
  records it: the operator edited the file by hand.

## Consequences

- A rule the operator typed survives `plane disable`; Guardrail's own entries
  go as before.
- A pre-manifest entry the operator wrote may survive a disable it should
  not have. Of the two errors the manifest cannot tell apart, that is the
  milder one.
- If the manifest is lost, the fallback removes the rule, as it does for
  every entry.
- After a disable and a later enable the rule is stale once, until a
  reconcile adopts it again.
- `guardrail doctor`'s own-rule Code Mode line ends "(plane disable leaves
  it in place)". ADR-0042 decision 4 and the runbook row say the same.
