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
   recorded, and the manifest for that same document already records an
   entry in that container. Guardrail was recording there, so an unclaimed
   entry appeared without it: the operator had it first. Doctor asks
   `AdoptionOutcome` about the very rule its advice produces, because an
   entry already on record keeps the mark it has.
3. **When it is not.** With no manifest before the merge, or one that
   records nothing in that container, adoption records the entry unmarked.
   A manifest that records nothing is what a plain merge writes on a host
   whose entries predate the record, and those entries are most likely
   Guardrail's own from a pre-manifest install (#521). "A manifest existed"
   was the first rule tried, and it failed exactly there: after a plain
   `gen-config --merge` or `recover`, a reconcile marked every entry, five
   Claude hook groups included, and `claude disabled` left them registered
   (found in branch review, 2026-12-29).
4. **Guardrail's own entries are never marked.** An entry Guardrail appended
   is recorded through the diff; the adoption loop skips claimed identities;
   and `mergeOwnership` carries the mark over the way it carries a prior. A
   marked record whose entry was absent before a merge ends in that merge:
   the operator removed theirs, and a rule the merge appends in its place
   is Guardrail's.
5. **Removal.** `applyManifestRemoval` leaves a marked entry in place,
   whatever its value is now, and counts it in `RemovalReport.LeftAdopted`.
6. **Unchanged.** The no-manifest fallback, and `manifestVersion`: the field
   is optional, and a manifest written before it existed reads as unmarked.
7. **Drift.** A marked entry is the operator's to change or remove. When
   they do, it is neither missing nor edited, and it is never stale.
8. **Scope.** Since #770 the adoption loop reads the fragment the merge
   wrote, so every plane's generated entries are candidates; the legacy list
   follows, for entries a release retired. Before, only Claude and OpenCode
   had a list, and it spelled the binary and the plugin by bare name, so on
   a real host it matched `permissions.allow` and OpenCode 2's permission
   rules and nothing else: a cleared-state or pre-manifest host on every
   plane ended a reconcile with a manifest that recorded next to nothing.
   That manifest exists, and a manifest that exists owes no reconcile, so
   upgrading repairs none of those hosts. A `plane disable` followed by a
   `plane enable` repairs one, because the disable clears the record; so
   does deleting the plane's record file (`manifests/<plane>.json`, or
   `manifests/<plane>-<digest>.json` once #769 has saved it) and running
   `guardrail setup` (#776).

## Rejected alternatives

- **Leave as documented.** An operator who follows the doctor line's advice
  and later disables loses a rule they typed.
- **Stop advising `guardrail setup`.** The ownership line calls the rule
  stale forever.
- **Record the operator's earlier rule and restore it on disable.** Nobody
  records it: the operator edited the file by hand.

## Consequences

- A rule the operator typed survives `plane disable` when a reconcile on
  this release adopts it; Guardrail's own entries go as before. The mark is
  not retroactive: an entry an earlier release adopted stays unmarked.
- On a host with no manifest for the document, or one that records nothing
  in that container, adoption is unmarked and `plane disable` takes the
  rule. The same holds when Guardrail's own deny is already on record and
  the operator re-types it: the record is Guardrail's, and a reconcile
  claims it rather than adopting it. `guardrail doctor`'s own-rule Code Mode
  line says which outcome to expect: "(plane disable leaves it in place)",
  or "(it is recorded as Guardrail's this time, so plane disable takes it)".
  ADR-0042 decision 4 and the runbook row carry the limit.
- The promise holds for one disable. The first `plane disable` clears the
  manifest; with the record gone, the fallback removal takes the rule, as it
  does for every entry.
- There is one record per plane and target (#769). A merge into another
  document for the same plane, which is what `guardrail sync` does for a
  repository's own settings, used to move the record there, and the first
  document's rule lost its mark; it now leaves both in place.
- A pre-manifest entry the operator wrote is adopted unmarked, so a disable
  takes it. Of the two errors the manifest cannot tell apart, that is the
  milder one.
- A host the earlier reconcile already recorded is not repaired by upgrading
  (#770). Its manifest records next to nothing, nothing owes a reconcile,
  and `plane disable` still leaves the hooks or the plugin registered.
  `plane disable` then `plane enable` repairs it, as does deleting the
  plane's record file (`manifests/<plane>.json`, or
  `manifests/<plane>-<digest>.json` once #769 has saved it) and running
  `guardrail setup`; #776 tracks a repair that runs by itself.
- After a disable and a later enable the rule is stale once, until a
  reconcile adopts it again.
- An adopted entry the operator changes or removes is not reported as drift.
