# One ownership record per plane and target — design (#769)

**Status:** approach approved by the operator, 2026-12-30, in the proposal
for the five open issues ("one record per plane and target, with the old
per-plane file read as the record for its own target until it migrates; no
format change"). Size: small, one PR. Code waited for #773 to merge, since
both touch `internal/genconfig/manifest.go`. Implemented 2026-12-30 after
#773 merged (`98fca6a`), test first: with the new signatures and the old
behavior, the flipped pin fails with `NoManifest` after the merge into the
second document, and the migration test fails because a legacy record is
read for a document it does not name; green after the behavior landed.

## Intent

There is one ownership manifest per plane. A merge into a second document
for the same plane, which is what `guardrail sync` does for a repository's
own settings, moves the record there. The first document then reads as "no
manifest", the next `guardrail setup` re-enables it, and an adopted rule
loses its mark: `plane disable` deletes a rule the operator typed.

## Verified facts

Measured 2026-12-30 against main `c6e8a0e`.

1. **One file per plane.** `manifestPath(plane)` is
   `manifests/<plane>.json` (`internal/genconfig/manifest.go`); the record
   holds one `Target`.
2. **Every save moves it.** `recordOwnership` loads by plane, merges, and
   saves with the current document as `Target`. A merge into another
   document for the same plane therefore rewrites the same file.
3. **Readers that already know the target.** `DriftFor(plane, path)`,
   `RemovePlaneFromReporting(path, plane)`, `recordOwnership(plane, target,
   …)` and `AdoptionOutcome(plane, path, …)` all have the document path and
   compare it with `sameTarget`.
4. **The pin.** `TestAMergeIntoAnotherDocumentRetiresTheMark`
   (`internal/genconfig/manifest_adopted_test.go`) asserts today's behavior
   end to end and is this change's red test.
5. **Tests address the file.** About thirty call sites in
   `internal/genconfig` and `cmd/guardrail` tests call
   `LoadManifest(plane)` or build `ManifestDir()` + `<plane>.json` by hand.

## Goals

- A merge into one document never moves another document's record.
- `guardrail sync` on a repository's settings leaves the global settings'
  record, and an adopted rule's mark, in place.
- An existing per-plane record keeps working for the document it names.

## Non-goals

- The record's format. `Manifest` and `manifestVersion` do not change.
- Sharing one record between a document and a copy of it.
- `doctor`'s ownership line, which already speaks per document.

## Anti-goals

- Losing an existing record during migration.
- Two records for one document.

## Approaches

1. **One record per plane and target (chosen).** The record's file is
   `manifests/<plane>-<digest>.json`, the digest taken from the target
   path. The old `<plane>.json` is read as the record for the document its
   `Target` names, until a save for that document writes the new file and
   removes the old one. Cost: one parameter on three unexported functions,
   and the tests that address the file get a helper.
2. **One file per plane holding a map of targets.** Rejected: a schema and
   version change, and every reader parses every plane's targets.
3. **Leave it, and document that `sync` moves the record.** Rejected: it
   deletes a rule the operator typed.

## Design

### Paths — `internal/genconfig/manifest.go`

- `ManifestPath(plane, path string) (string, error)` replaces the
  unexported `manifestPath(plane)`. It returns
  `manifests/<plane>-<digest>.json`, where `digest` is the first sixteen
  hex characters of SHA-256 over `filepath.Clean(path)`, the same
  normalization `sameTarget` compares by.
- `manifestPath(plane)` stays as the legacy path, used only for migration.

### Load — `LoadManifest(plane, path string) (*Manifest, error)`

- The per-target file, if it exists and has the current version.
- Otherwise the legacy `<plane>.json`, returned only when
  `sameTarget(m.Target, path)`. A legacy record for another document is
  not this document's.
- Reading never writes.

### Save and clear

- `saveManifest(m)` writes `ManifestPath(m.Plane, m.Target)`, then removes
  the legacy `<plane>.json` if it names the same target.
- `clearManifest(plane, path)` removes the per-target file and, when it
  names the same target, the legacy file.

### Callers

- `recordOwnership`, `AdoptionOutcome`, `DriftFor` and
  `RemovePlaneFromReporting` pass the document path they already hold.
- Nothing outside `internal/genconfig` calls `LoadManifest` or
  `clearManifest` in production code.

### Tests first

- `TestAMergeIntoAnotherDocumentRetiresTheMark` flips: after a merge into
  a second document, the first still has its record, the adopted rule keeps
  its mark, and `plane disable` on the first leaves the rule.
- Two documents for one plane keep separate records; a disable of one
  clears only its own.
- Migration: a legacy record is read for the document it names and not for
  another; the next save for that document writes the per-target file and
  removes the legacy one; a legacy record for another document is left
  alone.
- The tests that addressed `<plane>.json` by hand use `ManifestPath`.

### Docs

A CHANGELOG entry under `## Unreleased`; one sentence in ADR-0043's
consequences replacing the "one manifest per plane … #769 tracks" limit.

## Verification

`gofmt -l .`, `go vet ./...`, `go test ./... -count=1` on Windows; Linux and
macOS via CI.
