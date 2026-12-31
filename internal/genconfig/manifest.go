package genconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"
)

// The ownership manifest (#278, ADR-0028 phase-1 precondition).
//
// Hook groups carry an `id: guardrail-…` marker and can be removed precisely.
// Permission entries cannot: they are bare strings and bare keys sharing a
// container with the operator's own, and nothing in the file says whose is
// whose. That produced three defects -- `plane disable claude` removed nothing,
// `plane disable opencode` removed everything including the operator's plugins,
// and drift was invisible -- so the record lives beside the file instead.
//
// The manifest is the *diff* of the target document across a merge: what the
// file gained, and what each changed key held before. That is what makes
// removal able to restore rather than delete, and it is one mechanism for
// every plane rather than a schema per config shape.

// manifestVersion is the on-disk format version. A manifest written by a newer
// binary is ignored rather than guessed at; removal then falls back.
const manifestVersion = 1

// ManifestEntry is one thing guardrail wrote.
//
// Key distinguishes the two containers a config can present. With a Key the
// container is an object and Value is what guardrail stored there, so removal
// restores Prior or deletes the key. Without one the container is an array and
// Value is an element guardrail appended, so removal drops that element and
// leaves every sibling alone.
type ManifestEntry struct {
	// Kind is for reporting, not mechanism: permission, hook, plugin, other.
	// It is what lets a hooks-only manifest read as a normal manifest once the
	// floor retires (ADR-0028) rather than as a degenerate one.
	Kind string `json:"kind"`
	// Path names the container, as JSON object keys from the document root.
	Path     []string `json:"path"`
	Key      string   `json:"key,omitempty"`
	Value    any      `json:"value"`
	Prior    any      `json:"prior,omitempty"`
	HadPrior bool     `json:"had_prior,omitempty"`
	// Adopted marks an entry a reconcile adopted because it matched current
	// output while no manifest recorded it, in a container the manifest was
	// already recording: the operator had it first, so removal leaves it
	// (#766, ADR-0043). An entry guardrail appended is never marked.
	// Optional, so a manifest written before the field existed reads as
	// unmarked.
	Adopted bool `json:"adopted,omitempty"`
}

type Manifest struct {
	Version   int             `json:"version"`
	Plane     string          `json:"plane"`
	Target    string          `json:"target"`
	WrittenAt string          `json:"written_at"`
	Entries   []ManifestEntry `json:"entries"`
}

// ManifestDir is $XDG_STATE_HOME/guardrail/manifests (%LOCALAPPDATA% on
// Windows), following the coverage cache: this is guardrail's record of its
// own actions, not operator-owned configuration. Putting it in the operator
// config directory would imply they maintain it, and another file to keep in
// step is the problem rather than the fix.
func ManifestDir() (string, error) {
	if runtime.GOOS == "windows" {
		base := os.Getenv("LOCALAPPDATA")
		if base == "" || !filepath.IsAbs(base) {
			return "", fmt.Errorf("LOCALAPPDATA must be an absolute path")
		}
		return filepath.Join(base, "guardrail", "manifests"), nil
	}
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "guardrail", "manifests"), nil
}

// ManifestPath is the ownership record's file for one plane and one target
// document: manifests/<plane>-<digest>.json, the digest being the first
// sixteen hex characters of SHA-256 over the cleaned target path, the
// normalization sameTarget compares by (#769).
func ManifestPath(plane, path string) (string, error) {
	dir, err := ManifestDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, plane+"-"+targetDigest(path)+".json"), nil
}

func targetDigest(path string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(path)))
	return hex.EncodeToString(sum[:8])
}

// manifestPath is the per-plane record every release before #769 wrote:
// manifests/<plane>.json. It is read for the document its Target names
// until a save for that document moves it, and nothing writes it any more.
func manifestPath(plane string) (string, error) {
	dir, err := ManifestDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, plane+".json"), nil
}

// LoadManifest reads the record for the document at path: its own file, and
// otherwise the per-plane record every release before #769 wrote, which is
// this document's only while it names it. Reading never writes. A missing,
// unreadable or newer-versioned record returns nil without an error: every
// installation that exists today has none, and state directories get
// cleared, so absence is an ordinary condition the caller degrades through
// rather than an failure.
func LoadManifest(plane, path string) (*Manifest, error) {
	file, err := ManifestPath(plane, path)
	if err != nil {
		return nil, err
	}
	if m := readManifestFile(file); m != nil {
		return m, nil
	}
	legacy, err := manifestPath(plane)
	if err != nil {
		return nil, err
	}
	m := readManifestFile(legacy)
	if m == nil || !sameTarget(m.Target, path) {
		return nil, nil
	}
	return m, nil
}

// readManifestFile returns nil for a missing, unreadable or
// newer-versioned file.
func readManifestFile(file string) *Manifest {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Version != manifestVersion {
		return nil
	}
	return &m
}

// saveManifest writes the record to its document's file. A per-plane record
// for that same document retires with the write (#769); one for another
// document is left for it.
func saveManifest(m Manifest) error {
	path, err := ManifestPath(m.Plane, m.Target)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".guardrail-manifest-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	if legacy, err := manifestPath(m.Plane); err == nil {
		if old := readManifestFile(legacy); old != nil && sameTarget(old.Target, m.Target) {
			_ = os.Remove(legacy)
		}
	}
	return nil
}

// snapshot deep-copies a document so the pre-merge state survives the merge's
// in-place mutation. The diff needs both sides.
func snapshot(doc map[string]any) map[string]any {
	raw, err := json.Marshal(doc)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}

// recordOwnership accumulates the manifest for a merge that just happened. A
// failure here must not fail the merge: the settings file is already correct,
// and removal degrades through a missing manifest by design.
//
// Accumulates rather than replaces, because merging is idempotent and gets run
// repeatedly -- `plane enable` twice, a sync, a reinstall. The second merge
// changes nothing, so its diff is empty, and writing that diff would erase the
// record of everything the first merge wrote. The entries would still be in
// the settings file with nothing left that knows they are guardrail's, which
// is the exact condition the manifest exists to end.
func recordOwnership(plane, target string, before, after map[string]any, reconcile bool, merged Fragment) {
	if plane == "" {
		return
	}
	fresh := ownershipEntries(before, after, nil)
	// What the manifest already recorded decides which adopted entries are
	// the operator's: see the adoption loop below.
	containers := map[string]bool{}
	if existing, _ := LoadManifest(plane, target); existing != nil && sameTarget(existing.Target, target) {
		containers = recordedContainers(existing)
		if reconcile {
			// Drop recorded entries that no longer exist, while retaining
			// operator-edited entries so removal still leaves them alone.
			// Without pruning, replaced hook groups remain "missing" forever.
			live := make([]ManifestEntry, 0, len(existing.Entries))
			for _, entry := range existing.Entries {
				if _, present := currentValue(after, entry); !present {
					continue
				}
				// A marked entry that was absent before this merge was the
				// operator's, and they removed it. What matches it now was
				// written by this merge, and must not inherit the mark.
				if _, had := currentValue(before, entry); entry.Adopted && !had {
					continue
				}
				live = append(live, entry)
			}
			fresh = mergeOwnership(live, fresh)
		} else {
			// A plain merge still retires what it removed itself: an entry that
			// was in the file before this merge and is gone after it, such as an
			// owned group under an event the new fragment dropped (#322). Left
			// recorded, it would read as "missing" and fail setup's convergence
			// check. Entries that were already absent stay as they were.
			live := make([]ManifestEntry, 0, len(existing.Entries))
			for _, entry := range existing.Entries {
				_, wasPresent := currentValue(before, entry)
				_, isPresent := currentValue(after, entry)
				if wasPresent && !isPresent {
					continue
				}
				// The operator removed a marked entry before this merge: its
				// record ends here, so a rule this merge appends in its place
				// is recorded as Guardrail's.
				if entry.Adopted && !wasPresent {
					continue
				}
				live = append(live, entry)
			}
			fresh = mergeOwnership(live, fresh)
		}
	}

	// Only the explicit reconciliation mode adopts exact current generated
	// entries that no record claims. A normal merge must not claim an
	// identical operator-owned rule that Guardrail never changed.
	//
	// An adopted entry is marked only when the manifest already records an
	// entry in the same container: Guardrail was recording there, so an
	// unclaimed entry appeared without it, and the operator had it first —
	// removal leaves it (#766). A manifest that records nothing there proves
	// nothing: a plain merge writes one on a host whose entries predate the
	// record, and those entries are most likely Guardrail's own from a
	// pre-manifest install (#521), so they are adopted unmarked. An identity
	// already on record is skipped: an entry Guardrail appended is never
	// re-marked.
	//
	// What this merge wrote comes first, so every plane's generated entries
	// are adoption candidates (#770): before, only a legacy list for Claude
	// and OpenCode was read, and a cleared-state Codex or Antigravity host
	// stayed unrecorded. The legacy list follows, for entries a release
	// retired from the fragment.
	if reconcile {
		claimed := make(map[string]bool, len(fresh))
		for _, entry := range fresh {
			claimed[entryIdentity(entry)] = true
		}
		var candidates []ManifestEntry
		if merged != nil {
			candidates = append(candidates, ownershipEntries(map[string]any{}, merged, nil)...)
		}
		if legacy, ok := legacyFloorFragment(plane); ok {
			candidates = append(candidates, ownershipEntries(map[string]any{}, legacy, nil)...)
		}
		for _, entry := range candidates {
			if claimed[entryIdentity(entry)] {
				continue
			}
			current, present := currentValue(after, entry)
			if !present || jsonKey(current) != jsonKey(entry.Value) {
				continue
			}
			entry.Adopted = containers[joinPath(entry.Path)]
			fresh = append(fresh, entry)
			claimed[entryIdentity(entry)] = true
		}
	}
	_ = saveManifest(Manifest{
		Version:   manifestVersion,
		Plane:     plane,
		Target:    target,
		WrittenAt: time.Now().UTC().Format(time.RFC3339),
		Entries:   fresh,
	})
}

// entryIdentity names the slot an entry occupies: a key in an object, or a
// particular element of an array.
func entryIdentity(e ManifestEntry) string {
	if e.Key == "" {
		return joinPath(e.Path) + "\x00[]" + jsonKey(e.Value)
	}
	return joinPath(e.Path) + "\x00" + e.Key
}

// recordedContainers names the containers a manifest records entries in, by
// joined path.
func recordedContainers(m *Manifest) map[string]bool {
	out := map[string]bool{}
	if m == nil {
		return out
	}
	for _, entry := range m.Entries {
		out[joinPath(entry.Path)] = true
	}
	return out
}

// AdoptionOutcome reports whether a reconcile that adopts an entry with this
// value under container into the document at path would record it as the
// operator's. An entry already on record keeps the mark it has, because a
// reconcile skips claimed identities. An unrecorded one is marked only when
// the manifest for that very document already records an entry in that
// container: Guardrail was recording there, so an unclaimed entry appeared
// without it. A manifest that records nothing there proves nothing: a plain
// merge writes one on a host whose entries predate the record (ADR-0043).
func AdoptionOutcome(plane, path string, container []string, value any) bool {
	m, _ := LoadManifest(plane, path)
	if m == nil || !sameTarget(m.Target, path) {
		return false
	}
	identity := entryIdentity(ManifestEntry{Path: container, Value: value})
	for _, entry := range m.Entries {
		if entryIdentity(entry) == identity {
			return entry.Adopted
		}
	}
	return recordedContainers(m)[joinPath(container)]
}

// mergeOwnership folds a new merge's diff into the recorded one.
//
// Where both describe the same slot, the *recorded* Prior wins. On a second
// merge the value guardrail would see as "prior" is its own first write, and
// restoring that on removal would leave guardrail's entry behind under the
// name of the operator's. The first prior is the only one that was ever
// theirs. The recorded adopted mark is carried the same way.
func mergeOwnership(recorded, fresh []ManifestEntry) []ManifestEntry {
	index := make(map[string]int, len(recorded))
	out := append([]ManifestEntry{}, recorded...)
	for i, e := range out {
		index[entryIdentity(e)] = i
	}
	for _, e := range fresh {
		if i, seen := index[entryIdentity(e)]; seen {
			e.Prior, e.HadPrior = out[i].Prior, out[i].HadPrior
			e.Adopted = out[i].Adopted
			out[i] = e
			continue
		}
		index[entryIdentity(e)] = len(out)
		out = append(out, e)
	}
	return out
}

// manifestKind labels an entry by the top-level key it sits under, so doctor
// can report "3 hook entries" rather than a path dump.
func manifestKind(path []string) string {
	if len(path) == 0 {
		return "other"
	}
	switch path[0] {
	case "permissions", "permission":
		return "permission"
	case "hooks", "guardrail":
		return "hook"
	case "plugin", "plugins":
		return "plugin"
	}
	return "other"
}

// ownershipEntries diffs the document across a merge and returns what
// guardrail added or changed.
//
// The diff is the ownership record, and that has a property worth stating:
// an entry guardrail generated but did not actually change -- because the
// operator already had the same value, or a stricter one that won -- produces
// no diff, so guardrail does not claim it and removal leaves it alone. The
// alternative, deriving ownership from the generated fragment, would claim
// entries guardrail never wrote.
func ownershipEntries(before, after map[string]any, path []string) []ManifestEntry {
	var out []ManifestEntry
	keys := make([]string, 0, len(after))
	for k := range after {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		newValue := after[key]
		oldValue, had := before[key]
		here := append(append([]string{}, path...), key)

		// toStringAnyMap, not a bare type assertion: the merged document
		// holds orderedPermissionRules (a named map type with its own
		// MarshalJSON) wherever opencode's permission categories live. A bare
		// assertion misses those, and the diff then records the whole
		// category as one owned value -- which would make removal revert
		// every entry in it, including ones the operator added afterwards.
		// That is the defect this manifest exists to prevent, so the walker
		// must descend into those maps like any other.
		newMap, newIsMap := toStringAnyMap(newValue)
		oldMap, oldIsMap := toStringAnyMap(oldValue)
		if newIsMap && (!had || oldIsMap) {
			if !oldIsMap {
				oldMap = map[string]any{}
			}
			out = append(out, ownershipEntries(oldMap, newMap, here)...)
			continue
		}

		newList, newIsList := toAnySlice(newValue)
		oldList, oldIsList := toAnySlice(oldValue)
		if newIsList && (!had || oldIsList) {
			seen := map[string]bool{}
			for _, v := range oldList {
				seen[jsonKey(v)] = true
			}
			for _, v := range newList {
				if !seen[jsonKey(v)] {
					out = append(out, ManifestEntry{Kind: manifestKind(here), Path: here, Value: v})
				}
			}
			continue
		}

		if had && jsonKey(oldValue) == jsonKey(newValue) {
			continue // guardrail changed nothing here, so it owns nothing here
		}
		entry := ManifestEntry{Kind: manifestKind(path), Path: path, Key: key, Value: newValue}
		if had {
			entry.Prior, entry.HadPrior = oldValue, true
		}
		out = append(out, entry)
	}
	return out
}

// containerAt walks to the object holding the final path segment.
func containerAt(doc map[string]any, path []string) (map[string]any, bool) {
	cur := doc
	for _, segment := range path {
		next, ok := toStringAnyMap(cur[segment])
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// RemovalReport says what a removal actually did, because the interesting
// cases are the ones it declined to touch.
type RemovalReport struct {
	Removed  int
	Restored int
	// Edited are entries whose current value no longer matches what guardrail
	// wrote. They are left in place: the operator changed them since, they are
	// theirs now, and silently reverting an edit is the same class of harm as
	// deleting one.
	Edited []string
	// Fallback is set when no manifest was available and removal had to work
	// from the in-band markers alone.
	Fallback bool
	// LeftAdopted counts recorded entries left in place because a reconcile
	// adopted them: the operator had them first (#766, ADR-0043).
	LeftAdopted int
}

// matchesRecorded reports whether a list element is the recorded entry value.
// Claude Code's serializer drops the `id` key from hook groups when it
// rewrites settings.json (plugin installs do), so a recorded guardrail- group
// also matches the identical group with only its id missing (#475). Any other
// difference means the value is no longer the one guardrail wrote.
func matchesRecorded(recorded, v any) bool {
	if jsonKey(v) == jsonKey(recorded) {
		return true
	}
	rm, ok := recorded.(map[string]any)
	vm, vok := v.(map[string]any)
	if !ok || !vok || !ownedByGuardrail(rm) {
		return false
	}
	if _, has := vm["id"]; has {
		return false
	}
	withoutID := make(map[string]any, len(rm))
	for k, val := range rm {
		if k != "id" {
			withoutID[k] = val
		}
	}
	return jsonKey(v) == jsonKey(withoutID)
}

// applyManifestRemoval undoes exactly what the manifest records.
func applyManifestRemoval(doc map[string]any, m *Manifest) RemovalReport {
	report := RemovalReport{}
	// Reverse order so nested containers empty from the inside out.
	for i := len(m.Entries) - 1; i >= 0; i-- {
		entry := m.Entries[i]
		// An adopted entry is the operator's, whatever its value is now.
		if entry.Adopted {
			report.LeftAdopted++
			continue
		}
		if entry.Key == "" {
			parent, ok := containerAt(doc, entry.Path[:len(entry.Path)-1])
			if !ok {
				continue
			}
			list, ok := parent[entry.Path[len(entry.Path)-1]].([]any)
			if !ok {
				continue
			}
			kept := make([]any, 0, len(list))
			for _, v := range list {
				if matchesRecorded(entry.Value, v) {
					report.Removed++
					continue
				}
				kept = append(kept, v)
			}
			parent[entry.Path[len(entry.Path)-1]] = kept
			continue
		}
		container, ok := containerAt(doc, entry.Path)
		if !ok {
			continue
		}
		current, present := container[entry.Key]
		if !present {
			continue
		}
		if jsonKey(current) != jsonKey(entry.Value) {
			report.Edited = append(report.Edited, joinPath(append(append([]string{}, entry.Path...), entry.Key)))
			continue
		}
		if entry.HadPrior {
			container[entry.Key] = entry.Prior
			report.Restored++
			continue
		}
		delete(container, entry.Key)
		report.Removed++
	}
	pruneEmpty(doc)
	return report
}

func joinPath(path []string) string {
	out := ""
	for i, segment := range path {
		if i > 0 {
			out += "."
		}
		out += segment
	}
	return out
}

// pruneEmpty drops containers guardrail emptied. A container the operator also
// uses is not empty, so it survives; this only removes the ones that exist
// solely because guardrail created them.
func pruneEmpty(doc map[string]any) {
	for key, value := range doc {
		switch v := value.(type) {
		case map[string]any:
			pruneEmpty(v)
			if len(v) == 0 {
				delete(doc, key)
			}
		case []any:
			if len(v) == 0 {
				delete(doc, key)
			}
		}
	}
}
