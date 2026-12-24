package engine

import (
	"os"
	"path/filepath"
	"strings"
)

// sameRepository reports whether an absolute target path belongs to a git
// worktree of the same repository as repoRoot: both resolve, through git's
// own bookkeeping (.git directory, linked-worktree pointer, commondir), to
// the same common git directory. The one-branch-per-PR worktree discipline
// writes through such siblings — the same repository under the same policy,
// not out-of-repo targets.
//
// Forgery fails closed: a hand-written .git pointer without git's worktree
// bookkeeping (commondir and HEAD inside the pointed git directory) does
// not resolve, and the target stays out-of-repo.
func sameRepository(target, repoRoot string) bool {
	if target == "" || repoRoot == "" {
		return false
	}
	targetCommon, ok := gitCommonDirectory(nil, filepath.Dir(target), nil, true)
	if !ok {
		return false
	}
	rootCommon, ok := gitCommonDirectory(nil, repoRoot, nil, true)
	if !ok {
		return false
	}
	if targetCommon == rootCommon {
		return true
	}
	targetInfo, targetErr := os.Stat(targetCommon)
	rootInfo, rootErr := os.Stat(rootCommon)
	return targetErr == nil && rootErr == nil && os.SameFile(targetInfo, rootInfo)
}

// containsGitWorktree reports whether candidate resolves to a directory that
// has a .git entry (repo root or linked worktree) or directly contains one.
func containsGitWorktree(candidate pathCandidate, repoRoot string) bool {
	if candidate.cwdUnknown && !filepath.IsAbs(candidate.path) {
		return false
	}
	candidatePath, mapped := hostPathForCandidate(candidate, repoRoot)
	if !mapped {
		return false
	}
	cwd := candidate.cwd
	if cwd == "" && !filepath.IsAbs(candidatePath) {
		return false
	}
	target, err := filepath.Abs(resolvePath(candidatePath, cwd))
	if err != nil {
		return false
	}
	if isProtectedGitDir(target, repoRoot) {
		return true
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if isProtectedGitDir(filepath.Join(target, entry.Name()), repoRoot) {
			return true
		}
	}
	return false
}

// isProtectedGitDir reports whether dir has a .git entry that should be gated
// by P2.git-worktree-remove. Standalone `git init` scratch repositories under
// system temp roots (a real .git directory, no commondir, no [remote ...] in
// .git/config, and not belonging to repoRoot) are exempt (#750).
func isProtectedGitDir(dir, repoRoot string) bool {
	gitPath := filepath.Join(dir, ".git")
	info, err := os.Lstat(gitPath)
	if err != nil {
		return false
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if _, err := os.Lstat(filepath.Join(gitPath, "commondir")); err == nil {
		return true
	}
	if sameRepository(gitPath, repoRoot) {
		return true
	}
	if !withinSafe(dir, "", systemTempRoots()) {
		return true
	}
	cfg, err := os.ReadFile(filepath.Join(gitPath, "config"))
	if err != nil {
		return true
	}
	for _, line := range strings.Split(string(cfg), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "[remote ") || strings.EqualFold(trimmed, "[remote]") {
			return true
		}
	}
	return false
}
