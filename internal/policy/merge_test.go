package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/testenv"
)

func mergeNoOp(t *testing.T, base *Policy, ov *Overlay) (*Policy, []string) {
	t.Helper()
	m, warns, err := Merge(base, ov, "1.0.0", &OperatorConfig{Repos: map[string]RepoGrant{}}, operatorRepo("repo"))
	if err != nil {
		t.Fatal(err)
	}
	return m, warns
}

func TestMergePreservesBaseAndAppendsTightenings(t *testing.T) {
	repo := operatorRepo("repo")
	baseSafe := operatorRepo("base", "safe")
	basePublic := operatorRepo("base", "public")
	baseAudit := operatorRepo("base", "audit.jsonl")
	base := &Policy{
		Slots: Slots{
			SafeRoots:       []string{baseSafe},
			SecretGlobs:     []string{"**/.env"},
			SecretAskGlobs:  []string{"**/*.pem"},
			SecretAllow:     []string{basePublic},
			EgressAllowlist: []string{"base.example.com"},
			AuditLog:        baseAudit,
		},
		Rules:  []Rule{{ID: "base-rule", Decision: Deny}},
		Waived: map[string]bool{"base-waiver": true},
	}
	ov := &Overlay{
		SafeRoots:       []string{"tmp"},
		SecretGlobs:     []string{"*.p12"},
		SecretAskGlobs:  []string{"**/*.crt"},
		EgressAllowlist: []string{"api.example.com"},
		Rules:           []Rule{{ID: "overlay-ask", Decision: Ask}, {ID: "overlay-deny", Decision: Deny}},
	}

	op := &OperatorConfig{Repos: map[string]RepoGrant{
		repo: {EgressAllowlist: []string{"api.example.com"}},
	}}
	m, warns, err := Merge(base, ov, "1.0.0", op, repo)
	if err != nil {
		t.Fatal(err)
	}

	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	if !slices.Equal(m.Slots.SafeRoots, []string{baseSafe, filepath.Join(repo, "tmp")}) {
		t.Errorf("SafeRoots = %v", m.Slots.SafeRoots)
	}
	if !slices.Equal(m.Slots.SecretGlobs, []string{"**/.env", "*.p12"}) {
		t.Errorf("SecretGlobs = %v", m.Slots.SecretGlobs)
	}
	if !slices.Equal(m.Slots.SecretAskGlobs, []string{"**/*.pem", "**/*.crt"}) {
		t.Errorf("SecretAskGlobs = %v", m.Slots.SecretAskGlobs)
	}
	if !slices.Equal(m.Slots.SecretAllow, []string{basePublic}) {
		t.Errorf("SecretAllow = %v", m.Slots.SecretAllow)
	}
	if !slices.Equal(m.Slots.EgressAllowlist, []string{"base.example.com", "api.example.com"}) {
		t.Errorf("EgressAllowlist = %v", m.Slots.EgressAllowlist)
	}
	if m.Slots.AuditLog != baseAudit {
		t.Errorf("AuditLog = %q", m.Slots.AuditLog)
	}
	if !slices.Equal(m.Rules, []Rule{{ID: "base-rule", Decision: Deny}, {ID: "overlay-ask", Decision: Ask}, {ID: "overlay-deny", Decision: Deny}}) {
		t.Errorf("Rules = %v", m.Rules)
	}
	if !m.Waived["base-waiver"] {
		t.Error("base waiver was not preserved")
	}

	m.Slots.SafeRoots[0] = "changed"
	m.Slots.SecretGlobs[0] = "changed"
	m.Slots.SecretAskGlobs[0] = "changed"
	m.Slots.SecretAllow[0] = "changed"
	m.Slots.EgressAllowlist[0] = "changed"
	m.Rules[0].ID = "changed"
	m.Waived["base-waiver"] = false
	if base.Slots.SafeRoots[0] != baseSafe || base.Slots.SecretGlobs[0] != "**/.env" || base.Slots.SecretAskGlobs[0] != "**/*.pem" ||
		base.Slots.SecretAllow[0] != basePublic || base.Slots.EgressAllowlist[0] != "base.example.com" ||
		base.Rules[0].ID != "base-rule" || !base.Waived["base-waiver"] {
		t.Fatal("Merge mutated Base policy storage")
	}
}

func TestSecretDirsMergeIsAdditiveOnly(t *testing.T) {
	base := &Policy{Slots: Slots{SecretDirs: []string{"**/.ssh/**"}}}
	ov := &Overlay{SecretDirs: []string{"**/.vault/**"}}
	m, _ := mergeNoOp(t, base, ov)
	for _, want := range []string{"**/.ssh/**", "**/.vault/**"} {
		if !slices.Contains(m.Slots.SecretDirs, want) {
			t.Errorf("merged SecretDirs = %v, want to contain %q", m.Slots.SecretDirs, want)
		}
	}
}

func TestMergePartiallyAuthorizedWaivers(t *testing.T) {
	repo := operatorRepo("repo")
	op := &OperatorConfig{Repos: map[string]RepoGrant{
		repo: {Waive: []string{"P6.egress"}},
	}}
	base := &Policy{Waived: map[string]bool{}}
	ov := &Overlay{Waive: []string{"P6.egress", "P1.rm-rf"}}

	m, warns, err := Merge(base, ov, "1.0.0", op, repo)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Waived["P6.egress"] {
		t.Error("authorized waiver was not recorded")
	}
	if m.Waived["P1.rm-rf"] {
		t.Error("unauthorized waiver was recorded")
	}
	if len(warns) != 2 || !strings.Contains(warns[0], "P6.egress is WAIVED") ||
		!strings.Contains(warns[1], "waiver of P1.rm-rf") || !strings.Contains(warns[1], "NOT authorized") {
		t.Fatalf("waiver warnings = %v", warns)
	}
}

func TestMergeBackstopsAreDroppedEvenWhenGranted(t *testing.T) {
	ids := []string{"tokenize-failed", "panic-recovered", "P3.unresolved"}
	repo := operatorRepo("repo")
	op := &OperatorConfig{Repos: map[string]RepoGrant{repo: {Waive: ids}}}

	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{Waive: ids}, "1.0.0", op, repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if m.Waived[id] {
			t.Errorf("backstop %s was waived", id)
		}
	}
	if len(warns) != len(ids) {
		t.Fatalf("got %d warnings, want one per backstop: %v", len(warns), warns)
	}
	for i, id := range ids {
		if !strings.Contains(warns[i], id) || !strings.Contains(warns[i], "can never be waived") {
			t.Errorf("warning %d = %q", i, warns[i])
		}
	}
}

func TestMergeNilOrMissingOperatorConfigAuthorizesNothing(t *testing.T) {
	for _, tt := range []struct {
		name string
		op   *OperatorConfig
	}{
		{name: "nil", op: nil},
		{name: "missing file result", op: &OperatorConfig{Repos: map[string]RepoGrant{}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := &Policy{Slots: Slots{AuditLog: "/base/audit.jsonl"}, Waived: map[string]bool{}}
			ov := &Overlay{
				Waive:       []string{"P6.egress"},
				SecretAllow: []string{"public/**"},
				EgressAllowlist: []string{
					"api.example.com",
				},
				AuditLog: "/tmp/repo-audit.jsonl",
			}

			m, warns, err := Merge(base, ov, "1.0.0", tt.op, operatorRepo("repo"))
			if err != nil {
				t.Fatal(err)
			}
			if m.Waived["P6.egress"] || len(m.Slots.SecretAllow) != 0 || len(m.Slots.EgressAllowlist) != 0 || m.Slots.AuditLog != "/base/audit.jsonl" {
				t.Fatalf("unauthorized loosening took effect: %+v", m)
			}
			if len(warns) != 4 {
				t.Fatalf("warnings = %v, want one for each dropped request", warns)
			}
		})
	}
}

func TestMergeSecretAllowAndAuditLogRequireExactRepoGrant(t *testing.T) {
	repo := operatorRepo("repo")
	auditLog := filepath.Join(repo, "audit.jsonl")
	op := &OperatorConfig{Repos: map[string]RepoGrant{
		repo: {SecretAllow: true, AuditLog: true},
	}}
	base := &Policy{Slots: Slots{AuditLog: "/base/audit.jsonl"}, Waived: map[string]bool{}}
	ov := &Overlay{SecretAllow: []string{"public/**"}, AuditLog: auditLog}

	for _, repoRoot := range []string{filepath.Join(repo, "subrepo"), repo + "-other", "repo"} {
		m, warns, err := Merge(base, ov, "1.0.0", op, repoRoot)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Slots.SecretAllow) != 0 || m.Slots.AuditLog != "/base/audit.jsonl" || len(warns) != 2 {
			t.Errorf("repo %q crossed exact grant boundary: policy=%+v warnings=%v", repoRoot, m, warns)
		}
	}

	uncleanedRepo := repo + string(filepath.Separator) + "."
	m, warns, err := Merge(base, ov, "1.0.0", op, uncleanedRepo)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.SecretAllow, []string{"public/**"}) || m.Slots.AuditLog != auditLog {
		t.Fatalf("exact cleaned grant was not applied: %+v", m)
	}
	if len(warns) != 0 {
		t.Fatalf("authorized changes warned: %v", warns)
	}
}

func TestMergeSafeRootsMustResolveUnderAbsoluteRepoRoot(t *testing.T) {
	repo := operatorRepo("work", "project")
	assets := filepath.Join(repo, "assets")
	uncleanFuture := repo + string(filepath.Separator) + "cache" + string(filepath.Separator) + ".." + string(filepath.Separator) + "future"
	prefix := repo + "-prefix"
	external := operatorRepo("etc")
	ov := &Overlay{SafeRoots: []string{
		"tmp",
		".",
		"../project-sibling",
		"../other",
		assets,
		uncleanFuture,
		prefix,
		external,
	}}

	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, ov, "1.0.0", nil, repo)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.SafeRoots, []string{
		filepath.Join(repo, "tmp"),
		repo,
		assets,
		filepath.Join(repo, "future"),
	}) {
		t.Errorf("SafeRoots = %v", m.Slots.SafeRoots)
	}
	wantDropped := []string{"../project-sibling", "../other", prefix, external}
	if len(warns) != len(wantDropped) {
		t.Fatalf("warnings = %v, want one per external root", warns)
	}
	for i, root := range wantDropped {
		if !strings.Contains(warns[i], root) || !strings.Contains(warns[i], "DROPPED") {
			t.Errorf("warning %d = %q", i, warns[i])
		}
	}
}

func TestMergeSafeRootsHaveNoOperatorEscapeGrant(t *testing.T) {
	repo := operatorRepo("repo")
	external := operatorRepo("etc")
	op := &OperatorConfig{Repos: map[string]RepoGrant{
		repo: {Waive: []string{"P1.rm-rf"}, SecretAllow: true, AuditLog: true},
	}}

	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{SafeRoots: []string{external}}, "1.0.0", op, repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Slots.SafeRoots) != 0 || len(warns) != 1 {
		t.Fatalf("operator config authorized external safe root: policy=%+v warnings=%v", m, warns)
	}
}

func TestMergeSafeRootsRejectExistingSymlinkEscape(t *testing.T) {
	repoRoot := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(outside, "existing"), 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.RequireSymlink(t, outside, filepath.Join(repoRoot, "escape"))

	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{SafeRoots: []string{"escape/existing"}}, "1.0.0", nil, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Slots.SafeRoots) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "DROPPED") {
		t.Fatalf("symlink escape was accepted: policy=%+v warnings=%v", m, warns)
	}
}

func TestMergeSafeRootsRejectSymlinkDotDotEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is privileged on Windows")
	}
	repoRoot := t.TempDir()
	outside := t.TempDir()
	outsideSubdir := filepath.Join(outside, "subdir")
	if err := os.Mkdir(outsideSubdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSubdir, filepath.Join(repoRoot, "alias")); err != nil {
		t.Fatal(err)
	}
	separator := string(filepath.Separator)
	requested := "alias" + separator + ".." + separator + "future"

	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{SafeRoots: []string{requested}}, "1.0.0", nil, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Slots.SafeRoots) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "DROPPED") {
		t.Fatalf("symlink/.. escape was accepted: policy=%+v warnings=%v", m, warns)
	}
}

func TestMergeSafeRootsRejectExternalAliasResolvingIntoRepo(t *testing.T) {
	repoRoot := t.TempDir()
	externalDir := t.TempDir()
	externalAlias := filepath.Join(externalDir, "back-in")
	testenv.RequireSymlink(t, repoRoot, externalAlias)

	requested := filepath.Join(externalAlias, "tmp")
	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{SafeRoots: []string{requested}}, "1.0.0", nil, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Slots.SafeRoots) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "DROPPED") {
		t.Fatalf("external lexical root was accepted through an in-repo symlink target: policy=%+v warnings=%v", m, warns)
	}
}

func TestMergeSafeRootsKeepNonexistentChildUnderResolvedInRepoAncestor(t *testing.T) {
	repoRoot := t.TempDir()
	realDir := filepath.Join(repoRoot, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.RequireSymlink(t, realDir, filepath.Join(repoRoot, "alias"))

	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{SafeRoots: []string{"alias/future/nested"}}, "1.0.0", nil, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.SafeRoots, []string{filepath.Join(repoRoot, "alias", "future", "nested")}) || len(warns) != 0 {
		t.Fatalf("nonexistent in-repo descendant was dropped: policy=%+v warnings=%v", m, warns)
	}
}

func TestMergeSafeRootsFailClosedWithoutAbsoluteRepoRoot(t *testing.T) {
	for _, repoRoot := range []string{"", "relative/repo"} {
		m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{SafeRoots: []string{"tmp", "/etc"}}, "1.0.0", nil, repoRoot)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Slots.SafeRoots) != 0 || len(warns) != 2 {
			t.Errorf("repo root %q did not fail closed: policy=%+v warnings=%v", repoRoot, m, warns)
		}
	}
}

func TestMergeSafeRootsDropUnresolvableRoot(t *testing.T) {
	repoRoot := t.TempDir()
	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{SafeRoots: []string{"bad\x00root"}}, "1.0.0", nil, repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Slots.SafeRoots) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "DROPPED") {
		t.Fatalf("unresolvable safe root was accepted: policy=%+v warnings=%v", m, warns)
	}
}

func TestMergeEgressRequiresExactGrantAndRejectsTotalWildcards(t *testing.T) {
	// Host-absolute: grant matching requires filepath.IsAbs, and "/repo" is
	// absolute only on POSIX, so on Windows this asserted nothing.
	repo := operatorRepo("repo")
	op := &OperatorConfig{Repos: map[string]RepoGrant{
		repo: {EgressAllowlist: []string{"*", "**", "*.example.com", "api.github.com"}},
	}}
	m, warns, err := Merge(&Policy{Waived: map[string]bool{}}, &Overlay{
		EgressAllowlist: []string{"*", "**", "*.example.com", "api.github.com"},
	}, "1.0.0", op, repo)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(m.Slots.EgressAllowlist, []string{"*.example.com", "api.github.com"}) {
		t.Errorf("EgressAllowlist = %v", m.Slots.EgressAllowlist)
	}
	if len(warns) != 2 || !strings.Contains(warns[0], "entry *") || !strings.Contains(warns[1], "entry **") {
		t.Fatalf("wildcard warnings = %v", warns)
	}
}

func TestMergeEgressGrantDoesNotTransferAcrossEntryOrRepo(t *testing.T) {
	configHome := t.TempDir()
	testenv.SetConfig(t, configHome)
	configPath := filepath.Join(configHome, "guardrail", "waivers.toml")
	repo := operatorRepo("repo")
	op := &OperatorConfig{Repos: map[string]RepoGrant{
		repo: {EgressAllowlist: []string{"api.example.com"}},
	}}
	base := &Policy{Slots: Slots{EgressAllowlist: []string{"base.example.com"}}, Waived: map[string]bool{}}
	ov := &Overlay{EgressAllowlist: []string{"API.example.com", "other.example.com", "api.example.com"}}

	for _, repoRoot := range []string{operatorRepo("repo", "subrepo"), operatorRepo("repo-other")} {
		m, warns, err := Merge(base, ov, "1.0.0", op, repoRoot)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(m.Slots.EgressAllowlist, []string{"base.example.com"}) {
			t.Errorf("repo %q crossed exact grant boundary: %v", repoRoot, m.Slots.EgressAllowlist)
		}
		if len(warns) != 3 {
			t.Errorf("repo %q warnings = %v, want one per rejected entry", repoRoot, warns)
		}
	}

	m, warns, err := Merge(base, ov, "1.0.0", op, filepath.Join(repo, "."))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.EgressAllowlist, []string{"base.example.com", "api.example.com"}) {
		t.Fatalf("exact grant merge = %v", m.Slots.EgressAllowlist)
	}
	want := []string{
		"guardrail: repo requested egress_allowlist entry API.example.com, which is NOT authorized in " + configPath + " — DROPPED",
		"guardrail: repo requested egress_allowlist entry other.example.com, which is NOT authorized in " + configPath + " — DROPPED",
	}
	if !slices.Equal(warns, want) {
		t.Fatalf("warnings = %#v, want %#v", warns, want)
	}
}

func TestMergeWebHostsRequiresExactRepositoryGrant(t *testing.T) {
	repo := operatorRepo("repo")
	base := &Policy{Slots: Slots{WebHosts: []string{"base.example.com"}}, Waived: map[string]bool{}}
	ov := &Overlay{WebHosts: []string{"repo.example.com", "*.example.com"}}
	op := &OperatorConfig{Repos: map[string]RepoGrant{
		repo: {WebHosts: []string{"repo.example.com"}},
	}}

	m, warns, err := Merge(base, ov, "1.0.0", op, repo)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.WebHosts, []string{"base.example.com", "repo.example.com"}) {
		t.Fatalf("WebHosts = %v", m.Slots.WebHosts)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "*.example.com") {
		t.Fatalf("warnings = %v", warns)
	}
}

func TestMergeIncludesOperatorGlobalWebHosts(t *testing.T) {
	base := &Policy{Slots: Slots{WebHosts: []string{"base.example.com"}}, Waived: map[string]bool{}}
	op := &OperatorConfig{GlobalWebHosts: []string{"pkg.go.dev"}}

	m, warns, err := Merge(base, nil, "1.0.0", op, operatorRepo("repo"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.WebHosts, []string{"base.example.com", "pkg.go.dev"}) || len(warns) != 0 {
		t.Fatalf("merged web hosts = %v, warnings = %v", m.Slots.WebHosts, warns)
	}
}

func TestMergeIncludesOperatorGlobalEgressAllowlist(t *testing.T) {
	base := &Policy{Slots: Slots{EgressAllowlist: []string{"base.example.com"}}, Waived: map[string]bool{}}
	op := &OperatorConfig{GlobalEgressAllowlist: []string{"github.com"}}

	m, warns, err := Merge(base, nil, "1.0.0", op, operatorRepo("repo"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.EgressAllowlist, []string{"base.example.com", "github.com"}) || len(warns) != 0 {
		t.Fatalf("merged egress allowlist = %v, warnings = %v", m.Slots.EgressAllowlist, warns)
	}
}

func TestMergeEgressCannotBeAuthorizedByOtherGrants(t *testing.T) {
	configHome := t.TempDir()
	testenv.SetConfig(t, configHome)
	repo := operatorRepo("repo")
	op := &OperatorConfig{Repos: map[string]RepoGrant{
		repo: {Waive: []string{"P6.egress"}, SecretAllow: true, AuditLog: true},
	}}
	base := &Policy{Slots: Slots{EgressAllowlist: []string{"base.example.com"}}, Waived: map[string]bool{}}
	ov := &Overlay{EgressAllowlist: []string{"api.example.com"}}

	m, warns, err := Merge(base, ov, "1.0.0", op, repo)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.EgressAllowlist, []string{"base.example.com"}) {
		t.Fatalf("unrelated operator grants authorized egress: %v", m.Slots.EgressAllowlist)
	}
	want := "guardrail: repo requested egress_allowlist entry api.example.com, which is NOT authorized in " +
		filepath.Join(configHome, "guardrail", "waivers.toml") + " — DROPPED"
	if !slices.Equal(warns, []string{want}) {
		t.Fatalf("warnings = %#v, want %#v", warns, []string{want})
	}
}

func TestMergeDroppedRequestWarningsAreStable(t *testing.T) {
	configHome := t.TempDir()
	testenv.SetConfig(t, configHome)
	configPath := filepath.Join(configHome, "guardrail", "waivers.toml")
	baseAudit := operatorRepo("base", "audit.jsonl")
	auditLog := operatorRepo("tmp", "audit.jsonl")
	externalOne := operatorRepo("outside", "one")
	externalTwo := operatorRepo("outside", "two")
	base := &Policy{Slots: Slots{AuditLog: baseAudit}, Waived: map[string]bool{}}
	ov := &Overlay{
		SafeRoots:        []string{externalOne, externalTwo},
		SecretAllow:      []string{"one", "two"},
		EgressAllowlist:  []string{"*", "**", "api.example.com"},
		AuditLog:         auditLog,
		Waive:            []string{"P6.egress", "tokenize-failed"},
		EngineMinVersion: "2.0.0",
	}
	want := []string{
		"guardrail: repo requested safe_root " + externalOne + " outside the repository — DROPPED",
		"guardrail: repo requested safe_root " + externalTwo + " outside the repository — DROPPED",
		"guardrail: repo requested a wildcard egress_allowlist entry * — DROPPED",
		"guardrail: repo requested a wildcard egress_allowlist entry ** — DROPPED",
		"guardrail: repo requested egress_allowlist entry api.example.com, which is NOT authorized in " + configPath + " — DROPPED",
		"guardrail: repo requested secret_allow entries, which are NOT authorized in " + configPath + " — secret protection remains ENFORCED",
		"guardrail: repo requested audit_log " + auditLog + ", which is NOT authorized in " + configPath + " — the default audit path is retained",
		"guardrail: repo requested waiver of P6.egress, which is NOT authorized in " + configPath + " — the rule remains ENFORCED",
		"guardrail: rule tokenize-failed can never be waived (fail-closed backstop) — request DROPPED",
		"guardrail: binary 1.0.0 is older than this repo's engine_min_version 2.0.0",
	}

	for range 20 {
		_, warns := mergeNoOp(t, base, ov)
		if !slices.Equal(warns, want) {
			t.Fatalf("warnings = %#v, want %#v", warns, want)
		}
	}
}

func TestMergeNilOverlayCopiesBaseWithoutWarnings(t *testing.T) {
	base := &Policy{
		Slots: Slots{SafeRoots: []string{"/base"}},
		Recipes: RecipeConfig{Odoo: &OdooRecipeConfig{
			Module: "base", TestDatabase: "base_test", RelaxNG: "schema/base.rng",
		}},
		Waived: map[string]bool{"P6.egress": true},
	}
	m, warns, err := Merge(base, nil, "1.0.0", nil, operatorRepo("repo"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.Slots.SafeRoots, base.Slots.SafeRoots) || !m.Waived["P6.egress"] ||
		m.Recipes.Odoo == nil || m.Recipes.Odoo.Module != "base" || len(warns) != 0 {
		t.Fatalf("nil overlay merge = %+v, warnings=%v", m, warns)
	}
	m.Recipes.Odoo.Module = "changed"
	if base.Recipes.Odoo.Module != "base" {
		t.Fatal("Merge aliased Base recipe configuration")
	}
}

func TestMergeOverlayOdooRecipeConfiguration(t *testing.T) {
	base := &Policy{Waived: map[string]bool{}}
	configured := &OdooRecipeConfig{Module: "sale", TestDatabase: "test_sale", RelaxNG: "schema/import_xml.rng"}
	merged, warns, err := Merge(base, &Overlay{Recipes: RecipeConfig{Odoo: configured}}, "1.0.0", nil, operatorRepo("repo"))
	if err != nil || len(warns) != 0 {
		t.Fatalf("Merge error=%v warnings=%v", err, warns)
	}
	if merged.Recipes.Odoo == nil || !reflect.DeepEqual(merged.Recipes.Odoo, configured) {
		t.Fatalf("merged Odoo recipe = %+v, want %+v", merged.Recipes.Odoo, configured)
	}
	merged.Recipes.Odoo.Module = "changed"
	if configured.Module != "sale" {
		t.Fatal("Merge aliased Overlay recipe configuration")
	}
}

func TestMergeRejectsAllowRule(t *testing.T) {
	base := &Policy{Waived: map[string]bool{}}
	ov := &Overlay{Rules: []Rule{{ID: "x", Decision: Allow, Pattern: "curl *"}}}
	if _, _, err := Merge(base, ov, "1.0.0", nil, operatorRepo("repo")); err == nil {
		t.Fatal("want error for an overlay allow rule")
	}
}

func TestMergeRejectsInvalidOverlayDecision(t *testing.T) {
	for _, d := range []Decision{"Deny", "block", "deny ", ""} {
		base := &Policy{Waived: map[string]bool{}}
		ov := &Overlay{Rules: []Rule{{ID: "x", Decision: d, Pattern: "curl *"}}}
		if _, _, err := Merge(base, ov, "1.0.0", nil, operatorRepo("repo")); err == nil {
			t.Errorf("decision %q: want error, got nil", d)
		}
	}
}

func TestVersionOlder(t *testing.T) {
	if !versionOlder("1.0.0", "1.2.0") {
		t.Error("1.0.0 < 1.2.0")
	}
	if versionOlder("2.0.0", "1.9.9") {
		t.Error("2.0.0 !< 1.9.9")
	}
	if versionOlder("dev", "1.0.0") {
		t.Error("non-numeric never warns")
	}
}

func TestWindowsMergeSafeRootsAcceptsCaseVariantInsideRepo(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows case-variant safe_roots containment")
	}
	repo := filepath.Join(t.TempDir(), "MixedCaseRepo")
	sub := filepath.Join(repo, "build")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	caseVariantSub := strings.ToLower(filepath.ToSlash(sub))
	base := &Policy{Waived: map[string]bool{}}
	ov := &Overlay{SafeRoots: []string{caseVariantSub}}
	merged, warns, err := Merge(base, ov, "1.0.0", nil, repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Fatalf("safe_root %q inside repo %q was dropped: %v", caseVariantSub, repo, warns)
	}
	if len(merged.Slots.SafeRoots) != 1 {
		t.Fatalf("SafeRoots = %v, want 1 entry", merged.Slots.SafeRoots)
	}
}
