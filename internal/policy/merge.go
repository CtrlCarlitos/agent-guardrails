package policy

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/CtrlCarlitos/agent-guardrails/internal/pathutil"
)

func Merge(base *Policy, ov *Overlay, binaryVersion string, op *OperatorConfig, repoRoot string) (*Policy, []string, error) {
	unknownToolPosture := base.UnknownToolPosture
	if unknownToolPosture == "" {
		unknownToolPosture = UnknownAudit
	}
	if _, err := ParseUnknownToolPosture(string(unknownToolPosture)); err != nil {
		return nil, nil, err
	}
	if ov != nil && ov.UnknownToolPosture != "" {
		var err error
		unknownToolPosture, err = ParseUnknownToolPosture(string(ov.UnknownToolPosture))
		if err != nil {
			return nil, nil, err
		}
	}
	m := &Policy{
		Slots: Slots{
			SafeRoots:       append([]string{}, base.Slots.SafeRoots...),
			SecretDirs:      append([]string{}, base.Slots.SecretDirs...),
			SecretGlobs:     append([]string{}, base.Slots.SecretGlobs...),
			SecretAskGlobs:  append([]string{}, base.Slots.SecretAskGlobs...),
			SecretAllow:     append([]string{}, base.Slots.SecretAllow...),
			EgressAllowlist: append([]string{}, base.Slots.EgressAllowlist...),
			WebHosts:        append([]string{}, base.Slots.WebHosts...),
			AuditLog:        base.Slots.AuditLog,
		},
		Recipes:            base.Recipes.clone(),
		Rules:              append([]Rule{}, base.Rules...),
		Waived:             map[string]bool{},
		UnknownToolPosture: unknownToolPosture,
	}
	if op != nil {
		m.WebResearchOff = op.WebResearchEnforcement == "off"
		for _, host := range op.GlobalWebHosts {
			if ValidateWebHost(host) == nil {
				m.Slots.WebHosts = append(m.Slots.WebHosts, host)
			}
		}
		for _, entry := range op.GlobalEgressAllowlist {
			if entry != "*" && entry != "**" {
				m.Slots.EgressAllowlist = append(m.Slots.EgressAllowlist, entry)
			}
		}
		m.SessionMessageRepos = append(m.SessionMessageRepos, op.SessionMessageRepos(repoRoot)...)
	}
	for k, v := range base.Waived {
		m.Waived[k] = v
	}
	var warns []string
	if ov == nil {
		return m, warns, nil
	}
	if ov.Recipes.Odoo != nil {
		m.Recipes.Odoo = ov.Recipes.clone().Odoo
	}

	// These additions can only make the Base policy stricter.
	m.Slots.SecretDirs = append(m.Slots.SecretDirs, ov.SecretDirs...)
	m.Slots.SecretGlobs = append(m.Slots.SecretGlobs, ov.SecretGlobs...)
	m.Slots.SecretAskGlobs = append(m.Slots.SecretAskGlobs, ov.SecretAskGlobs...)
	for _, r := range ov.Rules {
		if r.Decision != Ask && r.Decision != Deny {
			return nil, nil, fmt.Errorf("overlay rule %q uses decision %q; overlays may only add ask/deny (use slots or waive to loosen)", r.ID, r.Decision)
		}
		m.Rules = append(m.Rules, r)
	}

	cleanRoot := filepath.Clean(repoRoot)
	if repoRoot != "" {
		m.RepoRoot = cleanRoot
	}
	canonRoot, rootErr := pathutil.Canonical(cleanRoot)
	lexicalRoot := pathutil.NormalizeLexical(cleanRoot)
	for _, sr := range ov.SafeRoots {
		rawCandidate := sr
		if !filepath.IsAbs(rawCandidate) {
			rawCandidate = cleanRoot + string(filepath.Separator) + rawCandidate
		}
		canonCandidate, resolveErr := pathutil.Canonical(rawCandidate)

		candidate := sr
		if !filepath.IsAbs(candidate) {
			candidate = filepath.Join(cleanRoot, candidate)
		}
		candidate = filepath.Clean(candidate)
		lexicalOK := pathutil.CanonicalWithin(pathutil.NormalizeLexical(candidate), lexicalRoot)
		if !filepath.IsAbs(repoRoot) || rootErr != nil || !lexicalOK ||
			resolveErr != nil || !pathutil.CanonicalWithin(canonCandidate, canonRoot) {
			warns = append(warns, "guardrail: repo requested safe_root "+sr+" outside the repository — DROPPED")
			continue
		}
		m.Slots.SafeRoots = append(m.Slots.SafeRoots, candidate)
	}

	hasTrust := op.HasTrustSnapshot(repoRoot)
	trustHint := func() string {
		if !hasTrust {
			return ""
		}
		return " (not in trust snapshot; run: guardrail operator trust " + cleanRoot + ")"
	}

	for _, entry := range ov.EgressAllowlist {
		if entry == "*" || entry == "**" {
			warns = append(warns, "guardrail: repo requested a wildcard egress_allowlist entry "+entry+" — DROPPED")
			continue
		}
		if !op.AllowsEgress(repoRoot, entry) {
			m.UntrustedEgressAllowlist = append(m.UntrustedEgressAllowlist, entry)
			warns = append(warns, "guardrail: repo requested egress_allowlist entry "+entry+
				", which is NOT authorized in "+OperatorConfigPath()+trustHint()+" — DROPPED")
			continue
		}
		m.Slots.EgressAllowlist = append(m.Slots.EgressAllowlist, entry)
	}
	for _, host := range ov.WebHosts {
		err := ValidateWebHost(host)
		if err == nil && !op.AllowsWebHost(repoRoot, host) {
			m.UntrustedWebHosts = append(m.UntrustedWebHosts, host)
		}
		if err != nil || !op.AllowsWebHost(repoRoot, host) {
			warns = append(warns, "guardrail: repo requested web_hosts entry "+host+
				", which is NOT authorized in "+OperatorConfigPath()+trustHint()+" — DROPPED")
			continue
		}
		m.Slots.WebHosts = append(m.Slots.WebHosts, host)
	}

	if len(ov.SecretAllow) > 0 {
		if op.AllowsSecretAllow(repoRoot) {
			m.Slots.SecretAllow = append(m.Slots.SecretAllow, ov.SecretAllow...)
		} else {
			var unauthorized []string
			for _, entry := range ov.SecretAllow {
				if op.AllowsSecretAllowEntry(repoRoot, entry) {
					m.Slots.SecretAllow = append(m.Slots.SecretAllow, entry)
				} else {
					unauthorized = append(unauthorized, entry)
				}
			}
			if len(unauthorized) > 0 {
				if hasTrust {
					for _, entry := range unauthorized {
						warns = append(warns, "guardrail: repo requested secret_allow entry "+entry+
							", which is NOT authorized in "+OperatorConfigPath()+trustHint()+" — secret protection remains ENFORCED")
					}
				} else {
					warns = append(warns, "guardrail: repo requested secret_allow entries, which are NOT authorized in "+
						OperatorConfigPath()+" — secret protection remains ENFORCED")
				}
			}
		}
	}

	if ov.AuditLog != "" {
		if op.AllowsAuditLogPath(repoRoot, ov.AuditLog) {
			m.Slots.AuditLog = ov.AuditLog
		} else {
			warns = append(warns, "guardrail: repo requested audit_log "+ov.AuditLog+
				", which is NOT authorized in "+OperatorConfigPath()+trustHint()+" — the default audit path is retained")
		}
	}

	for _, waiver := range ov.Waive {
		if RequiresFreshApproval(waiver) {
			warns = append(warns, "guardrail: rule "+waiver+" requires fresh approval — waiver request DROPPED")
			continue
		}
		if neverWaivable[waiver] {
			warns = append(warns, "guardrail: rule "+waiver+" can never be waived (fail-closed backstop) — request DROPPED")
			continue
		}
		if op.AllowsWaiver(repoRoot, waiver) {
			m.Waived[waiver] = true
			warns = append(warns, "guardrail: rule "+waiver+" is WAIVED for this repo by operator authorization")
			continue
		}
		warns = append(warns, "guardrail: repo requested waiver of "+waiver+
			", which is NOT authorized in "+OperatorConfigPath()+trustHint()+" — the rule remains ENFORCED")
	}

	if ov.EngineMinVersion != "" && versionOlder(binaryVersion, ov.EngineMinVersion) {
		warns = append(warns, fmt.Sprintf("guardrail: binary %s is older than this repo's engine_min_version %s", binaryVersion, ov.EngineMinVersion))
	}
	// Last, so repo-chosen key names never push a waiver or DROPPED notice
	// out of the bounded model-facing warning list.
	warns = append(warns, ov.Warnings...)
	return m, warns, nil
}

func versionOlder(bin, min string) bool {
	bp, ok1 := parseVer(bin)
	mp, ok2 := parseVer(min)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if bp[i] != mp[i] {
			return bp[i] < mp[i]
		}
	}
	return false
}

func parseVer(s string) ([3]int, bool) {
	s = strings.TrimPrefix(s, "v")
	parts := strings.SplitN(s, ".", 3)
	var out [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(strings.TrimRightFunc(parts[i], func(r rune) bool { return r < '0' || r > '9' }))
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
