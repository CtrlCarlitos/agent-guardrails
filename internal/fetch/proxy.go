// Package fetch implements Guardrail's constrained, redirect-aware web proxy.
package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
	"github.com/bmatcuk/doublestar/v4"
)

const maxBody = 1 << 20
const fetchTimeout = 15 * time.Second

var errAsk = errors.New("unapproved web host")
var errInvalid = errors.New("invalid web URL")

func Fetch(ctx context.Context, raw string, pol *policy.Policy) (string, policy.Verdict, error) {
	host, err := hostFromURL(raw)
	if err != nil {
		return "", policy.Verdict{Decision: policy.Deny, RuleID: "fetch-invalid", Reason: "invalid or unsupported web URL"}, nil
	}
	if !allowedHost(host, pol) {
		return "", policy.Verdict{Decision: policy.Ask, RuleID: "fetch-host", Reason: unapprovedHostReason("web fetch to an unapproved host requires operator approval", host, pol)}, nil
	}
	var redirectHost string
	client := &http.Client{Timeout: fetchTimeout, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		host, err := hostFromURL(req.URL.String())
		if err != nil {
			return errInvalid
		}
		if !allowedHost(host, pol) {
			redirectHost = host
			return errAsk
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return "", policy.Verdict{Decision: policy.Deny, RuleID: "fetch-invalid", Reason: "invalid or unsupported web URL"}, err
	}
	resp, err := client.Do(req)
	if errors.Is(err, errAsk) {
		return "", policy.Verdict{Decision: policy.Ask, RuleID: "fetch-host", Reason: unapprovedHostReason("redirect destination requires operator approval", redirectHost, pol)}, nil
	}
	if errors.Is(err, errInvalid) {
		return "", policy.Verdict{Decision: policy.Deny, RuleID: "fetch-invalid", Reason: "invalid or unsupported redirect URL"}, nil
	}
	if err != nil {
		return "", policy.Verdict{Decision: policy.Deny, RuleID: "fetch-failed", Reason: "web fetch request failed"}, err
	}
	defer resp.Body.Close()
	media := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if media != "text/plain" && media != "text/html" && media != "text/markdown" && media != "application/json" {
		return "", policy.Verdict{Decision: policy.Deny, RuleID: "fetch-content-type", Reason: "unsupported content type: " + media}, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", policy.Verdict{Decision: policy.Deny, RuleID: "fetch-failed", Reason: "reading response body failed"}, err
	}
	if len(b) > maxBody {
		return "", policy.Verdict{Decision: policy.Deny, RuleID: "fetch-too-large", Reason: fmt.Sprintf("response exceeds %d byte limit", maxBody)}, nil
	}
	text := string(b)
	if media == "text/html" {
		text = normalizeHTML(text)
	}
	return text, policy.Verdict{Decision: policy.Allow}, nil
}

// unapprovedHostReason names the host and the exact grant that approves it
// (#125): "requires operator approval" alone left agents with no command to
// run, and they stopped fetching instead of asking.
func unapprovedHostReason(what, host string, pol *policy.Policy) string {
	if host == "" {
		return what
	}
	if pol != nil && hostMatches(host, pol.UntrustedWebHosts) {
		trustCmd := "guardrail operator trust"
		if pol.RepoRoot != "" {
			trustCmd += " " + pol.RepoRoot
		}
		return fmt.Sprintf("%s: %s (overlay already requests web_hosts for %s, awaiting operator trust: run `%s`), then retry this fetch", what, host, host, trustCmd)
	}
	return fmt.Sprintf("%s: %s. Request it with `%s` (the operator approves it with a passkey), then retry this fetch", what, host, policy.WebHostGrantCommand(host))
}

func allowed(raw string, pol *policy.Policy) bool {
	host, err := hostFromURL(raw)
	return err == nil && allowedHost(host, pol)
}

func hostFromURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", errInvalid
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" {
		return host, nil
	}
	if err := policy.ValidateWebHost(host); err != nil {
		return "", errInvalid
	}
	return host, nil
}

func allowedHost(host string, pol *policy.Policy) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" {
		return true
	}
	if pol == nil {
		return false
	}
	return hostMatches(host, pol.Slots.WebHosts)
}

func hostMatches(host string, patterns []string) bool {
	for _, allowed := range patterns {
		if host == allowed {
			return true
		}
		if ok, _ := doublestar.Match(allowed, host); ok {
			return true
		}
	}
	return false
}

func normalizeHTML(s string) string {
	var out strings.Builder
	inTag := false
	for _, r := range s {
		if r == '<' {
			inTag = true
			continue
		}
		if r == '>' {
			inTag = false
			out.WriteByte(' ')
			continue
		}
		if !inTag {
			out.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(out.String()), " ") + "\n"
}
