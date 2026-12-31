# OpenCode fresh approval for scheduled jobs and forced worktree removal — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An OpenCode ask for a forced `opencode_worktree_remove`, or for an `automation_create` that is not a plain prompt to a session, is never answered by an exact retry; the host dialog still approves it, and the model is told what to do instead.

**Architecture:** The plane contract marks the two tools and resolves the mark against the call's arguments. The adapter puts it on the `ToolCall`, `Evaluate` copies it to an ask's `Verdict`, and the retry inference and the guidance honor it as they honor `RequiresFreshApproval`. The rule ID stays `capability-external`.

**Tech Stack:** Go 1.26, `encoding/json`, the repo's table-driven tests.

**Spec:** `docs/superpowers/specs/2026-12-31-opencode-fresh-approval-design.md`

## Global Constraints

- Work in `.worktrees/777-fresh-approval` on `fix/777-fresh-approval`, branched off main `8d4dcca`. Never stack on another PR's branch.
- Conventional commits, one PR for #777, no attribution trailers.
- `gofmt -l .` empty, `go vet ./...` clean, `go test ./... -count=1` green on Windows before every push.
- The rule ID of a marked ask stays `capability-external`.
- The mark is never model-supplied: it comes from the contract, the arguments only narrow it, and anything that cannot be read leaves the call marked.
- Never make a test green by changing its expectation.
- A Windows-only test must be named `TestWindows…`.

## Review Focus

Inputs the spec implies that a happy-path test would miss. Each is pinned by the task that owns the code.

1. `force` spelled as a string or a number: unreadable, so the call is marked (Task 1).
2. An action or trigger type this release does not know, because upstream added one: marked (Task 1).
3. An unmarked tool whose arguments happen to carry `force: true` or a shell action: not marked (Task 1).
4. The host's own dialog answered for a marked call: still allowed (Task 2).
5. Night mode, a waiver or a grant on a marked ask: still an ask; `capability-external` was never relaxable, and the mark changes nothing there (Task 2 pins night mode).

---

### Task 1: Contract — the mark and the resolver

**Files:**
- Modify: `internal/planecontract/claude.go` (`ToolSpec`)
- Modify: `internal/planecontract/opencode.go` (two entries, `FreshApprovalCall`)
- Test: `internal/planecontract/opencode_fresh_approval_test.go` (Create)

**Interfaces:**
- Produces: `ToolSpec.FreshApproval bool`
- Produces: `func FreshApprovalCall(spec ToolSpec, arguments json.RawMessage) bool`

- [ ] **Step 1: Write the failing test** in `internal/planecontract/opencode_fresh_approval_test.go`

```go
func TestOpenCodeToolsMarkedForAFreshApproval(t *testing.T) {
	for _, tool := range []string{"opencode_worktree_remove", "automation_create"} {
		if spec, ok := OpencodeTool(tool); !ok || !spec.FreshApproval {
			t.Errorf("%s = %+v, %v; want FreshApproval", tool, spec, ok)
		}
	}
	for _, tool := range []string{"opencode_worktree_create", "opencode_session_move", "automation_list", "automation_delete", "opencode_read_mcp_resource"} {
		if spec, ok := OpencodeTool(tool); !ok || spec.FreshApproval {
			t.Errorf("%s = %+v, %v; want no FreshApproval", tool, spec, ok)
		}
	}
}

func TestFreshApprovalCallForAWorktreeRemoval(t *testing.T) {
	spec, _ := OpencodeTool("opencode_worktree_remove")
	for _, tc := range []struct {
		args string
		want bool
	}{
		{`{"directory":"/w","force":true}`, true},
		{`{"directory":"/w","force":false}`, false},
		{`{"directory":"/w"}`, false},
		{`{}`, false},
		{`{"directory":"/w","force":"true"}`, true},
		{`not json`, true},
	} {
		if got := FreshApprovalCall(spec, json.RawMessage(tc.args)); got != tc.want {
			t.Errorf("FreshApprovalCall(%s) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestFreshApprovalCallForAnAutomation(t *testing.T) {
	spec, _ := OpencodeTool("automation_create")
	prompt := `"action":{"type":"prompt","prompt":"check the build"}`
	for _, tc := range []struct {
		name, args string
		want       bool
	}{
		{"prompt on every", `{"name":"n","trigger":{"type":"every","every":"1h"},` + prompt, false},
		{"prompt at a time", `{"name":"n","trigger":{"type":"at","at":"in 20 minutes"},` + prompt, false},
		{"prompt on cron", `{"name":"n","trigger":{"type":"cron","cron":"0 9 * * 1-5"},` + prompt, false},
		{"shell action", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"shell","command":"make"}}`, true},
		{"code action", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"code","code":"x"}}`, true},
		{"prompt on an event", `{"name":"n","trigger":{"type":"event","server":"s","event":"e"},` + prompt, true},
		{"no action", `{"name":"n","trigger":{"type":"every","every":"1h"}}`, true},
		{"unknown action type", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"agent"}}`, true},
		{"no trigger", `{"name":"n",` + prompt, true},
		{"unknown trigger type", `{"name":"n","trigger":{"type":"webhook"},` + prompt, true},
		{"unreadable", `not json`, true},
	} {
		if got := FreshApprovalCall(spec, json.RawMessage(tc.args)); got != tc.want {
			t.Errorf("%s: FreshApprovalCall = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFreshApprovalCallIgnoresUnmarkedTools(t *testing.T) {
	for _, tool := range []string{"opencode_worktree_create", "opencode_session_move", "bash"} {
		spec, _ := OpencodeTool(tool)
		if FreshApprovalCall(spec, json.RawMessage(`{"force":true,"action":{"type":"shell"}}`)) {
			t.Errorf("%s is not marked; its arguments must not mark it", tool)
		}
	}
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `go test ./internal/planecontract -run 'FreshApproval' -count=1`
Expected: FAIL to build: `spec.FreshApproval undefined`, `FreshApprovalCall undefined`.

- [ ] **Step 3: Add the field, mark the two entries, and write the resolver**

`ToolSpec` gains `FreshApproval bool`. The entries `opencode_worktree_remove` and `automation_create` in `opencodeTools` set it. In `internal/planecontract/opencode.go`:

```go
func FreshApprovalCall(spec ToolSpec, arguments json.RawMessage) bool
```

An unmarked tool returns false. Unparseable arguments return true. For `opencode_worktree_remove`, the mark is `force` being a JSON `true`. For `automation_create`, the call is unmarked only when `action.type` is `"prompt"` and `trigger.type` is one of `"at"`, `"every"`, `"cron"`; a missing action or trigger, or any other type, is marked. Any other marked tool is marked.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./internal/planecontract -count=1`
Expected: PASS, including `TestOpenCodeAndAntigravityInventoriesClassifyCapabilityBoundary` with the table still at 31 entries.

- [ ] **Step 5: Commit**

```bash
git add internal/planecontract/claude.go internal/planecontract/opencode.go internal/planecontract/opencode_fresh_approval_test.go
git commit -m "feat(planecontract): mark forced worktree removal and unattended automations for a fresh approval (#777)"
```

---

### Task 2: Engine — the mark on the call and the verdict; the inference skips it

**Files:**
- Modify: `internal/engine/toolcall.go` (`ToolCall`)
- Modify: `internal/policy/policy.go` (`Verdict`)
- Modify: `internal/engine/evaluate.go` (`Evaluate`)
- Modify: `internal/engine/opencode_approval.go` (`ApplyOpenCodeApproval`)
- Test: `internal/engine/opencode_fresh_approval_test.go` (Create)

**Interfaces:**
- Produces: `ToolCall.FreshApproval bool`
- Produces: `Verdict.FreshApproval bool`, tagged `json:"-"`
- Produces: `Evaluate` sets `Verdict.FreshApproval` on an ask whose call is marked
- Produces: `ApplyOpenCodeApproval` leaves a marked ask an ask and records no pending approval for it

- [ ] **Step 1: Write the failing test** in `internal/engine/opencode_fresh_approval_test.go`

```go
func TestEvaluateMarksAFreshApprovalAsk(t *testing.T) {
	call := ToolCall{Plane: "opencode", Tool: "opencode_worktree_remove", NativeTool: "opencode_worktree_remove", Capability: policy.CapabilityExternal, CWD: "/repo", RepoRoot: "/repo"}
	call.FreshApproval = true
	if v := Evaluate(call, &policy.Policy{}); v.Decision != policy.Ask || v.RuleID != "capability-external" || !v.FreshApproval {
		t.Fatalf("marked call: %+v; want ask/capability-external with FreshApproval", v)
	}
	call.FreshApproval = false
	if v := Evaluate(call, &policy.Policy{}); v.FreshApproval {
		t.Fatalf("unmarked call carries the mark: %+v", v)
	}
	call.FreshApproval = true
	call.Capability, call.Tool, call.NativeTool = policy.CapabilityDeny, "execute", "execute"
	if v := Evaluate(call, &policy.Policy{}); v.Decision != policy.Deny || v.FreshApproval {
		t.Fatalf("a deny is never marked: %+v", v)
	}
}

func TestAMarkedAskIsNotAnsweredByARetry(t *testing.T) {
	ask := policy.Verdict{Decision: policy.Ask, RuleID: "capability-external", Reason: "reaches outside the session", FreshApproval: true}
	now := time.Now()
	st := &session.State{}
	for _, stage := range []string{"first call", "exact retry", "second retry"} {
		if got := ApplyOpenCodeApproval(ask, "key", st, now); got != ask {
			t.Errorf("%s: %+v; want the ask unchanged", stage, got)
		}
	}
	if len(st.PendingApprovals) != 0 {
		t.Errorf("a marked ask must record nothing a retry could cash in: %+v", st.PendingApprovals)
	}
	if got := ApplyNightMode(ask, true); got != ask {
		t.Errorf("night mode relaxed a marked ask: %+v", got)
	}
	got := ApplyOpenCodeHostApproval(ask, "key", st, now)
	if got.Decision != policy.Allow || got.RuleID != "ask-approved-by-host" || got.OriginRuleID != "capability-external" {
		t.Errorf("the host dialog still approves a marked ask: %+v", got)
	}
}

func TestAnUnmarkedExternalAskIsStillAnsweredByARetry(t *testing.T) {
	ask := policy.Verdict{Decision: policy.Ask, RuleID: "capability-external", Reason: "reaches outside the session"}
	now := time.Now()
	st := &session.State{}
	if got := ApplyOpenCodeApproval(ask, "key", st, now); got != ask {
		t.Fatalf("first call: %+v; want the ask", got)
	}
	if got := ApplyOpenCodeApproval(ask, "key", st, now); got.Decision != policy.Allow || got.RuleID != "ask-approved-by-retry" {
		t.Fatalf("retry: %+v; want allow/ask-approved-by-retry", got)
	}
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `go test ./internal/engine -run 'FreshApprovalAsk|MarkedAsk|UnmarkedExternalAsk' -count=1`
Expected: FAIL to build: `FreshApproval undefined`.

- [ ] **Step 3: Add the two fields and the two checks**

`ToolCall.FreshApproval` is adapter-resolved from the plane contract and never model-supplied. `Verdict.FreshApproval` is set in `Evaluate` only when the verdict is an ask and the call is marked; it is not serialized. In `ApplyOpenCodeApproval`, the ask branch returns the verdict unchanged when `v.FreshApproval` is true, exactly as it does for `policy.RequiresFreshApproval(v.RuleID)`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./internal/engine ./internal/policy -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/engine/toolcall.go internal/policy/policy.go internal/engine/evaluate.go internal/engine/opencode_approval.go internal/engine/opencode_fresh_approval_test.go
git commit -m "feat(engine): a marked ask is never answered by an exact retry (#777)"
```

---

### Task 3: Adapter — the mark from the contract, and the guidance

**Files:**
- Modify: `internal/adapter/opencode.go` (`ParseOpencode`)
- Modify: `internal/adapter/guidance.go` (`Guidance`, `askApprovalPath`)
- Test: `internal/adapter/opencode_fresh_approval_test.go` (Create)

**Interfaces:**
- Consumes: `planecontract.FreshApprovalCall(spec ToolSpec, arguments json.RawMessage) bool` (Task 1)
- Consumes: `ToolCall.FreshApproval`, `Verdict.FreshApproval` (Task 2)
- Produces: `ParseOpencode` sets `ToolCall.FreshApproval` from the contract and the envelope's `arguments`
- Produces: a marked ask's guidance and `NextStep` are the tool-call fresh-approval sentence; an unmarked External ask keeps the retry instruction

- [ ] **Step 1: Write the failing test** in `internal/adapter/opencode_fresh_approval_test.go`

```go
func TestParseOpencodeMarksCallsThatNeedAFreshApproval(t *testing.T) {
	envelope := func(tool, args string) string {
		return `{"session_id":"s1","event":"pre","tool":"` + tool + `","cwd":"/repo","arguments":` + args + `}`
	}
	for _, tc := range []struct{ tool, args string; want bool }{
		{"opencode_worktree_remove", `{"directory":"/w","force":true}`, true},
		{"opencode_worktree_remove", `{"directory":"/w"}`, false},
		{"automation_create", `{"name":"n","trigger":{"type":"every","every":"1h"},"action":{"type":"shell","command":"make"}}`, true},
		{"automation_create", `{"name":"n","trigger":{"type":"at","at":"in 20 minutes"},"action":{"type":"prompt","prompt":"check"}}`, false},
		{"opencode_worktree_create", `{"name":"x","force":true}`, false},
	} {
		call, err := ParseOpencode(strings.NewReader(envelope(tc.tool, tc.args)))
		if err != nil {
			t.Fatal(err)
		}
		if call.FreshApproval != tc.want {
			t.Errorf("%s %s: FreshApproval = %v, want %v", tc.tool, tc.args, call.FreshApproval, tc.want)
		}
		v := engine.Evaluate(call, &policy.Policy{})
		if v.Decision != policy.Ask || v.RuleID != "capability-external" || v.FreshApproval != tc.want {
			t.Errorf("%s %s: verdict %+v; want ask/capability-external, FreshApproval %v", tc.tool, tc.args, v, tc.want)
		}
	}
}

func TestFreshApprovalToolCallGuidanceOffersNoRetry(t *testing.T) {
	v := policy.Verdict{Decision: policy.Ask, RuleID: "capability-external", Reason: "reaches outside the session", FreshApproval: true}
	action := `opencode_worktree_remove {"directory":"/w","force":true}`
	got := Guidance(v, action)
	for _, want := range []string{action, "host permission prompt", "do it themselves"} {
		if !strings.Contains(got, want) {
			t.Errorf("guidance lacks %q: %s", want, got)
		}
	}
	for _, obsolete := range []string{"retry this exact tool call", "conversational", "single-use grant"} {
		if strings.Contains(got, obsolete) {
			t.Errorf("guidance offers %q: %s", obsolete, got)
		}
	}
	if next := NextStep(v); !strings.Contains(next, "do it themselves") || strings.Contains(next, "retry this exact tool call") {
		t.Errorf("NextStep = %q; want the operator handoff and no retry", next)
	}
	v.FreshApproval = false
	if got := Guidance(v, action); !strings.Contains(got, "retry this exact tool call within 10 minutes") {
		t.Errorf("an unmarked External ask keeps the retry instruction: %s", got)
	}
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `go test ./internal/adapter -run 'FreshApproval' -count=1`
Expected: FAIL: `FreshApproval = false, want true` for the forced removal and the shell automation; the guidance contains "retry this exact tool call".

- [ ] **Step 3: Set the mark in `ParseOpencode`; add the tool-call path to the guidance**

`ParseOpencode` sets `FreshApproval: planecontract.FreshApprovalCall(spec, p.Arguments)` on the `ToolCall`. In `guidance.go`, `Guidance` uses the fresh-approval sentence when `v.FreshApproval || policy.RequiresFreshApproval(v.RuleID)`, and `askApprovalPath` returns a tool-call sentence when `v.FreshApproval`: approve in the host permission prompt; if no prompt appears, the operator does it themselves; do not retry on your own, a retry is not an approval.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `go test ./internal/adapter -count=1`
Expected: PASS, including `TestFreshApprovalGuidanceUsesHostPromptOrOperatorTerminal` and `TestNeverGrantableAsksAreNotOfferedAGrant`.

- [ ] **Step 5: Commit**

```bash
git add internal/adapter/opencode.go internal/adapter/guidance.go internal/adapter/opencode_fresh_approval_test.go
git commit -m "feat(adapter): carry the contract's fresh-approval mark and guide the model accordingly (#777)"
```

---

### Task 4: Docs and the full gate

**Files:**
- Modify: `CHANGELOG.md`
- Modify: `docs/adr/0015-opencode-host-owned-approval-evidence.md`
- Modify: `docs/adr/0042-opencode-code-mode-off-at-the-host.md`

**Interfaces:**
- Consumes: the behavior of Tasks 1 to 3.

- [ ] **Step 1: Write the release note** under `## Unreleased`, in `### Plane Contract & Engine`

One entry, **A retry no longer approves a scheduled job or a forced worktree removal on OpenCode (#777).** It states: the inference approves an identical retry within ten minutes and only four `P6` shell rules were exempt; `opencode_worktree_remove` with `force: true` and an `automation_create` that is not a plain prompt to a session now need a fresh approval; the host dialog still approves such a call; the rule ID stays `capability-external`; and that the operator does the call themselves when no prompt appears (`/automation`, `git worktree remove --force`).

- [ ] **Step 2: Amend ADR-0015 and note the mark in ADR-0042**

ADR-0015 gains `## Amendment 1 — calls the inference does not answer (2026-12-31, #777)`: which calls, why a retry is not an approval for them, how the operator approves them, and that the host dialog is unchanged. ADR-0042 decision 5 says, beside the External list, that `opencode_worktree_remove` with `force` and an `automation_create` that is not a plain prompt need a fresh approval (#777).

- [ ] **Step 3: Run the full gate**

Run: `gofmt -l .` then `go vet ./...` then `go test ./... -count=1`
Expected: no output, no output, 24 packages `ok`.

- [ ] **Step 4: Commit and push**

```bash
git add CHANGELOG.md docs/adr/0015-opencode-host-owned-approval-evidence.md docs/adr/0042-opencode-code-mode-off-at-the-host.md
git commit -m "docs: which OpenCode asks a retry cannot answer, and how the operator approves them (#777)"
git push origin fix/777-fresh-approval
```

- [ ] **Step 5: Open the PR and dispatch a fresh-context reviewer**

PR title `fix(opencode): a retry no longer approves a scheduled job or a forced worktree removal (#777)`; body carries root cause, the red evidence of each task, and verification per OS; then a reviewer on the pushed head, per `docs/multi-agent-handoff.md`.
