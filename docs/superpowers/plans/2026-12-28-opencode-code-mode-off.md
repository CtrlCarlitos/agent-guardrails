# OpenCode: turn Code Mode off at the host — Implementation Plan (#760)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** On OpenCode 2, Guardrail writes an `execute` deny into the plane's `permissions` so the host stops offering Code Mode and lists its tools, MCP tools included, as direct tools the plugin mediates; the Engine's deny and `doctor` then say so accurately.

**Architecture:** One more entry in the single generator function every OpenCode 2 emitter reads (`OpencodeV2PermissionRules`); merge, manifest, drift and removal already follow that function. The Engine's `execute` deny stays as the backstop, with an exported reason constant the adapter keys a specific next step on. `doctor` reads the plane configuration's global `permissions` array and reports whether Code Mode is on.

**Tech Stack:** Go 1.26. Packages: `internal/genconfig` (generator, manifest), `internal/engine`, `internal/adapter` (guidance), `cmd/guardrail` (doctor).

**Spec:** `docs/superpowers/specs/2026-12-28-opencode-code-mode-off-design.md`

## Global Constraints

- Work in the worktree `.worktrees/760-code-mode-off` on branch `fix/760-opencode-code-mode-off`, off main `7debe2e`. One PR for #760.
- TDD: the failing test is written and seen failing before the code that makes it pass. Never make a test green by loosening what it asserts.
- Before every push: `gofmt -l .` prints nothing, `go vet ./...` is clean, `go test ./... -count=1` is green on Windows. No local Linux on this host: CI is the Linux gate.
- Conventional commits, one per task, `(#760)` suffix, no attribution trailers.
- `cmd/guardrail`'s `TestMain` pins `opencodeMajorProbe` to `1.19.5`. A test that needs OpenCode 2 calls `useOpencodeMajor(t, "opencode v2.4.3\n", false)` (defined in `cmd/guardrail/plane_opencode_v2_test.go`).
- A Windows-only test is named `TestWindows…`. None is needed here.
- A shell line with `;`, `&&` or `$_` asks the operator (P3). One statement per shell call, or a `.ps1` under `C:\Users\carlitos\AppData\Local\Temp\opencode\` run with `pwsh -NoProfile -File`.
- Model-facing deny guidance is capped at 512 runes (`maxModelFacingRunes`, `internal/adapter/sanitize.go`). The reason and next step fixed in Task 2 compose to 506 runes with the minimal tail (measured 2026-12-28). Do not lengthen either without re-measuring.
- `execute` stays `policy.CapabilityDeny` in `internal/planecontract/opencode.go` and rule `capability-deny` in the Engine (#748, #759). Nothing else is added to `permissions`.
- An operator's own `execute` rule is never appended beside, reordered or overwritten.
- Doctor prints nothing about Code Mode unless the detected major is 2 and `planeIntegrationRegistered("opencode")` is true.

## Review Focus

1. An operator `execute` rule hand-placed after Guardrail's deny: the last rule decides, so the line says `on` with the own-rule wording and counts one problem (Task 3).
2. An `execute` rule with no `effect`, or a non-string one: reported as `(missing effect, resource *)`, one problem, never `off` (Task 3).
3. `permissions` present but not an array, or a configuration that is not a JSON object: no line, no problem, no panic (Task 3).
4. An `execute` deny whose `resource` is not `*`: not proven off; own-rule line naming the resource, one problem (Task 3).
5. Not OpenCode 2 (V1, or a binary that cannot be probed), or the plane not registered: no line, no problem (Tasks 3 and 4).

---

### Task 1: The generator emits the `execute` deny

**Files:**
- Modify: `internal/genconfig/legacy_floor.go`
- Test: `internal/genconfig/opencode_v2_test.go`
- Test (consumers that pin the emitted shape): `cmd/guardrail/genconfig_v2_test.go`, `cmd/guardrail/plane_opencode_v2_test.go`

**Interfaces:**
- Produces: `OpencodeV2PermissionRules() []any` returning two entries, in this order: `{"action":"external_directory","resource":"*","effect":"ask"}`, then `{"action":"execute","resource":"*","effect":"deny"}`. After `plane enable` on OpenCode 2 the configuration's last `execute` rule denies (Task 3 relies on this).

- [ ] **Step 1: Write the failing tests in `internal/genconfig/opencode_v2_test.go`**

  Change these assertions; each names what it asserts after the change:

  - `TestOpencodeConfigV2FragmentShape`: `want` is the two-entry slice above.
  - `TestOpencodeV2ExternalDirectoryRule`: `len(rules) != 2` ("want 2"); keep the `rules[0]` check. Replace its comment: the `external_directory` ask restores the host default V1 had; the `execute` deny turns Code Mode off at the host (#760).
  - `TestMergeOpencodeV2IsIdempotent`: `len(perms) != 2`.
  - `TestMergeOpencodeV2SkipsExternalDirectoryWhenOperatorRules`: `len(perms) != 2`; `perms[0]` is still the operator's `external_directory` allow for `~/projects/*`; `perms[1]` is the `execute` deny.
  - `TestMergeOpencodeV2AppendsAskWhenOperatorHasOtherRules`: `len(perms) != 3`; `perms[0]` is the operator's `shell` rule, `perms[1]` the `external_directory` ask, `perms[2]` the `execute` deny.
  - `TestRemovePlaneRestoresOperatorStateAfterV2Merge`: `report.Removed != 3`, message "want 3 (plugins + two permission rules)". The expected document is unchanged.
  - `TestRemovePlaneFallbackRemovesV2Entries`: the body's array becomes `[external_directory ask, execute deny, shell ask]`; the final assertion is unchanged (only the `shell` rule is left).
  - `TestLegacyFloorFragmentIncludesV2Permissions`: `len(perms) != 2`; `perms[0]` is the `external_directory` ask, `perms[1]` the `execute` deny.

  Add these two tests:

  ```go
  func TestOpencodeV2ExecuteDenyRule(t *testing.T) {
  	rules := OpencodeV2PermissionRules()
  	rule, ok := rules[1].(map[string]any)
  	if !ok || rule["action"] != "execute" || rule["resource"] != "*" || rule["effect"] != "deny" {
  		t.Fatalf("rule = %#v, want execute * deny", rules[1])
  	}
  }

  // The operator's execute rule decides whether Code Mode exists for them;
  // guardrail appends nothing beside it (V2 resolves the last matching rule).
  func TestMergeOpencodeV2LeavesOperatorExecuteRuleAlone(t *testing.T) {
  	path := writeOpencodeDoc(t, `{"permissions":[{"action":"execute","resource":"*","effect":"ask"}]}`)
  	if err := MergePlaneInto(path, "opencode", OpencodeConfigV2("/state/guardrail")); err != nil {
  		t.Fatal(err)
  	}
  	perms, _ := readDoc(t, path)["permissions"].([]any)
  	if len(perms) != 2 {
  		t.Fatalf("permissions = %#v, want the operator's execute rule plus guardrail's external_directory ask", perms)
  	}
  	if perms[0].(map[string]any)["effect"] != "ask" || perms[0].(map[string]any)["action"] != "execute" {
  		t.Fatalf("operator's execute rule must keep its position: %#v", perms[0])
  	}
  	if perms[1].(map[string]any)["action"] != "external_directory" {
  		t.Fatalf("second rule = %#v, want guardrail's external_directory ask", perms[1])
  	}
  }
  ```

- [ ] **Step 2: Write the failing consumer assertions**

  - `cmd/guardrail/genconfig_v2_test.go`, `TestGenConfigOpencodeMajor2WritesDirectoryAndNativeConfig`: the `permissions` check becomes `len(perms) != 2`, `perms[0]` action `external_directory` effect `ask`, `perms[1]` action `execute` resource `*` effect `deny`.
  - `cmd/guardrail/plane_opencode_v2_test.go`, `TestEnableOpencodeV2WritesDirectoryPluginAndNativePermissions`: same two-rule assertion; update its comment ("the external_directory ask and the execute deny").

- [ ] **Step 3: Run the tests to verify they fail**

  Run: `go test ./internal/genconfig -run 'OpencodeV2|MergeOpencodeV2|RemovePlane|LegacyFloorFragmentIncludesV2' -count=1`
  Expected: FAIL — "want 2", or an index-out-of-range on `rules[1]`.

  Run: `go test ./cmd/guardrail -run 'TestEnableOpencodeV2WritesDirectoryPluginAndNativePermissions|TestGenConfigOpencodeMajor2WritesDirectoryAndNativeConfig' -count=1`
  Expected: FAIL on the `permissions` length.

- [ ] **Step 4: Implement in `internal/genconfig/legacy_floor.go`**

  - `OpencodeV2PermissionRules()` returns the two entries in the order above.
  - Rewrite its comment and `OpencodeConfigV2`'s: neither entry is a declarative floor (ADR-0028 stands). The `external_directory` ask restores a host default (ADR-0034 decision 4). The `execute` deny is a host-shaping entry: it coincides with the Engine's deny, but its job is what only host configuration can do — stop offering Code Mode so the host lists its tools directly — and it holds while the Engine is unreachable. Point to ADR-0042.
  - `mergeOpencodeV2Permissions`, `legacyFloorFragment`, drift and removal are not touched: they read the same function.

- [ ] **Step 5: Run the tests to verify they pass**

  Run: `go test ./internal/genconfig ./cmd/guardrail -count=1`
  Expected: PASS (`ok` for both packages).

- [ ] **Step 6: Commit** `feat(opencode): deny execute at the host so Code Mode tools are listed directly (#760)`

---

### Task 2: The Engine's reason and the next step it names

**Files:**
- Modify: `internal/engine/evaluate.go`
- Modify: `internal/adapter/guidance.go`
- Test: `internal/adapter/opencode_test.go`, `internal/adapter/guidance_test.go`

**Interfaces:**
- Produces: `engine.OpencodeCodeModeReason` (exported string constant, exact value below). `Evaluate` returns it as the `execute` deny's `Reason` with decision `Deny` and rule `capability-deny`. `denyNextStep` returns the Code Mode next step for exactly that rule ID and reason.

- [ ] **Step 1: Write the failing tests**

  In `internal/adapter/opencode_test.go`, `TestParseOpencodeExecuteIsContractedAsDenyCapability`, replace the final assertion:

  ```go
  if v.Decision != policy.Deny || v.RuleID != "capability-deny" || v.Reason != engine.OpencodeCodeModeReason {
  	t.Fatalf("Evaluate(execute) = %+v, want deny/capability-deny with the Code Mode reason", v)
  }
  ```

  In `internal/adapter/guidance_test.go`, add to `TestGuidanceDenyIsActionablePerRule`'s table, right after the existing `capability-deny` case:

  ```go
  {
  	ruleID: "capability-deny",
  	reason: engine.OpencodeCodeModeReason,
  	wants:  []string{"Do not retry execute", "<server>_<tool>", "guardrail doctor", "continue"},
  },
  ```

  and add this test to the same file (add the `engine` import if the file lacks it):

  ```go
  // The Code Mode deny carries its own next step, and
  // both must reach the model whole: an oversized reason is elided in the
  // middle (#616), which would drop the route the plane does offer.
  func TestOpencodeCodeModeDenyGuidanceFitsTheModelBudget(t *testing.T) {
  	tc, err := ParseOpencode(strings.NewReader(`{"session_id":"s1","event":"pre","tool":"execute","cwd":"/repo","arguments":{"code":"return 1"}}`))
  	if err != nil {
  		t.Fatal(err)
  	}
  	got := modelDeny(engine.Evaluate(tc, &policy.Policy{}))
  	for _, want := range []string{engine.OpencodeCodeModeReason, "<server>_<tool>", "guardrail doctor", "capability-deny"} {
  		if !strings.Contains(got, want) {
  			t.Errorf("model-facing deny lacks %q:\n%s", want, got)
  		}
  	}
  	if strings.Contains(got, "…") || strings.Contains(got, "[...]") {
  		t.Errorf("the deny was elided:\n%s", got)
  	}
  	if n := len([]rune(got)); n > maxModelFacingRunes {
  		t.Errorf("model-facing deny is %d runes, cap %d", n, maxModelFacingRunes)
  	}
  }
  ```

- [ ] **Step 2: Run the tests to verify they fail**

  Run: `go test ./internal/adapter -run 'TestParseOpencodeExecuteIsContractedAsDenyCapability|TestGuidanceDenyIsActionablePerRule|TestOpencodeCodeModeDenyGuidanceFitsTheModelBudget' -count=1`
  Expected: FAIL to build — `engine.OpencodeCodeModeReason` undefined.

- [ ] **Step 3: Implement**

  In `internal/engine/evaluate.go`, add beside the `execute` case and use it as `Reason`:

  ```go
  // OpencodeCodeModeReason denies OpenCode's Code Mode `execute` tool. The
  // adapter keys this denial's next step on it (denyNextStep). Its tool calls
  // are mediated; the program's JavaScript and fetch are not (ADR-0042).
  const OpencodeCodeModeReason = "OpenCode Code Mode (execute) is denied: a program's JavaScript and fetch run outside per-call Guardrail mediation. Guardrail turns Code Mode off on this plane, so its tools, MCP tools included, are listed as direct tools"
  ```

  In `internal/adapter/guidance.go`, `denyNextStep`, add a case before `case "capability-deny":`:

  ```go
  case v.RuleID == "capability-deny" && v.Reason == engine.OpencodeCodeModeReason:
  	return "Do not retry execute. Call the tool by its direct name (<server>_<tool>) instead; if it is not listed, run guardrail doctor and tell the operator what it prints; then continue."
  ```

- [ ] **Step 4: Run the tests to verify they pass**

  Run: `go test ./internal/engine ./internal/adapter ./internal/planecontract -count=1`
  Expected: PASS.

- [ ] **Step 5: Commit** `fix(engine,adapter): name the direct-tool route in the OpenCode execute deny (#760)`

---

### Task 3: `doctor` reports whether OpenCode 2 offers Code Mode

**Files:**
- Create: `cmd/guardrail/doctor_opencode_code_mode.go`
- Modify: `cmd/guardrail/doctor.go` (one call)
- Test: `cmd/guardrail/doctor_opencode_code_mode_test.go` (new)

**Interfaces:**
- Consumes: `planeIntegrationRegistered(plane string) bool`, `planeConfigPath(plane string) (string, error)` (`cmd/guardrail/plane.go`); `opencodeMajor() int` (`cmd/guardrail/opencode_major.go`); `genconfig.ReadJSONObject(path string) (map[string]any, error)`; `safetext.SingleLine(string) string`.
- Produces (Task 4 reuses the type and the reader):
  - `type opencodeCodeMode int` with constants `opencodeCodeModeUnknown`, `opencodeCodeModeOff`, `opencodeCodeModeOnNoRule`, `opencodeCodeModeOnOwnRule`.
  - `func readOpencodeCodeMode(path string) (mode opencodeCodeMode, effect, resource string)`
  - `func printOpencodeCodeMode(stdout io.Writer) int`

- [ ] **Step 1: Write the failing tests in `cmd/guardrail/doctor_opencode_code_mode_test.go`**

  Helpers:

  ```go
  // codeModeSandbox enables Guardrail on a detected OpenCode 2 in a sandbox
  // and returns the plane configuration path.
  func codeModeSandbox(t *testing.T) string {
  	t.Helper()
  	driftSandbox(t)
  	useOpencodeMajor(t, "opencode v2.4.3\n", false)
  	enableForDrift(t, "opencode")
  	path, err := planeConfigPath("opencode")
  	if err != nil {
  		t.Fatal(err)
  	}
  	return path
  }

  // writePlanePermissions replaces the plane configuration's permissions
  // value with rules (JSON: an array, or anything else a case needs),
  // leaving every other key alone.
  func writePlanePermissions(t *testing.T, path, rules string) {
  	t.Helper()
  	doc, err := genconfig.ReadJSONObject(path)
  	if err != nil {
  		t.Fatal(err)
  	}
  	var parsed any
  	if err := json.Unmarshal([]byte(rules), &parsed); err != nil {
  		t.Fatal(err)
  	}
  	doc["permissions"] = parsed
  	raw, err := json.MarshalIndent(doc, "", "  ")
  	if err != nil {
  		t.Fatal(err)
  	}
  	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
  		t.Fatal(err)
  	}
  }
  ```

  Tests (each calls `printOpencodeCodeMode(&out)` and asserts `n` and `out.String()`):

  | Test | Setup | Want |
  |---|---|---|
  | `TestDoctorOpencodeCodeModeOffAfterEnable` | `codeModeSandbox` | `n == 0`; output is exactly the off line |
  | `TestDoctorOpencodeCodeModeOnWithoutRule` | rules `[external_directory ask]` | `n == 1`; the on/no-rule line |
  | `TestDoctorOpencodeCodeModeOnWithOwnRule` | rules `[{"action":"execute","resource":"*","effect":"ask"}]` | `n == 1`; the own-rule line with `(ask, resource *)` |
  | `TestDoctorOpencodeCodeModeLastExecuteRuleDecides` | rules `[execute deny *, execute allow *]` | `n == 1`; the own-rule line with `(allow, resource *)` |
  | `TestDoctorOpencodeCodeModeMalformedOwnRuleIsReportedNotGuessed` | rules `[{"action":"execute","resource":"*"}]` | `n == 1`; the own-rule line with `(missing effect, resource *)` |
  | `TestDoctorOpencodeCodeModeNarrowDenyIsNotOff` | rules `[{"action":"execute","resource":"serena_*","effect":"deny"}]` | `n == 1`; the own-rule line with `(deny, resource serena_*)` |
  | `TestDoctorOpencodeCodeModeSilentWhenNothingToRead` | `writePlanePermissions(t, path, `{"execute":"deny"}`)`: `permissions` is an object, not an array | `n == 0`; empty output |
  | `TestDoctorOpencodeCodeModeSilentOffOpenCode2OrUnregistered` | after `codeModeSandbox`: (a) `useOpencodeMajor(t, "1.19.5\n", false)`; (b) `useOpencodeMajor(t, "", true)`; (c) V2 again, and the file overwritten with `os.WriteFile` to `{"permissions":[{"action":"execute","resource":"*","effect":"deny"}]}`, which has no `plugins` key | each: `n == 0`, empty output |
  | `TestDoctorReportsOpencodeCodeModeLine` | `codeModeSandbox`; `run([]string{"doctor"}, strings.NewReader(""), &out, &errb)`; then `writePlanePermissions` with `[external_directory ask]` and run again | first output contains `opencode code mode: off (execute denied)`; second contains `opencode code mode: on;` and `run guardrail setup`. Exit codes are not asserted: other probes own them. |

  Exact lines (compare with `==` where the table says "exactly"):

  - off: `opencode code mode: off (execute denied); Code Mode tools and MCP tools are listed directly and mediated`
  - on, no rule: `opencode code mode: on; Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies; run guardrail setup`
  - on, own rule: `opencode code mode: on; your own execute rule (<effect>, resource <resource>) decides and Guardrail leaves it alone; Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies. To turn Code Mode off, make that rule deny execute for resource *`

  Each printed line ends with `\n`.

- [ ] **Step 2: Run the tests to verify they fail**

  Run: `go test ./cmd/guardrail -run 'OpencodeCodeMode' -count=1`
  Expected: FAIL to build — `printOpencodeCodeMode` undefined.

- [ ] **Step 3: Implement `cmd/guardrail/doctor_opencode_code_mode.go`**

  - `readOpencodeCodeMode`: read the object with `genconfig.ReadJSONObject`; any error, or a `permissions` that is not `[]any`, is `opencodeCodeModeUnknown`. Walk the array in order and keep the last entry that is a map with `action == "execute"`. None: `opencodeCodeModeOnNoRule`. Its `resource == "*"` and `effect == "deny"`: `opencodeCodeModeOff`. Otherwise `opencodeCodeModeOnOwnRule`. `effect` and `resource` are that entry's string values as written; a missing or non-string `effect` is the literal `missing effect`, likewise `resource` becomes `missing resource`.
  - `printOpencodeCodeMode`: return 0 without printing unless `opencodeMajor() == 2 && planeIntegrationRegistered("opencode")`. Read `planeConfigPath("opencode")`; `opencodeCodeModeUnknown` returns 0 without printing. Otherwise print the line (effect and resource through `safetext.SingleLine`) and return 0 for off, 1 for either on state.
  - File comment (one paragraph): why the line exists — `DriftFor` reports only manifest-recorded entries as missing, so an entry this release adds is invisible to the ownership line until the next merge (#760, ADR-0042).

- [ ] **Step 4: Wire it in `cmd/guardrail/doctor.go`**

  Directly after `problems += printOwnershipDrift(stdout)`: `problems += printOpencodeCodeMode(stdout)`.

- [ ] **Step 5: Run the tests to verify they pass**

  Run: `go test ./cmd/guardrail -count=1`
  Expected: PASS.

- [ ] **Step 6: Commit** `feat(doctor): report whether OpenCode 2 offers Code Mode (#760)`

---

### Task 4: `doctor --coverage opencode --mcp` says how the listed tools are reached

**Files:**
- Modify: `cmd/guardrail/doctor_mcp_coverage.go`, `cmd/guardrail/doctor_opencode_code_mode.go`
- Test: `cmd/guardrail/doctor_mcp_coverage_test.go`

**Interfaces:**
- Consumes: Task 3's `readOpencodeCodeMode`, `opencodeCodeModeOff`.
- Produces: `func opencodeCodeModeReachability(configPath string) (line string, ok bool)` — `ok` is false when there is nothing to report: not OpenCode 2, the plane not registered, `opencodeCodeModeUnknown`. An empty `configPath` means `planeConfigPath("opencode")`.

- [ ] **Step 1: Write the failing tests in `cmd/guardrail/doctor_mcp_coverage_test.go`**

  ```go
  func TestDoctorMCPCoverageReportsOpencodeReachability(t *testing.T) {
  	fakeMCPLister(t, map[string][]string{"serena": {"find_symbol"}})
  	codeModeSandbox(t)
  	for _, tc := range []struct{ perms, want string }{
  		{`[{"action":"execute","resource":"*","effect":"deny"}]`, "reachability: listed directly (Code Mode off)"},
  		{`[{"action":"external_directory","resource":"*","effect":"ask"}]`, "reachability: only through execute, which Guardrail denies; see guardrail doctor"},
  	} {
  		cfg := writeConfig(t, "opencode.json", `{"mcp":{"servers":{"serena":{"type":"local","command":["uvx"]}}},"permissions":`+tc.perms+`}`)
  		var out, errb bytes.Buffer
  		if code := run([]string{"doctor", "--coverage", "opencode", "--mcp", "--config", cfg}, strings.NewReader(""), &out, &errb); code != 0 {
  			t.Errorf("permissions %s: exit %d, want 0:\n%s%s", tc.perms, code, out.String(), errb.String())
  		}
  		if !strings.Contains(out.String(), tc.want) {
  			t.Errorf("permissions %s: output lacks %q:\n%s", tc.perms, tc.want, out.String())
  		}
  	}
  }

  func TestDoctorMCPCoverageOmitsReachabilityWhenItCannotKnow(t *testing.T) {
  	fakeMCPLister(t, map[string][]string{"serena": {"find_symbol"}})
  	body := `{"mcp":{"servers":{"serena":{"type":"local","command":["uvx"]}}},"permissions":[{"action":"execute","resource":"*","effect":"deny"}]}`
  	// OpenCode 1 and an unprobeable binary have no Code Mode line to print.
  	for _, major := range []struct {
  		output string
  		err    bool
  	}{{"1.19.5\n", false}, {"", true}} {
  		useOpencodeMajor(t, major.output, major.err)
  		var out, errb bytes.Buffer
  		run([]string{"doctor", "--coverage", "opencode", "--mcp", "--config", writeConfig(t, "opencode.json", body)}, strings.NewReader(""), &out, &errb)
  		if strings.Contains(out.String(), "reachability:") {
  			t.Errorf("major %q: a reachability line was printed:\n%s", major.output, out.String())
  		}
  	}
  	// OpenCode 2 with the plane not registered: the registration line owns it.
  	useOpencodeMajor(t, "opencode v2.4.3\n", false)
  	var out, errb bytes.Buffer
  	run([]string{"doctor", "--coverage", "opencode", "--mcp", "--config", writeConfig(t, "opencode.json", body)}, strings.NewReader(""), &out, &errb)
  	if strings.Contains(out.String(), "reachability:") {
  		t.Errorf("unregistered plane printed a reachability line:\n%s", out.String())
  	}
  	// Another plane never prints it.
  	useOpencodeMajor(t, "opencode v2.4.3\n", false)
  	out.Reset()
  	run([]string{"doctor", "--coverage", "claude", "--mcp", "--config", writeConfig(t, "claude.json", `{"mcpServers":{"serena":{"command":"uvx"}}}`)}, strings.NewReader(""), &out, &errb)
  	if strings.Contains(out.String(), "reachability:") {
  		t.Errorf("claude printed a reachability line:\n%s", out.String())
  	}
  }
  ```

  The second test calls `sandboxHome(t)` first, so its registration check reads a sandbox rather than the developer's real home.

- [ ] **Step 2: Run the tests to verify they fail**

  Run: `go test ./cmd/guardrail -run 'TestDoctorMCPCoverageReportsOpencodeReachability|TestDoctorMCPCoverageOmitsReachabilityWhenItCannotKnow' -count=1`
  Expected: the first FAILs (`output lacks "reachability: …"`); the second passes already. That is expected: it pins behavior the implementation must keep.

- [ ] **Step 3: Implement**

  - `opencodeCodeModeReachability` in `doctor_opencode_code_mode.go`: `ok` is false unless `opencodeMajor() == 2 && planeIntegrationRegistered("opencode")`; an empty `configPath` resolves through `planeConfigPath("opencode")`; read with `readOpencodeCodeMode`; `opencodeCodeModeUnknown` is `ok == false`. Lines: off → `reachability: listed directly (Code Mode off)`; either on state → `reachability: only through execute, which Guardrail denies; see guardrail doctor`.
  - `printMCPCoverage` in `doctor_mcp_coverage.go`: for `plane == "opencode"`, after the `inv.Describe()` lines and before the "add each uncontracted tool" line, print `"  " + line` when `ok`. The exit code is unchanged.

- [ ] **Step 4: Run the tests to verify they pass**

  Run: `go test ./cmd/guardrail -count=1`
  Expected: PASS.

- [ ] **Step 5: Commit** `feat(doctor): say how MCP tools are reached in --coverage opencode --mcp (#760)`

---

### Task 5: ADR, vocabulary, changelog, runbook, follow-up issue

**Files:**
- Create: `docs/adr/0042-opencode-code-mode-off-at-the-host.md`
- Modify: `docs/adr/0034-opencode-dual-major-port.md` (Status update note), `CONTEXT.md`, `CHANGELOG.md`, `docs/OPERATIONS.md`

**Interfaces:**
- Consumes: Tasks 1–4 as built.

- [ ] **Step 1: Write ADR-0042** in the house shape (`Status`, `Context`, `Decision`, `Rejected alternatives`, `Consequences`; see ADR-0034).
  - Status: Accepted (operator, 2026-12-28, #760).
  - Context: the spec's nine verified facts, each with its source path and tag, and the symptom from #760.
  - Decision: (1) Guardrail writes one more OpenCode 2 permission entry, `execute` `*` deny, and it is a **host-shaping entry**, not a floor and not a host-default restoration; (2) the Engine's `execute` deny stays as the backstop and its reason names the direct-tool route; (3) `doctor` reports the state from the global `permissions` array and "on" is a problem; (4) the merge rule stands: an operator's `execute` rule wins and doctor names it; (5) limits: per-agent and project-level rules are not read; OpenCode's own Code Mode tools are uncontracted and ask as `unknown-native-tool` (follow-up issue); OpenCode 1 is unchanged.
  - Rejected alternatives: the spec's approaches 2–5, each with its reason.

- [ ] **Step 2: Add the Status update note to ADR-0034**, after its Status paragraph, in the form ADR-0028 uses ("**Update, date (#issue): …**"): the Permissions cell of decision 3's table now holds two entries; ADR-0042 records the second.

- [ ] **Step 3: Add the term to `CONTEXT.md`**, under **Declarative floor**:

  > **Host-shaping entry**:
  > A Guardrail-owned permission entry in a plane's native configuration whose job is to change what the host offers, which only host configuration can do. It coincides with an Engine verdict but does not enforce it; the Engine does, at the call. OpenCode 2: the `execute` deny that turns Code Mode off. ADR-0042.

- [ ] **Step 4: Add the `CHANGELOG.md` entry** as the first entry under `## Unreleased`, inside the existing `### Plane Contract & Engine` group, in the file's bold-title-then-detail shape: Guardrail turns Code Mode off at the host on OpenCode 2 (`OpencodeV2PermissionRules` emits `{"action":"execute","resource":"*","effect":"deny"}`), so the host lists Code Mode tools, MCP tools included, as direct tools the plugin mediates; the `execute` deny's reason names that route (`engine.OpencodeCodeModeReason`, `denyNextStep`); `doctor` prints `opencode code mode: …` and `--coverage opencode --mcp` prints a `reachability:` line. Reference #760 and ADR-0042.

- [ ] **Step 5: Add the runbook row to `docs/OPERATIONS.md`**, directly after the `doctor --coverage <claude\|codex\|opencode> --mcp` row:

  | doctor: `opencode code mode: on; …` or `reachability: only through execute, which Guardrail denies` | `guardrail setup` | OpenCode 2 offers Code Mode, so MCP tools are reachable only through `execute`, which Guardrail denies: the settings lack the `execute` deny this release writes, or an `execute` rule of your own decides. Setup writes the entry and leaves your own rule alone; to turn Code Mode off, make that rule deny `execute` for resource `*` (#760, ADR-0042). |

- [ ] **Step 6: File the follow-up issue**

  `gh issue create` with title `opencode: contract OpenCode's own Code Mode tools, now listed directly` and a body of three short paragraphs: since #760 an `execute` deny lists every Code Mode-only tool directly; `opencode_*`, `automation_*`, `generate_image` and `generate_video` have no entry in `internal/planecontract/opencode.go`, so each asks as `unknown-native-tool`; decide a capability per tool (ADR-0018 for `automation_*` and the generators). Record the issue number in ADR-0042's Decision 5.

- [ ] **Step 7: Run the full gates**

  Run: `gofmt -l .` — Expected: no output.
  Run: `go vet ./...` — Expected: no output, exit 0.
  Run: `go test ./... -count=1` — Expected: `ok` for every package, no `FAIL`.

- [ ] **Step 8: Dry run through the hook**

  Write `C:\Users\carlitos\AppData\Local\Temp\opencode\hook-dryrun-760.ps1`: `go build -o C:\Users\carlitos\AppData\Local\Temp\opencode\guardrail-760.exe ./cmd/guardrail`, then pipe two envelopes into that binary's `hook opencode` with `cwd` set to the worktree: a `serena_find_symbol` call (`{"name_path_pattern":"Foo/bar","relative_path":"README.md"}`) and the `execute` call `{"code":"return 1"}`. Run it with `pwsh -NoProfile -File`.
  Expected: the first is allowed and typed as `find_symbol` with a path; the second is `deny`, rule `capability-deny`, reason `engine.OpencodeCodeModeReason`.

- [ ] **Step 9: Commit** `docs: ADR-0042, vocabulary, changelog and runbook row for Code Mode off at the host (#760)`

---

### Task 6: Push and open the PR

**Files:** none (git and `gh` only)

- [ ] **Step 1: Confirm the branch** — `git log --oneline origin/main..HEAD` shows exactly this plan's commits and the design-doc commit; `git status --short` is empty.
- [ ] **Step 2: Push** — `git push -u origin fix/760-opencode-code-mode-off`.
- [ ] **Step 3: Open the PR** — write the body to `C:\Users\carlitos\AppData\Local\Temp\opencode\pr-760.md`, then `gh pr create --title "fix(opencode,doctor): turn Code Mode off at the host so MCP tools are listed directly (#760)" --body-file <that file>`. The body carries: **Root cause** (the plugin denies `execute` while the host keeps offering Code Mode, and OpenCode 2 lists an MCP server's tools only through it, so Serena is unreachable and the deny's next step named a route the plane does not offer); **What changed** (Tasks 1–4, one line each); **Verification — Windows** (the exact commands from Task 5 Step 7 and their results as measured); **Verification — Linux** (CI; no local Linux on this host); **Live, after release** (operator: `guardrail setup`, then a new session lists Serena's tools directly, offers no `execute`, and one direct Serena call is audited with its registry capability); **Docs** (ADR-0042, ADR-0034 note, CONTEXT.md, CHANGELOG, OPERATIONS row); **Follow-up** (the issue from Task 5 Step 6); **Review** (filled in after the branch review, per `docs/multi-agent-handoff.md`).
- [ ] **Step 4: Watch** — `gh pr checks <number> --watch` in the background; on a stale base, `git merge origin/main` into the branch and push (never force-push).
- [ ] **Step 5: File the field report seen while planning this change** — `gh issue create` with the `bug` label. On 2026-12-28, two `edit` calls to the same file issued in one parallel block produced one denial `capability-input-missing: path capability call did not provide paths` on a call whose arguments carried `path`; the identical call retried alone succeeded, and its sibling in the same block succeeded. So the plugin's V2 hook saw no `path` on one of two concurrent `edit` events. Attach the `audit.jsonl` record for that call (find it by rule ID `capability-input-missing`, tool `edit`, around 2026-12-28 on this host), the plugin's `buildEnvelope` path projection as the suspected seam, and the repro: two concurrent edits to one file.
