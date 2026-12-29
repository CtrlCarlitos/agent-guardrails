# OpenCode: turn Code Mode off at the host — design (#760)

**Status:** approved by the operator, 2026-12-28 (OpenCode session). Approach 1.
dotfiles carry nothing for this; the fix ships here. Size: small, one PR.

## Intent

On OpenCode 2 an MCP server's tools are Code Mode tools: reachable only
through `execute`, which Guardrail denies (#748, #759). Serena's server
instructions open every coding task with one such call, so a guarded session
that uses Serena starts with a deny it cannot get past, and the deny's next
step ("call the tools directly") names a route the host does not offer.

The deny is right. Make Code Mode's tools reachable on OpenCode without
weakening mediation, and make the deny's text and `doctor` tell the truth
about the plane.

## Verified facts

Measured 2026-12-28 against OpenCode tag `v2.4.3` and this repository at
`7debe2e`.

1. **A Code Mode program's tool calls are mediated.** Every nested call goes
   through `run`, which fires `tool.execute.before` before executing
   (`packages/core/src/tool.ts`). The plugin's V2 hook receives it
   (`internal/genconfig/opencode_plugin.js`, `setup`).
2. **Its `fetch` is not.** `packages/core/src/codemode/fetch.ts` checks a
   program's `fetch` against the host's `webfetch` permission rules ("The
   same rules as the webfetch tool"), whose default is allow. No hook event
   fires, so `P6.egress`, the egress allowlist and the audit log never see it.
3. **The host has a supported off switch.** `codeModeAvailable` is
   `!isActionDenied(policy, "execute")`; when it is false `snapshot` places
   Code Mode tools among the direct tools ("Without Code Mode its tools would
   be unreachable, so expose them as direct tools instead"). The permissions
   docs say of `execute`: "a deny removes Code Mode and lists its tools
   directly, while nested tools enforce their rules". The MCP docs: "When
   they deny `execute`, the server's tools are listed directly and its
   instructions are kept without the Code Mode line."
4. **Every tool defaults to Code Mode.** `defaultCodeMode` is
   `tool.options?.codemode !== false` (`packages/core/src/tool/runtime.ts`),
   so the deny promotes every Code Mode-only tool, not only MCP ones.
5. **A direct MCP call is typed through the registry.** `ParseOpencode` tries
   `MatchMCPTool` before falling back to Unknown (ADR-0017). An unknown tool
   asks, or denies under `unknown_tool_posture = deny`; it never silently
   allows.
6. **Last matching rule wins.** Configuration loads lowest priority first,
   global rules next, agent rules last. No shipped agent allows `execute`.
7. **One source feeds every emitter.** `OpencodeV2PermissionRules()` is read
   by `OpencodeConfigV2` (behind `gen-config`, `plane enable`, `sync`) and by
   `legacyFloorFragment` (drift and fallback removal).
   `mergeOpencodeV2Permissions` appends a rule only when the document has
   none for that action, so an operator's own `execute` rule is never
   reordered or outranked.
8. **The ownership line will not announce this entry.** `DriftFor` reports
   only manifest-recorded entries as missing. An entry this release adds is
   in no existing manifest, so after an upgrade the line reads
   "manifest matches settings" until the next merge.
9. **V1 has Code Mode behind a flag.** OpenCode 1.19.x registers `execute`
   only under `experimentalCodeMode` (`packages/opencode/src/tool/registry.ts`,
   tag `v1.19.5`). V1 emission does not change (ADR-0034).

## Goals

- A guarded OpenCode 2 session lists MCP tools directly, and each direct
  call reaches the Engine typed through the registry.
- The Engine's `execute` deny stays as the backstop, with a reason that is
  true and names a next step that exists on this plane.
- `guardrail doctor` says when the host entry is missing and why Code Mode
  is on.

## Non-goals

- **Contracting OpenCode's own Code Mode tools** (`opencode_*`,
  `automation_*`, `generate_image`, `generate_video`). They become direct
  tools and ask as `unknown-native-tool`. A follow-up issue.
- **Per-agent (`agents.<id>.permissions`) and project-level `execute`
  rules.** Doctor reads the global array only. Stated as a limit in the ADR.
- **OpenCode 1.** No fragment is emitted for it.
- **dotfiles.** Nothing.

## Anti-goals

- Making `execute` reachable on a guarded plane (would reverse #748/#759).
- A new floor: nothing else may be mirrored into `permissions`.
- A reason or doctor line that promises a route the plane does not offer,
  or a repair that cannot work.

## Approaches

1. **Host-side `execute` deny (chosen).** One more entry in the generator
   Guardrail already uses, an accurate deny reason, and a doctor line. No
   new mediation logic; nothing is loosened. The unmediated runtime is gone
   even while the Engine is unreachable. Cost: every Code Mode tool's schema
   is listed in each request instead of one `execute` tool.
2. **Allow `execute`, deny `webfetch`.** Nested calls are mediated (fact 1),
   so it is defensible in principle. Rejected: closing a program's `fetch`
   (fact 2) would need a host `webfetch` rule, a floor entry mirroring
   `P6.egress` — the shape ADR-0028 retired — and it reverses #759.
3. **An operator grant per repository.** Rejected: new Overlay and Operator
   config surface, and it brings the runtime back for those repositories.
4. **A `policies` hard-deny instead of a permission rule.** Rejected:
   `snapshot` computes Code Mode from the rules policy alone, so the tool
   stays offered and MCP tools stay unreachable.
5. **Wording only.** Rejected as the fix; the wording is part of approach 1.

## Design

### 1. Generator — `internal/genconfig/legacy_floor.go`

`OpencodeV2PermissionRules()` returns two entries: the existing
`external_directory` ask and
`{"action":"execute","resource":"*","effect":"deny"}`. The comment names
what each is. Neither is a declarative floor (ADR-0028 stands). The first
restores a host default (ADR-0034 decision 4). The second is a
**host-shaping entry**: it coincides with the Engine's deny, but its job is
what only host configuration can do — stop offering Code Mode and list its
tools directly — and it holds while the Engine is unreachable.

`mergeOpencodeV2Permissions`, `legacyFloorFragment`, drift detection and
removal need no change: all read the same function, and the merge leaves an
operator's `execute` rule alone.

### 2. Engine reason — `internal/engine/evaluate.go`

Decision, rule ID `capability-deny` and the words "Code Mode" stay. The
denial has two parts, because model-facing guidance is capped at 512 runes
(`maxModelFacingRunes`) and the generic `capability-deny` next step would
push a longer reason into middle-elision:

The exported constant `engine.OpencodeCodeModeReason`, stating the host's
rule rather than its state, since the Engine cannot see whether the host
entry is written (#764):

> OpenCode Code Mode (execute) is denied: a program's JavaScript and fetch
> run outside per-call Guardrail mediation. OpenCode lists Code Mode tools,
> MCP tools included, as direct tools when its permissions deny execute

And the next step `denyNextStep` returns for exactly that rule ID and
reason:

> Do not retry execute. Call the tool by its direct name (`<server>_<tool>`)
> instead; if it is not listed, run guardrail doctor and tell the operator
> what it prints; then continue.

The two compose to 502 runes with the minimal report tail (measured
2026-12-28).

### 3. Doctor — `cmd/guardrail`

Printed only when the detected OpenCode major is 2, from the plane
configuration's global `permissions` array; the last `execute` rule decides.

| State | Line | Problem? |
|---|---|---|
| The last `execute` rule denies | `opencode code mode: off (execute denied); Code Mode tools and MCP tools are listed directly and mediated` | no |
| No `execute` rule, or no `permissions` key at all | `opencode code mode: on; Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies; run guardrail setup` | yes |
| The last `execute` rule asks, allows, has another resource, or lacks an effect | `opencode code mode: on; your own execute rule (<effect>, resource <resource>) decides and Guardrail leaves it alone; Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies. To turn Code Mode off, make that rule deny execute for resource *, then run guardrail setup so the manifest records it (once recorded, the rule goes with Guardrail's own on plane disable)` | yes |

No configuration file, or none readable: no line; doctor's other checks own
that. Only the `execute` deny for resource `*` that the OpenCode docs
prescribe counts as off; any other shape is reported, never guessed. "On"
counts as a problem because it is drift — the settings do not match what
this release writes — the same rule the ownership line follows. The line
prints only for a registered OpenCode 2: on another major, or with the
plugin not registered, Guardrail denies nothing and the line would be
false.

The repair the line names is real. `setupEnableReason` (`cmd/guardrail/setup.go`),
which gates `guardrail setup`, `plane enable opencode` and the next-steps block,
owes a re-enable for a registered OpenCode 2 in the no-rule state, a missing
`permissions` key included, and nothing in the other Code Mode states. One more
state is owed, which the own-rule line's advice produces: an operator rule
edited to Guardrail's exact shape matches generated output while no manifest
records it, so the ownership line calls it stale and a reconcile re-enable
adopts it; an adopted rule is then Guardrail's, and `plane disable` removes it
(#766). Without this the entry a release adds is invisible to every existing
check: no manifest recorded it and the handler artifact is current, so setup
would answer "already enabled" (found in branch review, 2026-12-28).

`doctor --coverage opencode --mcp` adds one line after "listed MCP tools":
`reachability: listed directly (Code Mode off)` or `reachability: only
through execute, which Guardrail denies; see guardrail doctor`. It is
informational: that command's exit code still follows uncontracted and
unknown tools. It is read from the plane configuration, as the doctor line
is, never from `--config`: that file holds MCP servers, and the two lines
must not contradict each other.

### 4. Tests first

- `internal/genconfig`: the rules carry both entries; `OpencodeConfigV2` and
  `legacyFloorFragment("opencode")` carry both; a merge appends the deny when
  absent; a merge leaves an operator `execute` rule alone; removal takes out
  guardrail's entry and nothing else, with and without a manifest.
- `internal/adapter/opencode_test.go`: `execute` denies with the new reason;
  a direct `serena_find_symbol` envelope is typed through the registry with
  its projected path.
- `cmd/guardrail`: the code-mode line in each state; the problem count in
  each state; no line on an undetectable or V1 major; the `--mcp`
  reachability line both ways.

### 5. Docs

- `CHANGELOG.md`, `## Unreleased`.
- A new ADR (next free number) recording the nine facts above, approach 1,
  and this second guardrail-owned permission entry on OpenCode 2.
- `docs/OPERATIONS.md`, one row: the `opencode code mode: on` line →
  `guardrail setup`.

## What is left to the builder

- Final wording may be tightened, keeping the rule ID, "Code Mode", the
  direct-name next step and `guardrail doctor`.
- Where the doctor helper lives: its own file, as `ownership_drift.go` does.
- The `--mcp` reachability line reuses that helper.

## Verification

- `gofmt -l`, `go vet ./...`, `go test ./... -count=1` on Windows. Linux via
  CI; no local Linux on this host.
- Dry run through `guardrail hook opencode`: a `serena_find_symbol` envelope
  is typed through the registry with its projected path; `execute` denies
  with the new reason.
- A merge on a scratch `opencode.json`: the entry is appended when absent,
  not appended beside an operator `execute` rule, and removed by `plane
  disable`.
- Live, after a release and `guardrail setup` (operator): a new session
  lists Serena's tools directly, does not offer `execute`, and one direct
  Serena call is audited with its registry capability.
