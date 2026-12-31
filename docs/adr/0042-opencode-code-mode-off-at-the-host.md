# ADR-0042: OpenCode: Code Mode is turned off at the host; the entry that does it is host-shaping

## Status

Accepted (operator, 2026-12-28, #760). Adds a second entry to the OpenCode 2
`permissions` array ADR-0034 decision 3 introduced; ADR-0028 stands. Follow-up
for OpenCode's own Code Mode tools: #761, which decision 5 records.

## Context

On OpenCode 2 an MCP server's tools are Code Mode tools: reachable only
through `execute`, which the Engine denies under `capability-deny` (#748,
#759). Serena's server instructions open every coding task with one such
call, so a guarded session that uses Serena starts with a deny it cannot get
past, and `doctor --coverage opencode --mcp` reported 24 tools "in registry"
while none could be reached (#760). The deny's next step, "call the tools
directly", named a route the host did not offer.

Facts, verified 2026-12-28 against OpenCode tag `v2.4.3` and this repository
at `7debe2e`:

1. **A Code Mode program's tool calls are mediated.** Every nested call goes
   through `run`, which fires `tool.execute.before` before executing
   (`packages/core/src/tool.ts`). The plugin's V2 hook receives it
   (`internal/genconfig/opencode_plugin.js`, `setup`).
2. **Its `fetch` is not.** `packages/core/src/codemode/fetch.ts` checks a
   program's `fetch` against the host's `webfetch` permission rules ("The
   same rules as the webfetch tool"), whose default is allow. No hook event
   fires, so `P6.egress`, the egress allowlist and the audit log never see it.
3. **The host has a supported off switch.** `codeModeAvailable` is
   `!isActionDenied(policy, "execute")`; when it is false, `snapshot` places
   Code Mode tools among the direct tools ("Without Code Mode its tools would
   be unreachable, so expose them as direct tools instead"). The permissions
   docs say of `execute`, resource `*`: "a deny removes Code Mode and lists
   its tools directly, while nested tools enforce their rules". The MCP docs:
   "When they deny `execute`, the server's tools are listed directly and its
   instructions are kept without the Code Mode line."
4. **Every tool defaults to Code Mode.** `defaultCodeMode` is
   `tool.options?.codemode !== false` (`packages/core/src/tool/runtime.ts`),
   so the deny promotes every Code Mode-only tool, not only MCP ones.
5. **A direct MCP call is typed through the registry.** `ParseOpencode` tries
   `MatchMCPTool` before falling back to Unknown (ADR-0017). An unknown tool
   asks, or denies under `unknown_tool_posture = deny`; it never silently
   allows.
6. **The last matching permission rule wins.** Configuration loads lowest
   priority first, global rules next, agent rules last. No shipped agent
   allows `execute`.
7. **One function feeds every emitter.** `OpencodeV2PermissionRules()` is read
   by `OpencodeConfigV2` (behind `gen-config`, `plane enable`, `sync`) and by
   `legacyFloorFragment` (drift and fallback removal).
   `mergeOpencodeV2Permissions` appends a rule only when the document has
   none for that action.
8. **The ownership line cannot announce a new entry.** `DriftFor` reports
   only manifest-recorded entries as missing. An entry a release adds is in
   no existing manifest, so after an upgrade the line reads "manifest matches
   settings" until the next merge.
9. **OpenCode 1 has Code Mode behind a flag.** 1.19.x registers `execute`
   only under `experimentalCodeMode` (`packages/opencode/src/tool/registry.ts`,
   tag `v1.19.5`). V1 emission does not change (ADR-0034).

## Decision

**1. Guardrail writes one more OpenCode 2 permission entry: `execute`,
resource `*`, deny.** It is a **host-shaping entry**: not a declarative floor
and not a host-default restoration (ADR-0034 decision 4). It coincides with
the Engine's deny, but its job is what only host configuration can do — stop
offering Code Mode, so the host lists its tools directly where the plugin
mediates each call. It also holds while the Engine is unreachable. Nothing
else is mirrored into `permissions`; ADR-0028 stands.

**2. The Engine's `execute` deny stays as the backstop.** Its reason
(`engine.OpencodeCodeModeReason`) states the diagnosis and the host's rule,
never the host's state, which the Engine cannot see (#764); `denyNextStep`
names the route this plane does offer: call the tool by its direct name
(`<server>_<tool>`); if it is not listed, run `guardrail doctor` and tell the
operator what it prints. The two compose within the 512-rune model-facing
bound (502 runes with the minimal report tail, measured 2026-12-28).

**3. `doctor` reports the state from the plane configuration's global
`permissions` array.** The last `execute` rule decides, and only
`execute`/`*`/`deny` counts as off; any other shape is reported with its
effect and resource, never guessed. A configuration with no `permissions`
key is the no-rule state. "On" is a problem, as drift is: the settings do
not match what this release writes. The line prints only for a registered
OpenCode 2. On another major, or with the plugin not registered, Guardrail
denies nothing and the line would be false. `doctor --coverage opencode
--mcp` adds a `reachability:` line, which is informational and is read from
the plane configuration as the doctor line is, never from `--config`, so the
two cannot disagree.

The repair the line names is real. `setupEnableReason`, which gates
`guardrail setup`, `plane enable opencode` and the next-steps block, owes a
re-enable for a registered OpenCode 2 in the no-rule state: an entry no
manifest recorded is invisible to every other check. It owes nothing once
the deny is written, or beside an `execute` rule of the operator's own,
where the merge would change nothing. One exception, which decision 4
describes: an operator rule edited to Guardrail's exact shape becomes an
unclaimed match and is owed a re-enable.

**4. The merge rule stands.** An operator's own `execute` rule wins: nothing
is appended beside it, reordered or overwritten. Doctor names the rule and
says what turns Code Mode off: deny `execute` for resource `*`, then run
`guardrail setup`. That last step matters: the edited rule then matches what
Guardrail generates while no manifest records it, so the ownership line
calls it stale, and it is the reconcile re-enable (which setup performs for
a registered plane) that adopts it. A plain re-merge changes nothing and
records nothing.

Adoption keeps the rule the operator's: setup records it as adopted, and
`plane disable opencode` leaves it in place while taking Guardrail's own
entries (ADR-0043). That needs a manifest that already records Guardrail's
own permission rule. Without one (a cleared state, a pre-manifest install),
setup records the rule as Guardrail's and disable takes it. The doctor line
says which outcome to expect. After a disable and a later enable the rule is
unclaimed once, until a reconcile adopts it again.

**5. Limits, recorded rather than implied.**

- Per-agent (`agents.<id>.permissions`) and project-level rules are not
  read. Agent rules are appended after global ones, so one can bring Code
  Mode back for that agent; the hook backstop then denies `execute` there,
  as before this ADR.
- OpenCode's own Code Mode tools (`opencode_*`, `automation_*`,
  `generate_image`, `generate_video`) become direct tools. At first they
  had no contract entry and each asked as `unknown-native-tool`; #761
  contracted sixteen, named as the host registers them at v2.4.3: every
  tool the `opencode` and `automation` namespaces and the two generators
  register unconditionally there.
- `CapabilityExternal`, a per-call operator ask (ADR-0018): the schedulers'
  changes (`automation_create`, `pause`, `resume`, `delete`), the
  generators, the worktree and session movers (`opencode_worktree_create`,
  `opencode_worktree_remove`, `opencode_session_move`,
  `opencode_session_rename`), and every call that reaches an MCP server:
  `opencode_read_mcp_resource`, `opencode_list_mcp_events` and
  `opencode_list_mcp_resources`. The listers are not in-process. At v2.4.3
  the first calls `events.list()` on the server's connection; the second
  calls `Mcp.resourceCatalog()`, or `Mcp.resources({ server })`, which run
  `resources/list` and `resources/templates/list` against the server on
  every call (a connection caches tools, prompts and skills, not
  resources), and against every connected server when none is named. They
  return a server's metadata (URI, name, description, media type, schemas),
  never a body, and they ask because they reach the server, as Claude's
  `ListMcpResourcesTool` and Antigravity's `list_resources` do (Codex
  denies `list_mcp_resources`). An earlier draft of #761 allowed them as
  in-process reads; the source says otherwise.
- `opencode_worktree_remove` with `force`, and an `automation_create` that
  is not a plain prompt to a session, need a fresh approval (#777,
  ADR-0015 amendment 1): a retry cannot answer their ask. The host prompt
  can, and where none appears the operator does the call themselves.
- `CapabilitySafeControl`, allowed: what the host reads from its own
  tables. `opencode_worktree_list` reads the project's worktree table,
  directory and strategy per row (`packages/core/src/worktree.ts`); no git
  command runs. `automation_list` reads the calling project's automations
  (`packages/core/src/tool/plugin/automation.ts`), as Claude's `CronList`
  is allowed. `opencode_models` reads the provider and model catalog
  (`ctx.provider.list()`, `ctx.model.list()`).
- Under `unknown_tool_posture = "deny"` the sixteen were denied before,
  because the posture governs unclassified tools only; it no longer reaches
  them.
- Not contracted: the tools a host flag adds to the `opencode` namespace at
  that tag, each `codemode: true` and so listed directly when its flag is
  on. They are `opencode_artifact_create`, `_read`, `_update` and `_delete`
  (`plugin/artifact.ts`, flag `artifacts`; `create` publishes),
  `opencode_session_search` and `opencode_session_read`
  (`plugin/session-search.ts`, flag `sqlite_fts`), and
  `opencode_session_interrupt` (`plugin/session-interrupt.ts`, flag
  `full_codemode`). Each asks as `unknown-native-tool` until it is listed.
- OpenCode 1 is unchanged.
- Cost: every Code Mode tool's schema is listed in each request instead of
  one `execute` tool.

## Rejected alternatives

- **Allow `execute` and deny `webfetch`.** Nested calls are mediated (fact
  1), so it is defensible in principle. Closing a program's `fetch` (fact 2)
  would need a host `webfetch` rule, a floor entry mirroring `P6.egress` —
  the shape ADR-0028 retired — and it reverses #759.
- **An operator grant per repository.** New Overlay and Operator config
  surface, and it brings the runtime back for those repositories.
- **A `policies` hard-deny instead of a permission rule.** `snapshot`
  computes Code Mode from the rules policy alone, so the tool stays offered
  and MCP tools stay unreachable.
- **Wording only.** Leaves the problem. The wording is part of the decision.

## Consequences

- A guarded OpenCode 2 session lists MCP tools directly, and each direct
  call reaches the Engine typed through the registry. A Code Mode runtime is
  not offered.
- After upgrading, `doctor` reports `opencode code mode: on` until
  `guardrail setup` runs. That line is the only signal: the ownership line
  cannot carry it (fact 8). `guardrail setup` and `plane enable opencode`
  re-enable that machine, because their gate treats the missing `execute`
  rule as owed work (decision 3).
- An operator who wants Code Mode on a guarded machine does not get it
  through Guardrail. An `execute` allow rule of their own is left alone, the
  hook backstop still denies `execute`, and doctor says both.
- ADR-0034 decision 3's Permissions cell now lists two entries.
- The sixteen Code Mode tools OpenCode registers unconditionally are
  contracted by #761 (decision 5). A tool a host flag adds, or one a later
  host adds, asks as unknown until it is listed.
