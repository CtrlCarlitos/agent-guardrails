# OpenCode: a fresh approval for scheduled jobs and forced worktree removal — design (#777)

**Status:** approach approved by the operator, 2026-12-31, in conversation:
scope B and the contract-driven design below, out of three scopes and three
mechanisms. Size: small, one PR. As built, 2026-12-31: the mark is a set
beside the OpenCode table, `openCodeFreshApprovalTools`, not a `ToolSpec`
field. The entries of all four planes' tables are positional literals,
about 160 of them, and a field would have rewritten them all for one bit.
`FreshApprovalCall(spec, arguments)` keeps the signature below. Also as
built, after the branch review: the resolver matches keys exactly and marks
a case variant or a repeat of a deciding key, because `encoding/json`'s
struct decoding matches any case and keeps the last, which let a crafted
object read as a prompt here while the host ran a shell action; a prompt
to a subagent is marked, as the scope's words say and its first reading
did not; the mark rides the audit record so `guardrail explain` prints the
same next step, and is restored after the engine daemon's JSON round-trip;
and the premise on which scope B was accepted, that `/automation` would
let the operator create a job, is false (#782).

## Intent

On OpenCode an Engine ask is answered by the host permission dialog when the
host shows one (ADR-0015), and otherwise by ADR-0011's retry inference: an
identical call within ten minutes is approved as `ask-approved-by-retry`.
Nothing observes a confirmation, so a blind retry is approved too.
`RequiresFreshApproval` names the shell rules where that is not acceptable:
publication, deployment, cluster and cloud mutation. Since #761 two OpenCode
tools ask as `capability-external` and are in that class:

- `automation_create` schedules a prompt, a code program or a shell command
  to run later, unattended. A shell action is started by the scheduler,
  outside the tool-call path the plugin mediates.
- `opencode_worktree_remove` with `force: true` discards modified and
  untracked files in the directory it removes.

## Verified facts

Read on 2026-12-31 against main `8d4dcca` and `anomalyco/opencode` at
v2.4.3.

1. **The inference sees a verdict, not a call.**
   `ApplyOpenCodeApproval` (`internal/engine/opencode_approval.go`) skips
   the inference only when `policy.RequiresFreshApproval(v.RuleID)`.
2. **The rule is already unrelaxable.** `capability-external` is in
   `outwardReachAsks` (`internal/policy/grants.go`): never relaxed by night
   mode, never granted, never waived. The inference is the one path that
   approves it without a human.
3. **The host dialog does not use the inference.**
   `ApplyOpenCodeHostApproval` approves an ask when the plugin saw the
   host's dialog answered for that exact call.
4. **The plugin cannot raise a dialog.** It registers no `permission.ask`
   hook; it listens for `permission.asked` and `permission.replied`. A
   dialog appears only when the host itself asks.
5. **What the host asks for, at v2.4.3.** `opencode_worktree_remove`
   asserts an `edit` permission for the directory, so the host prompts
   where its own policy asks for `edit`, typically outside the project.
   `Automation.create` (`packages/core/src/automation.ts`) asserts nothing
   for a prompt action to a session; a shell or code action is authorized
   against the creating session, and an event trigger asserts
   `opencode_watch_mcp_event`. Those inner authorizations do not approve
   the `automation_create` call itself.
6. **The guidance keys on the rule too.** `Guidance` and
   `askApprovalPath` (`internal/adapter/guidance.go`) tell the model to
   retry within ten minutes unless `RequiresFreshApproval(v.RuleID)`.
7. **The adapter holds the contract and the arguments.** `ParseOpencode`
   (`internal/adapter/opencode.go`) builds the `ToolCall` from
   `planecontract.OpencodeTool` and the envelope's `arguments`.
8. **`HostAutoApproves` is a Claude posture.** Only `claude.go` sets it;
   `Evaluate` turns an ask into a deny on such a host. The OpenCode
   adapter never sets it.

## Goals

- A marked call's ask is never answered by a retry. The host dialog still
  approves it.
- The model is told what to do instead: approve in the host prompt, and if
  none appears, the operator does it themselves.
- The rule ID stays `capability-external`. Audit, the fixtures and
  ADR-0018 are unchanged.

## Scope (the operator's choice, B)

- `opencode_worktree_remove` with `force: true`.
- `automation_create`, unless the action is a plain prompt to a session
  (`action.type == "prompt"`) on a time trigger (`at`, `every`, `cron`).
  A prompt automation is a prompt to a session later, mediated when it
  fires. A shell action, a code action or an event trigger needs the
  approval.
- Anything the contract cannot read fails closed: unparseable arguments,
  an absent or unknown action or trigger type.

Rejected scopes, for the record. A: both tools always; simpler, but
"remind me in twenty minutes" would need the operator to run `/automation`
themselves. C: forced removal only; leaves the unattended-shell path.

## Non-goals

- A host dialog for these calls. The host decides when to ask, and
  `automation_create` for a prompt action asserts nothing to hook.
- Other planes. Claude answers an ask in its own prompt.
- Making retry inference stronger for every ask.

## Anti-goals

- A rule ID of their own. It changes the audit and two fixtures, and needs
  a rule home, grant and explain entries, to carry one bit.
- Tool names in the engine's approval module. What a tool is belongs in
  the contract.
- A mark the model can set. It comes from the contract; the arguments only
  narrow it.

## Approaches

1. **The contract marks the tools; the verdict carries the mark
   (chosen).** `ToolSpec` gains `FreshApproval`. The adapter resolves it
   against the arguments onto `ToolCall.FreshApproval`; `Evaluate` copies
   it to the verdict of an ask; the inference and the guidance treat the
   mark as they treat `RequiresFreshApproval`. Cost: one field on three
   structs, one resolver, two checks.
2. **A rule ID of their own.** Everything keyed on a rule works unchanged,
   at the price in the anti-goal.
3. **A table of tool names in `opencode_approval.go`.** The smallest diff;
   it duplicates the contract and leaves the guidance wrong.

## Design

- `planecontract.ToolSpec` gains `FreshApproval bool`, set for
  `opencode_worktree_remove` and `automation_create`.
- `planecontract.FreshApprovalCall(spec, arguments) bool`: false for an
  unmarked tool; for a marked one, read as Scope says, failing closed.
- `engine.ToolCall` gains `FreshApproval bool`, set by `ParseOpencode`
  from the resolver.
- `policy.Verdict` gains `FreshApproval bool`, not serialized. `Evaluate`
  sets it on an ask whose call is marked.
- `ApplyOpenCodeApproval` skips the inference for a marked ask, as it does
  for a fresh-approval rule: no pending approval is recorded and a retry
  asks again. `ApplyOpenCodeHostApproval` is unchanged.
- `Guidance` and `askApprovalPath` give a marked ask the fresh-approval
  reading, with one clause for a tool call: if no prompt appears, the
  operator does it themselves, and a retry is not an approval.

### Tests first

- `internal/planecontract`: both tools marked; the resolver for `force`
  true, false and absent; shell, code and event-triggered creations; a
  plain prompt on each time trigger; unparseable arguments; an absent or
  unknown type.
- `internal/adapter`: `ParseOpencode` sets the mark; the guidance for a
  marked ask carries no retry instruction, and for an unmarked External
  ask still does.
- `internal/engine`: `Evaluate` marks the verdict; a marked ask's retry
  still asks and records no pending approval; host approval still allows
  it; an unmarked External ask is still approved by a retry.
- `test/fixtures/opencode`: the two tools' verdicts are unchanged.

### Docs

A CHANGELOG entry under `## Unreleased`; an amendment to ADR-0015 saying
which calls the inference no longer answers and how the operator approves
them; ADR-0042 decision 5 notes the mark beside the two tools.

## Verification

`gofmt -l .`, `go vet ./...`, `go test ./... -count=1` on Windows; Linux
and macOS via CI. The Engine's approval path changes, so the hook fixtures
run through the real binary.

## Left to the builder

The guidance clause's exact wording, within the model-facing bound; where
the argument reads live so odd JSON stays fail-closed; whether the fixture
for `opencode_worktree_remove` carries `force`, since its verdict is the
same either way.
