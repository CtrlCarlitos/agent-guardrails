# ADR-0015: OpenCode asks are answered by the host permission dialog

> **OpenCode 2:** the model ports; the event shapes changed. V2 publishes
> `permission.asked` (flat fields; the tool callID rides in `source.id`)
> and `permission.replied` `{sessionID, requestID, reply}` — V1's
> `permission.updated` is gone. The plugin correlates both majors'
> shapes ([ADR-0034](./0034-opencode-dual-major-port.md)).

## Status

Accepted (amends ADR-0011; retry inference remains only as fallback)

## Context

ADR-0011 inferred operator approval from an exact retry because opencode's
`tool.execute.before` could only return or throw, and the permission events
were believed uncorrelatable. As of opencode 1.18.31 (verified against the
installed `@opencode-ai/plugin` and `@opencode-ai/sdk` types):

- the `permission.ask` plugin hook intercepts permission evaluation with an
  output of `ask | deny | allow`; leaving `ask` renders opencode's native
  host dialog;
- `Permission` objects carry `sessionID` and `callID`, and are published on
  the event bus as `permission.updated`;
- the human's reply is published as `permission.replied`
  (`{sessionID, permissionID, response}` with `once | always | reject`);
- `tool.execute.before` receives the same `callID`.

## Decision

The host permission dialog is the Approve control. The plugin subscribes to
the event stream and correlates `permission.updated` → `permission.replied`
to the exact `callID`. When `tool.execute.before` fires for a call whose
`callID` the human allowed, the envelope carries `host_approved: true` and
`call_id`; the Engine converts a current Ask into an Allow audited as
`ask-approved-by-host` with the originating rule preserved. Evidence is
in-memory, per-process, and consumed exactly once for that call only.

`host_approved` is set exclusively by our plugin; model-controlled arguments
never reach it, so it holds the same trust class as the plugin-supplied
paths and command. A current Deny is never downgraded regardless of
evidence. Engine asks that produce no host dialog (uncovered by the
declarative floor) fall back to ADR-0011 retry inference with actionable
guidance.

## Consequences

- Approval strength on OpenCode rises from model honesty to a human click,
  for every ask covered by the declarative floor.
- The floor's ask globs now double as dialog coverage; gaps fall back to
  retry inference and should be closed over time.
- ADR-0011's ten-minute memory remains for the fallback path only.

## Amendment 1 — calls the inference does not answer (2026-12-31, #777)

Retry inference cannot tell an operator's "yes" from a model's blind retry.
For two OpenCode tool calls that difference matters, and they now need a
fresh approval, as `RequiresFreshApproval` asks of publication and
deployment on the shell:

- `opencode_worktree_remove` with `force: true`, which discards modified
  and untracked files;
- `automation_create`, unless its action is a plain prompt to a session on
  a time trigger. A shell action is started by the scheduler, outside the
  tool-call path the plugin mediates; a code action or an event watch runs
  unattended too; a prompt to a subagent starts a child session for each
  run. A prompt automation is a prompt later, mediated when it fires, and
  keeps the inference.

The plane contract marks the two tools and resolves the mark against the
call's arguments by exact key, as the host matches them; anything it cannot
read is marked, and so is a case variant or a repeat of a deciding key,
which `encoding/json`'s struct decoding would otherwise fold into one. The
verdict of an ask carries the mark, the inference leaves that ask an ask
and records nothing a retry could cash in, the audit record carries the
mark so that `guardrail explain` prints the same next step, and the
guidance offers no retry. The host dialog is unchanged: `host_approved`
still approves a marked call, so where the host itself prompts, a click is
the approval. Where it does not, the operator does the call themselves,
`git worktree remove --force` for a worktree. An automation has no such
path: the host prompts nothing for the call, and `/automation` has the
model call the same tool, which meets the same ask. #782 tracks an
in-band approval. The plugin still cannot raise a dialog.
