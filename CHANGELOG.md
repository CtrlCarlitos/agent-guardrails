# Changelog

All notable changes to agent-guardrails. Format: one section per release;
within a release, grouped by theme. Breaking changes are called out
explicitly in **Breaking** notes.

## Unreleased

### Adapter
- **Record a pathless read, edit or write in the OpenCode plugin's failure log (#763).**
  When a path tool reaches the plugin's hook without a `path` (or
  `filePath`), the engine denies it with `capability-input-missing` and the
  identical retry usually goes through, which left nothing to investigate.
  The plugin now writes one `pathless tool=<name>` line to
  `plugin-failures.log` when the call arrives: the argument key names, the
  input's shape, the path's type, and whether an earlier call to the hook
  carried the same event object (`eventReused`) or the same input object
  (`inputReused`). Every call is remembered, pathless or not, so the reuse
  the issue describes, an object that an earlier call carried with its path,
  shows on the first pathless sighting. Never a value. An input that
  refuses to be read is recorded as `<unreadable>`, down to a revoked proxy
  on which not even the shape can be read, and the call then goes on as
  before: diagnostics do not change mediation. An input that cannot be
  serialized still fails closed at the envelope, as it always has.
  `TestOpencodePluginV2LogsAPathlessPathTool` drives the V2 hook under node,
  checks the lines, and checks that the engine was reached for every call
  that can be serialized.

### Ownership manifest
- **One ownership record per plane and target (#769).**
  The record's file is now `manifests/<plane>-<digest>.json`, the digest
  taken from the target document's path. Before, there was one per plane, so
  a merge into a second document for the same plane, which is what
  `guardrail sync` does for a repository's own settings, moved the record
  there: the first document then read as "no manifest", the next
  `guardrail setup` re-enabled it, and an adopted rule lost its mark, so
  `plane disable` deleted a rule the operator typed. Each document now
  keeps its own record and disables on it. The record's format is unchanged.
  A record an earlier release wrote as `manifests/<plane>.json` is still
  read for the document it names, and moves to its own file the first time
  that document is saved; one naming another document is left for it.
- **A reconcile adopts what the merge writes, on every plane (#770).**
  `recordOwnership` takes the merged `Fragment` and adopts from it before
  the legacy list, which stays for entries a release retired. On a real host
  that list matched next to nothing: it spelled the binary and the plugin
  by bare name (`guardrail`, `guardrail.js`), where a settings file carries
  the installed absolute paths. Measured on `c6e8a0e`: a reconcile on a
  pre-manifest install or after a cleared state recorded 1 of Claude's 6
  entries (`permissions.allow`), 0 of OpenCode 1's 1, OpenCode 2's two
  permission rules but not `plugins`, and nothing on Codex or Antigravity.
  Doctor read the ownership as clean, and `plane disable` took that one
  Claude entry and nothing elsewhere, leaving every hook group and the
  plugin registered. This release records every entry the merge generates.
  `TestReconcileAdoptsWhatTheMergeWritesOnEveryPlane` covers the five shapes,
  each seeded with the paths production passes: reconcile, clean drift, then
  a disable that removes what Guardrail wrote and leaves the operator's
  entry.
  **Upgrading does not repair a host the earlier reconcile already
  recorded.** Its manifest exists, so `guardrail setup` owes nothing and the
  fixed reconcile never runs. On this release `guardrail plane disable
  <plane>` then `guardrail plane enable <plane>` repairs it: the disable
  clears the record, so the enable owes the reconcile, which adopts every
  entry. `TestPlaneDisableThenEnableRepairsAHostTheReleasedReconcileRecorded`
  runs both steps the way the approval daemon applies them, and on
  `c6e8a0e` fails with 1, 0, 0 and 0 entries recorded against 6, 1, 3 and
  3. Deleting the plane's record file under
  `%LOCALAPPDATA%\guardrail\manifests\` on Windows or
  `$XDG_STATE_HOME/guardrail/manifests/` elsewhere (`<plane>.json`, or
  `<plane>-<digest>.json` once #769 has saved it) and running `guardrail
  setup` is the other route. #776 tracks a repair that runs by itself.
- **An entry this release's reconcile adopts keeps its provenance: `plane disable` leaves it (#766, ADR-0043).**
  `ManifestEntry` gains an optional `adopted` field. A reconcile sets it
  only when it adopts a rule that matches current output, no entry records
  it, and the manifest for that document already records an entry in that
  container: Guardrail was recording there, so the operator had this one
  first. A manifest that records nothing, which is what a plain merge writes
  on a host whose entries predate it, does not count. `applyManifestRemoval`
  leaves a marked entry in place and counts it in `RemovalReport.LeftAdopted`,
  and `DriftFor` no longer reports a marked entry the operator changed as
  missing or edited. An entry Guardrail appended is never marked, and a
  marked record ends when the operator removes its entry, so a rule a later
  merge appends in its place is Guardrail's; with no
  manifest, or none for that container, adoption stays unmarked (#521); the
  no-manifest fallback and `manifestVersion` are unchanged. `guardrail
  doctor`'s own-rule Code Mode line ends "(plane disable leaves it in place)"
  when the next setup would record that very rule as the operator's, and says
  so when it would not.

### Doctor & Engine
- **Close the deferred minors from #762's branch review (#764).**
  `guardrail doctor`'s own-rule Code Mode line now ends with "then run
  guardrail setup so the manifest records it as yours (plane disable leaves
  it in place)": an `execute` rule edited to deny resource `*` matches what
  Guardrail generates, and it is the reconcile re-enable that adopts it
  (#766). `DriftLine`'s stale clause says what an
  approved re-enabling
  does (adopts entries that match current output, removes retired ones)
  instead of "removes the retired floor". `engine.OpencodeCodeModeReason`
  states the host's rule rather than a state the Engine cannot see (502 of
  the 512-rune model-facing bound). `readOpencodeCodeMode`'s malformed
  entries, the two recorded V2 permission entries and the unregistered
  `--mcp` case are each pinned by a test that was watched failing under a
  one-line mutation of the code it guards.

### Plane Contract & Engine
- **A retry no longer approves a scheduled job or a forced worktree removal on OpenCode (#777).**
  An Engine ask on OpenCode is answered by the host permission dialog when
  the host shows one, and otherwise by retry inference: an identical call
  within ten minutes is approved as `ask-approved-by-retry` (ADR-0011), and
  only four `P6` shell rules were exempt. `opencode_worktree_remove` with
  `force: true`, and an `automation_create` that is not a plain prompt to a
  session on a time trigger, so one that runs a shell command or a code
  program, watches an MCP event, or prompts a subagent, now need a fresh
  approval. The plane contract marks them, the adapter resolves the mark
  against the call's arguments by exact key, and a case variant or a repeat
  of a deciding key is marked too; the verdict of the ask carries it, the
  audit record carries it, and the inference leaves that ask an ask. A call
  the contract cannot read is marked. The host dialog still approves such a
  call and the rule ID stays `capability-external`; the guidance and
  `guardrail explain` say to approve in the host prompt or, where no prompt
  appears, that the operator does the call themselves. For a worktree that
  is `git worktree remove --force`. A shell, code or event automation has
  no approval path on a guarded session yet: `/automation` has the model
  call the same tool, so it meets the same ask (#782 tracks one). An
  automation that only prompts a session keeps the retry: that prompt is
  mediated when it fires.
- **Contract OpenCode's own Code Mode tools, listed directly since #760 (#761).**
  `opencodeTools` gains sixteen entries, named as the host registers them
  at v2.4.3: every tool the `opencode` and `automation` namespaces and the
  two generators register unconditionally there. Thirteen are `CapabilityExternal`: a
  per-call operator ask under `capability-external` (ADR-0018), instead of
  an ask as an unclassified native tool. They are the schedulers' changes
  (`automation_create`, `automation_pause`, `automation_resume`,
  `automation_delete`), `generate_image`, `generate_video`, the worktree
  and session movers (`opencode_worktree_create`, `opencode_worktree_remove`,
  `opencode_session_move`, `opencode_session_rename`), and every call that
  reaches an MCP server: `opencode_read_mcp_resource`,
  `opencode_list_mcp_events` and `opencode_list_mcp_resources`. The two
  listers ask the configured MCP servers live on every call and return
  metadata, never a body; they ask because they reach the server, as they
  do on Claude and Antigravity (ADR-0042 decision 5). Three are
  `CapabilitySafeControl` and allow, each a read of what the host already
  holds: `opencode_worktree_list` (the project's worktree table),
  `automation_list` (the calling project's automations, as Claude's
  `CronList` is allowed) and `opencode_models` (the provider and model
  catalog). Under `unknown_tool_posture = "deny"` all sixteen were denied
  before, since the posture governs unclassified tools only; it no longer
  reaches them. The `capability-external` reason names a worktree or
  session location beside an MCP server, scheduler or publication: since
  #761 it is also the reason a worktree removal or a session move is shown.
  Tools a host flag adds to those namespaces are not in the table and ask
  as `unknown-native-tool`. At that tag they are `opencode_artifact_create`,
  `opencode_artifact_read`, `opencode_artifact_update` and
  `opencode_artifact_delete` (`artifacts`), `opencode_session_search` and
  `opencode_session_read` (`sqlite_fts`), and `opencode_session_interrupt`
  (`full_codemode`).
- **Turn Code Mode off at the host on OpenCode 2 so its tools, MCP tools included, are listed directly (#760, ADR-0042).**
  `OpencodeV2PermissionRules` now emits `{"action":"execute","resource":"*","effect":"deny"}` beside the
  `external_directory` ask, so OpenCode stops offering Code Mode and lists Code Mode tools as direct
  tools the plugin mediates. The `execute` deny keeps `capability-deny` as its backstop: its reason is
  `engine.OpencodeCodeModeReason`, and `denyNextStep` tells the agent to call the tool by its direct
  name (`<server>_<tool>`). `guardrail doctor` prints `opencode code mode: off (execute denied)` or
  `on; …` — a problem while on, since the ownership line cannot report an entry no manifest recorded —
  and `doctor --coverage opencode --mcp` prints a `reachability:` line. A configuration with no
  `permissions` key counts as the no-rule state. `guardrail setup` and `plane enable opencode` therefore
  re-enable a registered OpenCode 2 whose permissions lack an `execute` rule, so the repair the line
  names is real. An operator's own `execute` rule is left alone and named. The Code Mode tools OpenCode
  registers unconditionally, listed directly from here on, are contracted by #761.

- **Contract OpenCode's Code Mode `execute` tool under `CapabilityDeny` (#748).**
  `opencodeTools` now classifies `execute` as `policy.CapabilityDeny` instead
  of falling through to `unknown-native-tool`, and `Evaluate` explains that
  Code Mode JavaScript execution bypasses per-call Guardrail mediation so the
  agent should call the underlying tools directly.

### Engine & Adapter
- **Use PowerShell remediation in `P4.credential-print`, set `ShellPowerShell` for OpenCode `bash` on Windows, and allow standalone `$env:NAME` reads (#746).**
  `checkCredentialPrintForShell` now suggests `$env:HOME` instead of `printenv HOME`
  when `powerShell` is true, `ParseOpencode` sets `tc.Shell = engine.ShellPowerShell`
  for `bash` calls on Windows, and `unresolvedPolicyPosition` allows a bare
  `$env:NAME` variable read in PowerShell so non-secret reads run without
  asking `P3.unresolved` while secret-named variables still trigger `P4.credential-print`.

### Adapter
- **Include the rule ID and `guardrail explain` / `guardrail report` hint in `ask` guidance (#749).**
  `Guidance` for `policy.Ask` now appends `Rule ID (<id>). Details: \`guardrail explain\` or \`guardrail report\`.` so agents and operators see both the triggered rule ID and the inspection/reporting commands without reading `audit.jsonl` directly.

### Engine
- **Exempt standalone `git init` scratch repositories under temp roots from `P2.git-worktree-remove` (#750).**
  `containsGitWorktree` now skips `.git` directories inside `systemTempRoots()`
  that belong to a standalone `git init` repository with no `[remote ...]`
  section, no `commondir`, and `!sameRepository`, while continuing to gate
  linked worktrees, same-repository targets, and clones with remotes.

- **Unwrap `wsl` and `powershell`/`pwsh` `-Command` invocations in command analysis (#752).**
  `runnerInner` and `stripAndUnwrap` now recursively analyze the inner
  command behind `wsl` (`--`, `-e`/`--exec`, or positional) and `powershell` /
  `pwsh` (`-Command`), preserving base-policy verdicts across wrapper boundaries.

### Policy & CLI
- **Support `--scope global --ssh` for `guardrail egress grant|revoke` (#751).**
  `guardrail egress grant|revoke --scope global --host ... --ssh` now
  writes and revokes `[egress_allowlist] global` in `waivers.toml`, merges
  those hosts into `Policy.Slots.EgressAllowlist` across repositories, and
  handles global `egress-host-grant` approvals and `OperatorActionSatisfied`.

- **Name pending `guardrail operator trust` on `P6.egress` and `guardrail fetch`, include `RuleID` and non-empty reasons on `fetch` denials, and support `fetch --help` (#747).**
  When a repository overlay already requests a host in `web_hosts` or `egress_allowlist` that has not been trusted yet, `P6.egress` and `guardrail fetch` now point to `guardrail operator trust <repo>` instead of a duplicate `egress grant`, clarify that `guardrail fetch` is also blocked until approved/trusted, print `fetch` denial rule IDs and reasons, and document `[--ssh]` in top-level `guardrail --help`.

### Policy & CLI
- **Resolve local `uds:.../cc-socks/<pid>.sock` `SendMessage` replies against `session-messages` grants and tailor `uds:`/`bridge:` guidance (#744).**
  `resolveLocalClaudePeerMessage` now resolves local `cc-socks/<pid>.sock`
  reply addresses via `~/.claude/sessions/<pid>.json` so granted peer replies
  work without failing first; unresolvable `uds:` targets point to `from-name`
  and `bridge:`/`did:` targets no longer suggest `guardrail session-messages grant`.

### Policy & CLI
- **Add `guardrail session-messages` grant for local peer `SendMessage` and fix non-shell `host-auto-ask-escalated` guidance (#742).**
  `guardrail session-messages grant|revoke|list --to <receiver-repo>`
  authorizes local Claude Code `SendMessage` calls (`recipient_kind == "name"`,
  never `bridge:`/`uds:`/`did:`/URLs) between specific sender and receiver
  repositories via `waivers.toml` without relaxing ADR-0018's
  `outwardReachAsks`, logs `sender`, `receiver`, and `bytes` (never content),
  and warns if the receiver repo has a looser posture. Non-shell denials under
  `host-auto-ask-escalated` now name the observed `permission_mode` and drop
  `! <the exact command>` in favor of `Shift+Tab`.

### Policy & Adapter
- **Authorize Orca's per-chat `ORCA_CHAT_SCRATCH_DIR` and pass `PermittedRoots` in `checkDestinationWrites` (#740).**
  `ParseClaude` now reads `ORCA_CHAT_SCRATCH_DIR` into `ToolCall.PermittedRoots`
  when it resolves to `~/.orca/chat-scratch/<id>` (or `$APPDATA/orca/chat-scratch/<id>`
  on Windows), `checkDestinationWrites` (`cp`/`mv`/`tee`/etc.) and `find` outputs
  consult `ToolCall.PermittedRoots` alongside `Write`/`Edit` and redirects, and
  `ORCA_CHAT_SCRATCH_DIR` is guarded under `P5.unsupervised-child`.

## v0.23.54-dev (2026-12-20)

### Policy
- **Support explicit `*.localhost` wildcard grants in `ValidateWebHost`, `guardrail egress grant`, and `guardrail fetch` (#731).**
  `policy.ValidateWebHost` now accepts `*.localhost` (RFC 6761 loopback,
  still rejecting `*`, `**`, and external domain wildcards like `*.example.com`),
  `operator_action` accepts `*.localhost` in `guardrail egress grant`, and
  `internal/fetch` matches `WebHosts` patterns via `doublestar.Match`.

### Policy & CLI
- **Support `--ssh` (`egress_allowlist`) in `guardrail egress grant`/`revoke`, fix `egress grant --help`, tailor `P6.egress` guidance for non-web tools, and diagnose missing halves in `guardrail explain` (#733).**
  `guardrail egress grant|revoke --scope repo --host <host> --ssh` now writes
  `egress_allowlist` to both `<repo>/guardrail.toml` and `waivers.toml`
  (preserving ADR-0010's two-file handshake); `egress grant --help` prints
  usage; success lines report `scope=` and whether `guardrail fetch / web_hosts`
  or `egress_allowlist` was updated; `P6.egress` guidance for `ssh`/`scp`/`nc`
  points to `--ssh` and notes git over SSH is exempt; and `guardrail explain`
  reports when only one of `guardrail.toml` or `waivers.toml` lists a host.

### Policy
- **Allow read-only `--help`/`-h` on guarded `guardrail` subcommands, gate out-of-repo `sed -i`, and name the offending fragment in `P3.unresolved` (#732).**
  `P5.self-config` no longer denies `guardrail <subcommand...> --help|-h` when
  no flags precede the help flag; `sed -i` out-of-repo writes now ask under
  `P1.out-of-repo-write` consistently with redirects; and `P3.unresolved`
  reasons include the offending statement fragment in compound commands.
- **Gate recursive deletes (`rm -rf`, `find -delete`, `Remove-Item -Recurse`) targeting a git repository or linked worktree under temp roots (#729).**
  Deleting a directory that has a `.git` entry or directly contains one now
  asks under `P2.git-worktree-remove` instead of passing through the temp-root
  exemption, matching `git worktree remove`.

### Delivery
- **Surface `delivery status` contract warnings, `mergeable_state` / `draft` reasons, and plan-gated ruleset remedies (#730).**
  `guardrail delivery status` now probes the repository's live merge methods
  and branch rulesets (warning without failing when offline or misconfigured),
  `delivery.Inspect` names why a PR is not green and mergeable
  (`draft`, `state=...`, `mergeable_state=...`), and `delivery check`/`finish`
  reuse `enable`'s remedy when GitHub returns HTTP 403 on `rules/branches/`.

### Testing
- **The repo's session-scratch ignore list is pinned by a test (#724).**
  `test/gitignore_test.go` runs `git check-ignore` for the repo-root
  scratch directories (`tmp/`, `graft/`, `.worktrees/`, `dist/`,
  `.probe-tmp/`), so a `.gitignore` rewrite cannot silently drop the
  protection that keeps a session's `git add .` from committing plane
  scratch — 176 untracked screenshots sat under `tmp/` on 2026-11-24, and
  `/tmp/` now joins the ignore list next to `/graft/` (the #48 lesson).

### Policy
- **Fix (#686): the `P5.self-config` denial says what a `.claude` folder
  outside the repository is.** A write to a `.claude` folder that is neither
  in the session's repository nor in a home directory was reported as "the
  agent's own guardrail/shell config". It is now reported as a Claude Code
  project configuration folder, with the reason it is protected: a session
  started in that directory loads it. The verdict is unchanged. Project
  settings there can turn off user-level hooks, and project skills and
  commands can run shell commands without a prompt, so the folder stays a
  hard deny wherever it is.
- **Fix (#686): a home directory is recognised by its written path as well
  as its resolved one.** On macOS `/home` resolves to
  `/System/Volumes/Data/home`, so the wording check that read only the
  resolved path stopped seeing `/home/<user>` as a home and gave `~/.claude`
  the project-folder wording. The home check now reads both spellings; the
  repository check keeps using the resolved path, because a path as written
  may be relative or in another dialect than the repository root.
- **New rule `P5.unsupervised-child` (#722): a session cannot start an
  agent host that would run without Guardrail's hook.** A child started the
  ordinary way (`claude -p "…"`, `codex exec "…"`, `opencode run "…"`,
  `agy -p "…"`) loads the same user settings and hook, and stays allowed.
  Every form that leaves them out was allowed too. Now denied: Claude
  Code's `--bare`, `--restricted`, `--setting-sources` without `user`, and
  `--settings` that names a file or sets `disableAllHooks` or `env`;
  Codex's `--ignore-user-config`, `--profile`, `--disable` and `-c` for
  any key but the model ones; Antigravity's `--settings`; and a launch
  preceded on its command line by a variable the host or its hook finds
  its settings through being set or cleared (`HOME`, `USERPROFILE`,
  `APPDATA`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `PATH`,
  `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `OPENCODE_CONFIG*`, `GUARDRAIL_*`),
  inline, through `env`, `export`, cmd's `set` or PowerShell's `env:`
  drive — a variable set after the launch never reaches the child, so
  that stays allowed. The host is recognised through Windows shims,
  package wrappers, nested shells and launchers such as `Start-Process`.
  Text that only mentions a flag or a variable, such as a prompt or a
  commit message, is not a launch. The rule has its own ID so waiving
  `P5.self-config` does not waive it. Not covered: a launch from a script
  file or an interpreter's code.

## v0.23.53-dev (2026-11-24)

### Delivery
- Keep waiting on the exact PR head when GitHub reports `UNSTABLE` and a
  check is still running, even after the required checks pass (#720).

## v0.23.52-dev (2026-11-24)

### Delivery
- Allow guarded sessions to run the read-only `delivery check` command,
  including `--wait`, while keeping repository authorization changes
  operator-only (#718).

## v0.23.51-dev (2026-11-24)

### Delivery
- Add a read-only check and a bounded wait for the exact pull request head.
  Resume verified delivery with the same head and worktree (#714).
- Preserve dirty worktrees and unpublished commits during cleanup (#710).

### Codex
- Document local revision checks, Council worktree cleanup, and how to tell
  sandbox escalations from Guardrail approvals (#709).

### Windows
- Resolve existing sandboxed paths through a metadata-only handle when
  standard symlink resolution is denied. Preserve physical path checks
  in adversarial fixtures, repository discovery, and delivery (#715, #716).
- Run the full Go suite inside the Codex sandbox using disposable Git,
  browser, and Antigravity fixtures (#716).

## v0.23.50-dev (2026-11-22)

### Codex
- Allow the exact Council `git rev-parse HEAD` probe inside the literal
  Windows Git Bash wrapper and identify unresolved Git environment context
  in refusals (#705).

## v0.23.49-dev (2026-11-22)

### Codex
- Read fixed PowerShell version and Git discovery properties in one call,
  and evaluate the literal Git Bash call-operator wrapper on Windows (#702).
- List pending Codex exact-action approvals from an interactive operator
  terminal with `guardrail approvals list --records` (#700).
- Allow the native notification tool that sends an update to the user in the
  current Codex conversation (#698).

## v0.23.48-dev (2026-11-22)

### Codex
- Windows shell-proof refusals identify the failed transcript check, including
  missing or unreadable files, missing shell tags, and mismatched session
  metadata during session lookup (#685).
- Standalone PowerShell version and edition probes run when the shell is
  proven. Codex approval refusals include the policy rule ID (#694).
- Shell parse refusals now show `tokenize-failed`, the parser's finding, and
  concrete ways to continue on a plane without a PreToolUse approval prompt.
  Unsupported connector tools explain that their refusal is by design (#690).

### Policy
- **Fix (#683): PowerShell file cmdlets and Unicode-dash parameters are read as
  PowerShell reads them.** A file cmdlet's bare operand was not treated as a
  path, so `Get-Content .env`, `gc .env`, `type .env`,
  `Select-String FAKE .env` and `Copy-Item .env copy.txt` were allowed while
  `cat .env` and `Get-Content .\.env` were denied as `P4.secret-path`. For
  `Get-Content`, `Select-String`, `Copy-Item`, `Move-Item`, `Rename-Item`,
  `Format-Hex`, `Import-Csv`, their aliases and `type`, every word that is
  not a parameter name is now a path candidate, including array elements.
  Parameters written with an en dash, em dash or horizontal bar, which
  PowerShell accepts, were not read as parameters:
  `Remove-Item –Recurse –Force` outside the repo was allowed instead of
  denied as `P1.rm-rf`, and `pwsh –EncodedCommand` was not asked.
  **Behavior change:** a word that is not a path but is spelled like a
  secret is now denied for these cmdlets, for example
  `Select-String .env notes.txt` (searching for that text) and
  `Copy-Item .env.example .env`; the second already matched
  `cp .env.example .env`. Not covered: a path arriving by pipeline
  (`'.env' | Get-Content`), other Windows readers such as `findstr` and
  `certutil`, wildcards, and variables.

### Decisions
- ADR-0041 proposes treating secret-shaped bare operands as path candidates
  across commands (#687).

### Testing
- **Linux Claude Code acceptance (#92).** `test/acceptance/harness.py --host
  claude` runs the Claude Code lifecycle in an isolated home: checksummed
  install and update, hook registration, fake-secret denials through `Bash`
  and `Read`, a native permission ask, the prompt-mode egress approval with
  its retry and refused replay, disablement that keeps user settings, and
  `recover claude-settings`. Fixture records must leave `selftest
  --evidence claude` shut. The opt-in `--live` stage needs credentials in
  the isolated home and reports `operator_assisted` without them. The
  compatibility matrix now records Linux Claude Code as enforced and
  observed, from real-session audit records on a Linux host.
- **Linux opencode acceptance and live runtime evidence (#92).**
  `test/acceptance/harness.py --host opencode` runs the opencode lifecycle
  in an isolated home: checksummed install and update, plugin registration
  for the installed opencode major, fake-secret denials through `bash` and
  `read`, the ask and host-approved envelopes, the prompt-mode egress
  approval with its refused replay, disablement that keeps user plugins and
  settings, and `recover opencode-config`. The opt-in `--live` stage runs
  `opencode run --standalone`; on opencode 2.3.2 it observed an allowed
  read and a `P4.secret-path` denial in one real session. The
  compatibility matrix now records Linux opencode as enforced and observed.
- **Windows OpenCode acceptance and live runtime evidence (#92).** On
  Windows, `test/acceptance/harness.py --host opencode` runs the OpenCode
  lifecycle in a disposable profile: checksum-verified `install.ps1` install
  and update, the ADR-0034 plugin wiring, fake-secret denies, host-approved
  operator actions with unapproved refusal and replay refusal, disablement
  and `recover opencode-config`. The opt-in `--live` stage ran
  `opencode v2.3.2` with `run --standalone`; the session was denied the fake
  `.env` read and allowed the marker file. The harness isolation check now
  also watches the real `opencode.json` and plugin artifact.
- **Windows Claude Code acceptance (#92).** On Windows,
  `test/acceptance/harness.py --host claude` runs the Claude Code lifecycle
  in a disposable profile: checksum-verified `install.ps1` install and
  update, hook registration, fake-secret denials through `Bash`, `Read` and
  `PowerShell`, a native permission ask, and the prompt-mode egress
  approval. Disablement and `recover claude-settings` go through the
  host-ask ticket, with the unapproved and replayed commands refused. The
  opt-in `--live` stage reports `operator_assisted` without credentials in
  the isolated profile; no harness-driven live session is claimed.
- **Fix (#678): Antigravity acceptance stops overclaiming and cleans up after
  itself.** `approval_retry` required the pre-hook to allow `guardrail fetch`
  after the grant, but the hook allows that command for any host, granted or
  not. Both Antigravity adapters now require the fetch command itself to
  refuse the probe host as unapproved before the grant and not after. The
  Windows adapter exits `77` in an elevated shell, where `install.ps1` would
  add a Defender exclusion for the disposable binary, and its User Path
  restore now broadcasts the change to running programs.
- **Fix (#677): the acceptance unit suite runs green on a non-elevated
  Windows account.** The symlinked-credentials refusal is its own test and
  skips, saying the case is not covered, where the account cannot create a
  symlink. The other credential refusals no longer depend on it.
- **Regression pin (#691): the Windows field-report worktree shapes.**
  `cmd/guardrail` seeds the exact audit-recorded commands from the
  2026-11-22 field report — `git worktree add --detach` with a
  forward-slash absolute Windows path and a trailing commit-ish, then the
  matching `git worktree remove` under Claude Code's default, `auto` and
  `bypassPermissions` permission modes — and asserts the ADR-0039
  same-session provenance allow in all three. The report's ask/deny rows
  came from a `v0.23.45-dev` install that predates #638 entirely; current
  builds must keep matching these shapes.

### CLI
- **Fix (#691): `guardrail --version` answers like `version`.** The deny
  guidance asks an agent to report "your guardrail version", and the
  conventional `--version` spelling answered "unknown subcommand". It now
  prints the same line as `guardrail version`, as a hidden alias like
  `-h`/`--help`.

## v0.23.47-dev (2026-11-21)

### Policy
- **Fresh approval for consequential shell actions (#234).** Publication,
  deployment, remote cluster mutation, and cloud mutation asks keep their
  rule IDs and require fresh operator approval. Night mode, command grants,
  Overlay waivers, and inferred OpenCode retry approvals no longer satisfy
  these asks. A host-confirmed OpenCode approval still applies to its call.

### CLI
- **Feature (#131): `guardrail operator trust` / `untrust` repository Overlay
  snapshots.** Adds interactive-terminal-only `guardrail operator trust
  [repo-path]` and `guardrail operator untrust [repo-path]` to bulk-authorize
  (or revoke) a repository's current `guardrail.toml` loosening requests
  (`egress_allowlist`, `web_hosts`, `waive`, exact `secret_allow` globs, and
  exact `audit_log` path) as a single `[<repo>.trust]` snapshot in
  `waivers.toml` under one approval ceremony (respecting ADR-0033: terminal
  `[y/N]` in prompt mode, brokered `operator-trust-set` WebAuthn in passkey
  mode). Preserves existing manual `waivers.toml` grants, `delivery`, and
  command grants without breaking migration; never authorizes fail-closed
  backstops (`tokenize-failed`, `panic-recovered`, `P3.unresolved`), egress
  wildcards (`*`, `**`), or invalid web hosts. Subsequent `policy.Merge` calls
  honor trusted entries and drop new PR additions with `not in trust snapshot`
  guidance, and `guardrail doctor` displays the `overlay trust:` diff
  (authorized, new, removed).
- **Feature (#110): unified `guardrail status`, `proof.json` proof record, and
  single SessionStart posture line.** Consolidates plane lifecycle registration,
  floor drift, coverage drift, and selftest pass into one per-machine proof
  record (`$XDG_STATE_HOME/guardrail/proof.json` on Unix,
  `%LOCALAPPDATA%\guardrail\proof.json` on Windows) keyed on Guardrail version,
  runtime version, and settings-file SHA-256 hash, migrating existing
  `selftest-passed` markers and coverage caches seamlessly. Adds
  `guardrail status [--json]` (one proof line per plane plus doctor's verdict
  line, exiting `1` when unproven or unhealthy, `0` when proven and healthy,
  `2` on usage error; `doctor` remains the long form). Replaces Claude
  SessionStart's separate coverage-drift and selftest nudges with one
  consolidated `guardrail: unproven for … — run guardrail status` line that
  stays silent once proven and fails open on unreadable state. Updates
  `recordSelftestPass` (used by `selftest`, `setup`, and `update`) to write
  `proof.json` alongside the legacy marker, and aligns `selftestMarkerPath`
  with Windows `LOCALAPPDATA`.

### Diagnostics
- **Feature (#82): `guardrail tail` (and `guardrail audit --follow`) live
  decision stream.** Streams new records from `audit.jsonl` in real time across
  20 MB segment rotations without holding an open handle between polls (so
  rotation renames stay safe on Windows and POSIX). Supports `--format
  compact|json`, `--plane <name>`, `--verdict allow|ask|deny|complete`,
  `--lines N` (`-n N`) to replay recent matching records across segments, and
  `--path <file>`.

### Engine
- **Fix (#151): close ADR-0039 worktree-provenance compound-command, `-C`, and
  redirection bypasses; record fail-open inventory sweep.** Tightens
  `cmd/guardrail/provenance.go` so session-created worktree provenance relaxes
  only a single, simple, un-redirected, assignment-free, static-literal
  `git [-C dir] worktree remove [-f|--force] [--] <path>` command resolved
  against its effective `-C` directory (blocking compound smuggling such as
  `git worktree remove <own> && git branch -D main` or `&& git worktree remove
  <other>`, redirections, env overrides, and cross-repo `-C` mismatches), wires
  provenance before daemon audit recording for parity, and archives the
  complete `#151` fail-open sweep in
  `docs/evidence/2026-11-21-fail-open-inventory-sweep.md`.
- **Feature (#83): scoped night mode (`--scope global|repo|session`).**
  `guardrail night on` now supports `--scope repo` (targeting the current git
  repository or `--repo <path>`, matched via `pathutil.Same`) and `--scope
  session` (targeting `--session <id>` or `GUARDRAIL_SESSION_ID`), in addition
  to the default `global` scope. Hooks evaluate `nightState.Matches(repoRoot,
  sessionID)` before relaxing routine asks or showing night banners, leaving
  other repositories and daytime sessions at full rigor while preserving
  external-tier asks per ADR-0018.

### Adapters
- **Fix (#649): contract Antigravity `agy 1.5.x` native tools (`read_file`,
  `write_file`, `edit_file`, `run_workflow`, `swarm`).** Live Linux acceptance
  testing against `agy 1.5.13` surfaced five native tools absent from
  `internal/planecontract/antigravity.go`: `read_file` (`CapabilityReadDiscovery`),
  `write_file` and `edit_file` (`CapabilityMutation`, added to
  `AntigravityPostHookMatcher` alongside legacy IDE/CLI tools so secret-path
  hard-denies and `PostToolUse` recipes apply), plus `run_workflow` (ADR-0019
  opaque Python meta-dispatch) and `swarm` (ADR-0013 unproven child mediation
  and workspace deletion) as fail-closed `CapabilityDeny`.

### Tooling & Docs
- **Docs (#103): re-audit `docs/stability-policy.md` against `main` (`347c00b`)
  and pin drift checks in CI.** Updates the stability policy with all additive
  stable CLI and Operator config surfaces (`status [--json]`, `tail`, `audit
  --follow`, `report`, `delivery`, `operator trust|untrust`, `night on --scope`,
  `gen-config`/`sync --major`, `[<repo>.delivery]`, `[<repo>.trust]`), documents
  ADR-0035 auto/bypass ask escalation and `proof.json`/human-output boundaries,
  clarifies Experimental-plane coexistence in `v1.0.0`, and enforces schema/doc
  alignment in CI via `test/docs_stability_test.go`.
- **Docs (#114): `docs/evidence/` in-tree empirical findings directory.** Adds
  `docs/evidence/README.md` (fixed six-section template: Claim, Context, Method,
  Observation, Consequence, Links) seeded with six primary-source empirical
  findings (update in-process selftest hop `#58`, Claude `REPL`/`JavaScript`
  mediation probe `#60`, Windows UTF-8 BOM and launcher/shim `#66`, Windows
  PowerShell cmdlet & host shell-reporting boundary `#66`/`#501`, macOS `/tmp`
  symlink and path aliases `#68`, and Windows 11 `agy 1.5.11` live acceptance
  proof `#652`), links ADR-0019 to the extracted REPL evidence file, points
  `CONTRIBUTING.md` and `.github/pull_request_template.md` at `docs/evidence/`,
  and enforces file naming, heading order, and index completeness in CI via
  `test/docs_evidence_test.go`.
- **Docs (#96): multi-agent handoff and review-closure protocol.** Adds
  `docs/multi-agent-handoff.md` (required vs optional handoff fields, branch
  owner conflict-resolution rule, explicit-file staging reminder,
  originating-reviewer closure mapping, copyable handoff template,
  finding-to-resolution example, PR checklist, and concurrent-cycle trial
  notes), adds `.github/pull_request_template.md`, cross-links the protocol
  from `CONTRIBUTING.md` and `docs/OPERATIONS.md`, and verifies structure and
  links in CI via `test/docs_handoff_test.go`.
- **Feature (#102): pre-push branch-trap check (`scripts/check-branch.sh` and
  `scripts/check-branch.ps1`, wired to `make check-branch`).** Detects branches
  that are already merged or squash-merged into the base ref (direct ancestor,
  deleted `[gone]` upstream tracking branch, single-commit patch-ID matches via
  `git cherry`, and multi-commit squash-merge commits via synthetic squashed
  trees) — including new commits accidentally added on top of a squash-merged
  branch — and prints exact `git checkout -b` and `git cherry-pick` recovery
  commands. Safe to install directly as `.git/hooks/pre-push`.
- **Feature (#84): multi-agent worktree cleanup tooling, partial-removal guard,
  and teardown protocol.** Adds `scripts/worktree-clean.sh` (wired to
  `make worktree-clean`) and `scripts/worktree-clean.ps1` to prune merged or
  detached linked worktrees (preserving unmerged branches), retry once on
  transient removal failures, detect `.git`-less partial-removal remnants under
  `.worktrees/` and `.claude/worktrees/` with exact operator cleanup commands,
  and remove orphans on explicit `--prune-orphans`/`-PruneOrphans`. Updates
  `testenv.IsNestedCheckout` to skip directories under `.worktrees/` and
  `.claude/worktrees/` even after a partial Windows removal deletes `.git`,
  adds `/.claude/worktrees/` beside `/.worktrees/` in `.gitignore`, and
  documents the multi-agent worktree lifecycle and Windows recovery protocol in
  `docs/OPERATIONS.md`.

### Engine
- **Refactor (#109): centralize path identity in `pathutil.Canonical`.**
  Introduces `pathutil.Canonical` (absolute path preserving `symlink/..`
  order, symlink and Windows 8.3 short-path expansion through the deepest
  existing ancestor, cleaned, slash-normalized, and case-folded on Windows
  and macOS) alongside `Same`, `Within`, `WithinStrict`, `CanonicalWithin`,
  and `NormalizeLexical`. Wires operator-grant repo matching and key
  resolution (`waivers.toml`, web-host allowance transactions), approval
  ticket directories, Windows daemon image identity, worktree provenance
  (ADR-0039), `explain` repo matching, delivery worktree validation, MCP
  directory matching, repo-root discovery ceilings, overlay `safe_roots`
  containment, and engine temp-root/containment helpers through one
  implementation, backed by cross-OS table tests and Windows 8.3 short/long
  path tests (`internal/pathutil` added to CI's `windows-shaped tests`).

### Testing
- **Linux Codex acceptance and authenticated runtime evidence (#92).** Adds
  `make acceptance-linux-codex` for the isolated lifecycle and opt-in live
  checks. Codex 0.170.0 honored the tested local Bash allow and fake-secret
  deny, with matching session evidence. Linux Antigravity live enforcement
  was also observed on `agy 1.5.13`.
- **Native Codex review and delegation boundary (#587, #668).** Native
  review honored the tested shell verdicts. Spawn admission stayed blocked
  because child tool mediation remains unproven. The reviewer preflight
  directs Codex sessions to review inline.
- **Refactor (#107): shared embedded selftest fixture directory (`internal/selftestfixtures`).**
  Migrates all selftest probes (including Windows drive-lettered Claude variants
  and host-shaped Codex probes) out of Go literals in `cmd/guardrail/` into
  `internal/selftestfixtures/fixtures/<plane>/` (`expected.json` + compact JSON
  payloads, with `windows/` platform override/extension directories selected at
  load time by `runtime.GOOS`), consumed by both `guardrail selftest` (which now
  reports `selftest: all probes passed — runs every recorded fixture (N)` with
  `N` counted from the embedded directory) and `test/selftestfixtures_contract_test.go`.
- **Feature (#95): documentation example and relative-link verification in CI.**
  Adds `test/docs_examples_test.go` (wired to `make docs-test` and run on Linux,
  macOS, and Windows CI): parses `guardrail.toml.example` and Markdown Overlay /
  Operator config snippets directly from `README.md`, `docs/operator-config.md`,
  `docs/getting-started.md`, `docs/operator-approvals.md`, and
  `docs/adr/0009-recipe-scope.md` through the real policy loaders and verifies
  key verdicts in `engine.Evaluate`; executes the verbatim POSIX `sh` install
  snippets from `README.md` and `docs/getting-started.md` against local
  `httptest` fixtures with isolated `HOME`/`PATH`, both `sha256sum` and `shasum`
  backends, and negative checksum/missing-`SHA256SUMS` cases; AST-validates the
  Windows PowerShell install snippets when `pwsh` is available; checks every
  relative Markdown link and heading anchor across `README.md` and `docs/`;
  fixes the published POSIX install snippets in `README.md` and
  `docs/getting-started.md` so a missing `install.sh` line in `SHA256SUMS` fails
  closed on macOS (instead of swallowing `grep`'s exit code in a `set -eu`
  pipeline); and syncs `README.md`'s Go version badge and source-build note with
  `go.mod` (Go 1.26).
- **Feature (#92): Windows + Antigravity (`agy`) platform acceptance target.**
  Extends `test/acceptance/` with `windows_antigravity.py` (dispatched
  automatically by `harness.py --host antigravity` on Windows and wired to
  `make acceptance-windows-antigravity`). Exercises the full Guardrail lifecycle
  inside an isolated Windows profile (`USERPROFILE`, `APPDATA`, `LOCALAPPDATA`,
  `ANTIGRAVITY_APP_DATA_DIR`, `XDG_*` stripped, `HKCU\Environment\Path`
  snapshotted and restored): `install.ps1` checksum-verified local install and
  update, ADR-0033 prompt-mode enrollment posture, enablement, hook trust /
  `doctor` / `selftest`, `view_file` + `read_file` harmless secret denies
  (`P4.secret-path`), ADR-0033 host-ask approval/retry + replay refusal,
  disablement with user-config preservation, corrupt `hooks.json` recovery with
  backup verification, real-home + registry isolation verification, and opt-in
  `--live` Windows `agy -p` mediation. Adds 6 cross-OS unit tests to
  `test/acceptance/test_acceptance.py` and extends `IsolationGuard` to watch
  Windows `AppData/Roaming/guardrail/waivers.toml`.
- **Feature (#92): reusable platform acceptance harness, starting with
  Antigravity (`agy`) on Linux.** `test/acceptance/` runs the Guardrail
  lifecycle in a disposable isolated `HOME`/`XDG_*`/`ANTIGRAVITY_APP_DATA_DIR`
  root — install (`install.sh` checksum-verified local release), enrollment
  posture, enablement, hook trust/`doctor`/`selftest`, harmless secret deny
  (`P4.secret-path`), ADR-0033 prompt-mode approval/retry (`host-ask` ticket
  consumption + replay refusal), local release update, real-PTY disablement
  with user-config preservation, real-PTY `recover antigravity-hooks` with
  corrupt-file backup, and real-home isolation/cleanup verification — plus an
  opt-in `--live` stage that invokes real `agy -p` inside the isolated home.
  Per-stage statuses cleanly distinguish `pass`, `fail`, `unsupported`
  (ADR-0008 declarative floor), `operator_assisted` (WebAuthn passkey ceremony
  and unauthenticated `--live`, never simulated), and `skipped`, and `report.json`
  sanitizes paths/secrets and never claims universal mediation.

## v0.23.46-dev (2026-11-19)

### CI
- **Hardening (#621): every test step carries a 14-minute timeout.** The
  macOS `test` job has twice hung to an external cancellation at exactly
  15m01s with logs unretrievable (#621's two sightings). A step-level
  timeout fires first: the step *fails* with an annotation and its logs
  survive, turning the next sighting into a diagnosable failure instead of
  a silent cancel. The `test` job also gains a 20-minute job-level net, and
  `windows-portability`'s full-suite step the same 14-minute bound. No
  step names, packages, or filters changed (the visibility contract tests
  stay green).

### Engine
- **Feature (#630, ADR-0039): a session may remove the worktree it
  created.** `git worktree remove [--force] <path>` stops asking when the
  audit log holds a same-session, allowed-or-asked `git worktree add` for
  the exact same path (canonicalized; case-insensitive on Windows), within
  24 hours. The allow's reason names the creating command and timestamp, so
  `guardrail explain` shows the evidence. Everything else keeps today's
  ask: another session's worktree, a different path, a denied creation,
  expired evidence, unreadable audit — and the allowance is
  location-agnostic, applying identically to worktrees inside the repo and
  outside the root. v1 is worktrees only; compose projects, branches,
  `rmdir` and force-push stay gated pending trustworthy creation records.
- **Fix (#629): a literal inline interpreter program is not downloaded code.**
  `curl … | python3 -c 'import sys,json; …'` — the ordinary way to pick fields
  out of a downloaded JSON body — was denied as `P6.download-pipe-shell`.
  The rule now carves out an interpreter whose program is a **local literal
  argument** (`python -c`/`-m`, `perl`/`ruby`/`node -e`, the shell family's
  `-c`): the downloaded bytes reach it only as stdin data, the same data seat
  as `curl | cut`. Substituted programs (`-c "$(cat …)"`, `-c "$PROG"`),
  bare interpreters reading their program from the pipe (`curl | python3`,
  `python3 -`), heredoc-fed programs, and every PowerShell shape
  (`-Command`, `iex`) still deny — the carve-out is fail-closed outside the
  literal forms, inside ADR-0012's static boundary.

### Guidance
- **Fix (#631): the `gh pr merge` ask names the sanctioned route.** The ask
  said only "merges into the target branch under the operator's token"; it
  now also says that `guardrail delivery finish --pr <N> --head <sha>` is
  the sanctioned agent route once the operator has enabled repository
  delivery, so a green mergeable PR stops becoming a manual merge for lack
  of a pointer (#616 §7). The runbook gains an "Approvals from a phone or
  remote session" section: the `!` hand-off line does not execute from a
  mobile session, and what works instead (#616 §6).
- **Fix (#616): deny texts keep their essentials inside the model bound.** A
  long reason used to push everything after it past the 512-rune cut, so the
  agent lost exactly the rule ID and the what-to-report/next-step tail. The
  model-facing deny now steps the report boilerplate down (full → short →
  minimal) so the rule ID and the rule's own next step always survive, and
  only then trims the reason. `tokenize-failed` asks name the parser's
  finding (for example `1:6: reached EOF without closing quote`) instead of
  a bare "could not parse shell command" — the missing half of #491, which
  already names unresolved words on the P3 path.
- **Fix (#616): the egress grant names its addressee.** The P6 egress deny
  told the agent to run `guardrail egress grant` "yourself"; on a host whose
  permission mode auto-approves asks, running it denies (ADR-0035), so the
  recommendation looped. On those hosts the deny now hands the grant to the
  operator directly (`! <grant>` on Claude, their terminal elsewhere), and
  the fetch/egress continuations and the session-start posture say who acts
  on each host kind. Default-posture denials keep #125's run-it grant
  unchanged.

### Delivery
- **Fix (#616): delivery is discoverable.** `guardrail delivery --help`
  prints the operations and `enable`'s flags (it answered `unknown delivery
  operation`); a bare `guardrail delivery` and an unknown operation print
  the same usage; a disabled `status` names the exact enable command; and
  the no-terminal refusal for `enable`/`revoke` says to run the named
  command in a separate terminal. The engine no longer treats the help
  spellings (or a bare `guardrail delivery`, which only prints usage) as
  `P5.self-config`: help is read-only, only `enable`/`revoke` change
  posture, and any trailing word after help still denies.
- **Fix (#616): `delivery enable` validates the repository contract before
  authorizing.** Enable now refuses a repository whose merge settings
  contradict the single authorized method — naming the repository's enabled
  methods and the remedy (restrict it to the authorized method, or authorize
  the one it allows) — and fails closed where the base branch's rulesets
  cannot be read, surfacing the real status and message (the free plan's
  `HTTP 403 Upgrade to GitHub Pro …` used to reach `finish` as a misleading
  "check authentication" wrap): delivery proves required checks through
  branch rulesets, and there `mergeable_state=clean` proves nothing.
  `finish`'s method-mismatch rejections name both sides and say nothing was
  changed, and API errors now carry gh's own message.

### Approvals
- **Fix (#538): the `[y/N]` question also reaches a piped stdout.** A wrapper
  that gives the child its own hidden console (`CreateNoWindow`, the Windows
  dotfiles' installer launcher) leaves #419's console copy invisible while
  stdout is the one channel the operator watches: `install.ps1` hung at
  `Approve register guardrail on planes …` with the prompt on a console
  nobody could see and the process waiting on an answer forever (reproduced
  against main in that exact topology). When stdout is not the terminal,
  the question is now also written there as a complete line — `Approve …?
  [y/N] (answer in the terminal running this command)` — before the run
  waits for the answer, so every line-buffered forwarder (Tee-Object,
  chezmoi) carries it. A bare run in a console still prints the prompt
  once.

### Diagnostics
- **Chore (#529): removed the unwired hook-latency summarizer.** #589 replaced
  doctor's pooled `hook latency` line with the version-grouped opt-in timing
  report but left the old summarizer behind with zero callers. Removed the
  dead `hookLatencyLine`/`printHookLatency` and their test; `percentile` and
  the audit stamping (#456) are unchanged and still serve the new report.

## v0.23.44-dev (2026-11-16)

### CLI
- **Feature (#606): repository-authorized delivery.** The operator enables
  bounded delivery once with `guardrail delivery enable`; agents then merge an
  exact green PR head and clean proven redundant task resources without three
  separate action grants. Authorization is machine-owned, revocable, identity-
  bound and shared by linked worktrees. CI-control changes, failed proofs and
  valuable work remain blocked; arbitrary merge/delete commands and host-auto
  Ask escalation are unchanged.

### Operator
- **Fix (#593): enrollment state is no longer contradictory.** After a fresh
  install, the bootstrap said `no operator enrolled`, and then
  `guardrail operator enroll` refused with `initial enrollment requires no
  enrolled credentials`. Guardrail had enrolled nobody: only a completed
  ceremony writes credentials, which a clean-slate sandbox test confirms.
  `enroll`, though, printed that refusal both when credentials existed and
  when the store could not be read. It now names the state:
  - an enrolled store gives `already enrolled (N authenticators in <path>)`
    with `add-authenticator` / `recover-reset` (exit 2);
  - an unreadable store gives `cannot read the operator credential store …
    enrollment state is unknown` (exit 1).
  `guardrail doctor` prints `operator enrollment: none | N authenticators |
  UNKNOWN (…)` in every approval mode, not only passkey mode. UNKNOWN counts
  as a problem, and an unreadable store is never reported as `no
  authenticator enrolled`.

### Guidance
- **Fix (#605): the escalated deny names the cheapest handoff.** On an
  auto/bypass host, an ask becomes `host-auto-ask-escalated` (ADR-0035). Its
  guidance said only "ask the operator to run this exact action in their
  terminal". On Claude Code it now gives the operator one line,
  `! <command>`, which runs the command as them inside the session. The
  command is quoted when it is 48 characters or fewer. The guidance also says
  that the same call is an ask in default permission mode. opencode,
  Antigravity and Codex keep the terminal sentence. An unresolvable command
  (`P3.unresolved`, `tokenize-failed`) is usually read-only, so its escalated
  deny now leads with making it resolvable: separate literal commands, a loop
  in a script file, no `$(...)` or `$LASTEXITCODE` interpolation. Handing it
  to the operator comes second. The deny's next step no longer contradicts the
  handoff with "involve the operator only if this exact step is required", and
  the rule ID now stays within the 512-character model-facing limit.

### Installer
- **Fix (#605): no stale `plane enable` step during an installer update.**
  The installers run `guardrail update`, whose last step is the new binary's
  `next`, and then `setup`. The update's block was computed before `setup`
  re-enabled the plane, so it told the operator to enable a plane the same
  run then enabled. `install.sh` and `install.ps1` now run the update with
  `GUARDRAIL_NEXT_DEFERRED=1`. With that set, `next` and the doctor fallback
  print nothing, and the steps still owed come from `setup` (or the final
  `next` with `--no-setup`) after the state has changed.

## v0.23.42-dev (2026-11-15)

### CLI
- **Removal (#531): the allow-baseline is retired.** This is an operator
  ruling. `guardrail allow-baseline` (and its `--json` and `--check` forms)
  is gone, along with `docs/allow-baseline.md` and doctor's
  `claude allow list: N of 43 baseline rules present` line. The hook already
  enforces everything the list could mirror (ADR-0028, 2026-11-15 update). An
  operator who never merged the list no longer sees a line that read like a
  security gap. Guardrail no longer reads `permissions.allow`, and
  `permissions.deny`/`ask` handling is unchanged. **Breaking:**
  `allow-baseline` was a stable operator command, and it is removed without a
  deprecation release (recorded in `docs/stability-policy.md`). It now exits 2
  as an unknown subcommand. **Migration:** nothing to do. Rules already merged
  into your `~/.claude/settings.json` are yours: keep them or remove them.
  Scripts or console filters that match the doctor line or call the command
  should drop it.

## v0.23.41-dev (2026-11-15)

### Diagnostics
- **Feature (#530): explicit opt-in phase timing.** Set `GUARDRAIL_TIMING=1`
  on hosts and the daemon to collect successful calls as well as failures.
  Native and OpenCode plugin traces keep at most 200 records of 4 KiB each;
  doctor separates host, engine version, transport, runtime and sample kind.
  Session/call IDs correlate plugin samples with native audit and timing.
  Adapter parse, policy setup, engine evaluation, daemon dial/roundtrip,
  each plugin spawn attempt, audit write and response emission are measured
  at their own boundaries. Unobservable host launch and missing host versions
  remain explicitly unmeasured. **Timing is now opt-in throughout:** default
  audit records omit legacy latency fields, and slow/failed plugin calls no
  longer write timing traces unless opted in. Verdicts and transport selection
  are unchanged; the spawn/server decision remains #460's.

### CLI
- **Feature (#124): `guardrail report` prints a ready-to-paste GitHub
  issue.** From the newest ask/deny for the repository (`--last N` for the
  Nth newest, `--id <timestamp|request-id|session-id>` for a specific one,
  `--all` across repositories) it prints a title (`[bug] <rule>: <reason>`)
  and a Markdown body with the version, OS, plane, tool, verdict, rule,
  reason and command. It also lists the questions only the reporter can
  answer. Every printed field goes through the audit log's redaction
  (`audit.Redact`, now exported), and the home directory shows as `~`. A
  command's code fence is always longer than any backtick run inside it.
  The command only prints: it imports neither `net` nor `os/exec`, and
  filing stays the reporter's reviewed act. A `--gh` filer is a possible
  follow-up.
- **Feature (#410): `guardrail explain` prints each rule's home.** A new
  `home` line under the verdict says where the deciding rule lives:
  - a built-in base-policy rule, with the source file that mints it;
  - an overlay rule, with the `guardrail.toml` path it comes from;
  - an operator grant or approval path;
  - the adapter tier (capability and host-posture rules no policy file owns).

  An escalated verdict adds an `origin` line for the rule it escalated. The
  rule-ID → file table is generated from the sources, and a test fails when
  it goes stale or a minted rule has no home class. The output is additive:
  selectors, flags and exit codes are unchanged.

### Engine
- **Feature (#286): network-stack control asks in every shell.** No rule
  touched adapter, Wi-Fi or resolver configuration: `netsh interface ip set
  dns`, `Set-DnsClientServerAddress`, `ipconfig /release`, `nmcli radio
  wifi off`, `rfkill block wifi`, `ip link set … down`,
  `networksetup -setairportpower` and their corpus kin all ran. The DNS
  class is the sharpest edge — a poisoned resolver launders blocked hosts
  through the egress allowlist while everything appears to work. New
  `P1.net-stack` ask covers adapter up/down, Wi-Fi control and
  address/DNS/DHCP mutation across POSIX and PowerShell text through the
  same simple chain; read twins (`show`/`Get-` verbs, `ipconfig /all` and
  `/flushdns`) and `-WhatIf` dry runs stay allowed. Never night-relaxed
  (the `P1.power` ruling property) and never grantable, waivable per
  ADR-0003 like every ordinary ask.

### Engine
- **Fix (#151): a hook answered by the engine daemon never gets a weaker
  verdict than in-process.** With `guardrail daemon start` running
  (ADR-0025, and a session can start it), the hook took the daemon's verdict
  as final. Measured on `main`: an overlay with a deny rule and a syntax
  error was **allowed** (in-process fails closed, exit 2), and the second
  leg of the P7 trifecta was **allowed** (in-process asks). The daemon also
  dropped the adapter's degraded-allow reports. Now an overlay or operator
  config the daemon cannot load hands the call back to the in-process hook,
  the daemon applies P7 with the session's state (or
  `P7.tracking-unavailable`), and calls carrying degraded-allow reports stay
  in-process. ADR-0025 gains a parity section.
- **Fix (#151): an unknown Antigravity tool asks instead of allowing.** The
  base `unknown_tool_posture = "audit"` still applied to Antigravity, so a
  tool the contract did not know (`future_tool`) was allowed and only
  tagged `audit_kind: unknown-native-tool` in the audit log. Antigravity
  renders asks as `force_ask`, so it now asks like claude and opencode. The
  audit posture no longer allows an unclassified tool on any plane, and
  Codex still denies (ADR-0018 amended). One recorded fixture flipped with
  it (`antigravity/future-tool.json`, formerly allow).

### Adapters
- **Fix (#151): doctor identifies Codex native-floor drift separately from
  hook registration.** Deleted, unreadable or modified `rules/guardrail.rules`
  now produce a native-floor warning and a specific setup repair reason.
  Setup already repaired these files through its combined registration check;
  the diagnostic now names the actual damaged artifact, including under
  `CODEX_HOME`. The existing strict generated-file comparison is preserved.
- **Fix (#151): Claude Code's auto mode counts as a host that answers asks
  itself.** ADR-0035 rules that asks deny on auto/bypass hosts, but the
  Claude adapter only read `permission_mode: "bypassPermissions"`. Claude
  Code 2.1.325 reports auto mode as `"auto"`, and auto mode is where the
  #555 evidence came from. Measured on `main`: `chmod -R 777` in auto mode
  stayed an ask, which the host answered with no operator dialog. That same
  path covered unknown tools, MCP tools outside the registry, protected
  pushes and package installs. It now denies `host-auto-ask-escalated` like
  bypass mode. **Breaking (auto mode):** every guardrail ask in a Claude
  auto-mode session is now a deny that tells the agent to have the operator
  run the action in their terminal. `default`, `acceptEdits`, `plan` and
  `dontAsk` are unchanged.

## v0.23.40-dev (2026-11-15)

### Audit
- **Fix (#575): audit rotation never overwrites a segment.** Segment names
  come from the wall clock and Windows ticks are coarse, so consecutive
  rotations within one tick minted the same name and `os.Rename` silently
  replaced the earlier segment — its records were lost. A name collision now
  disambiguates with a counter kept inside the `.jsonl` suffix, so the
  segment family glob and retention still cover every spelling. Caught by
  the newly blocking full-Windows suite.

### Engine
- **Fix (#112): an inert redirect body is data, not a mention.** A pure
  data copier (`cat`, `tee`, `printf`, `echo`) whose only effect is a
  redirect into a path the write rules allow no longer has its literal
  operands scanned for secret-path mentions — the exact false positive that
  hit sessions writing fixtures, commit messages and docs five times in one
  cycle (`printf '%s' 'see ~/.aws/credentials …' > note.txt` denied as
  P4). The exemption is narrow: a bare path operand is a real read and
  keeps its classification, a copier writing into a secret or protected
  target still denies on the target, interpreter heads and any pipeline
  stage keep today's behavior, and the opaque-interpreter mention rules are
  untouched. One recorded fixture flipped with it
  (bash-printf-inert-redirect.json, formerly the secret-in-text deny).

### Tests
- **Fix (#519): the WebAuthn browser e2e no longer leaves a "guardrail"
  agent-browser daemon behind.** The `guardrail-<12 hex>` session that
  `agent-browser doctor` flagged with a version-mismatch warning after
  upgrades was not a guardrail runtime component: it was
  `TestBrowserLoopbackFailurePath`'s, orphaned whenever a run died before
  `t.Cleanup` (a `-timeout` panic, an interrupt). Every agent-browser command
  the test runs now sets `AGENT_BROWSER_IDLE_TIMEOUT_MS=120000`, so an orphan
  shuts itself down after two idle minutes, and the session is named
  `guardrail-e2e-<12 hex>` so its owner is obvious. No runtime lifecycle
  changed; `guardrail fetch` never used agent-browser.

### Enforcement posture
- **Feature (#559, ADR-0035): on hosts that answer asks themselves, asks
  deny.** A session running in an auto/bypass permission mode (claude's
  `bypassPermissions`) has its asks answered by the host, not the operator —
  live evidence showed an External-tier ask blocking nothing. Such hosts now
  get every Ask escalated to a deny naming the posture, with the operator's
  terminal as the honest channel; operator actions take the same
  terminal-guidance shape codex already uses. Allow/Deny verdicts, night
  mode, and passkey mode are unchanged; `acceptEdits`/`plan` are not
  escalated. opencode `--auto` and codex full-auto need payload evidence
  first (tracked on #559).

### Managed worktrees
- **Fix (#564): ordinary source in Codex-managed linked worktrees is not
  self-configuration.** The active Codex home's `worktrees/<slot>/<repo>/`
  prefix no longer makes every source file match `P5.self-config`. The
  exemption requires a real linked worktree of the current repository,
  including Git's reverse pointer, and checks the resolved target. Real
  global and repository `.codex` configuration, root instructions, Git
  internals and the other path protections remain guarded. Fake layouts,
  forged pointers, unrelated repositories and symlink escapes do not qualify.


### Installer / update
- **Fix (#522): a documented retention policy for set-aside binaries, and a
  sweep for the legacy ones.** A `guardrail.old` dated the day before an
  update is that update's own rename-aside (the mtime travels with the
  replaced file; it is unremovable while the updating process runs and the
  next update removes it) — one slot, by design, now documented in
  docs/OPERATIONS.md with the full name table. Pre-#94 timestamped
  `guardrail.old-*` set-asides are no longer produced and are swept by the
  first update at or past this release; `--uninstall` additionally removes
  the rollback keep (`guardrail.previous`) and — a V2-port leftover — the
  whole opencode plugin directory, whose OpenCode 2 `guardrail/index.js`
  `guardrail.js`-only removal used to miss. Hand-made backups
  (`.before-*` and friends) are never touched.

### MCP contract
- **Feature (#543): Codex apps-connector GitHub repository search is
  classified, not unsupported.** The connector surfaces repository discovery
  as an MCP-shaped identity the registry did not know, so an explicitly
  requested search fell to the ungrantable capability-deny. It is now typed
  External — repository search sends query and account context to GitHub, so
  it stays a per-call operator ask (on Codex: blocked with the exact-action
  grant path, never a blanket allow) — under both connector spellings.
  Creation and other GitHub mutations are deliberately unclassified and fail
  closed: discovery permission never implies mutation permission.

### Doctor
- **Feature (#544): the gh authentication probe reports outcomes instead of
  silence.** Doctor already ran `gh auth status`, but every failure — no
  account, invalid token, timeout — collapsed into "no signal", so an
  operator could not tell an account problem from a policy denial. The
  probe's outcome taxonomy is now reported separately: healthy (explicitly
  CLI-only — it says nothing about MCP connectors or guardrail
  capabilities), no authenticated account (warning with the login step),
  invalid or unverified (warning naming the unusable active account when gh
  says which, without claiming a cause), and inconclusive (timeout or
  failure to run — never labeled unauthenticated). A machine without gh
  stays silent, per the posture section's pinned contract.
- **Fix (#520): an update no longer reads as "NEVER OBSERVED FIRING".** The
  claude evidence scan starts at the running binary's mtime, so right after
  every update all real Claude records counted as `stale` and doctor printed
  the same warning it prints for a hook that never ran. Doctor and
  `selftest --evidence claude` now split on the scan: when real-session
  records exist but every one predates this binary, they say `evidence window
  reset by the recent update (N earlier real-session records predate this
  binary): start a Claude session, then re-run …`; with no qualifying records
  at all, today's warning stays verbatim. The selftest still exits 1 in both
  until this binary is seen mediating a session: evidence is deliberately not
  carried across binaries, since a new binary is a new handler.

### Codex plane
- **Fix (#539): recover session-bound shell evidence when a hook omits
  its transcript reference.** A missing or stale local `transcript_path`
  no longer hides a readable PowerShell transcript for the current session:
  a bounded lookup requires a unique rollout filename and matching
  `session_meta.id`. Foreign references, ambiguous evidence and unproven
  shells still fail closed. Commands retain the PowerShell cwd guard, and
  refusal guidance explains why a healthy doctor transport probe is not
  proof of the session shell.

- **Fix (#540): recognize flattened collaboration hook identities.**
  `collaborationspawn_agent` and the explicit separator-free and
  double-underscore aliases of the six contracted `collaboration.*` tools
  now reach their existing Delegation or SafeControl policy instead of
  `unknown-native-tool`. Delegation still denies with inline-work guidance:
  Codex child mediation remains unverified (ADR-0013). Unknown namespace
  extensions remain denied; this does not enable independent review.

## v0.23.39-dev (2026-11-14)

### Claude plane
- **Fix (#541): `SendMessage` to a spawned subagent is delegation, not a
  capability deny.** The tool was denied outright as "moves data or control
  to another principal", which broke resuming a subagent the session had
  spawned with `Agent`. The adapter now classifies it by `to`: an Agent id
  (`a[<label>-]<16 hex>`) or `main` allows as `delegation-inherited`, like
  `Agent`; any other target — a session name, a name with a ListAgents ref,
  a `bridge:`/`uds:`/`did:` address — may reach another local, Remote
  Control or cloud session and asks (`capability-external`); a call with no
  string target still denies. The harness's own `recipient_kind` can only
  narrow the result.

## v0.23.38-dev (2026-11-14)

### Setup
- **Fix (#521): `setup` adopts entries that predate the ownership
  manifest.** A registered plane with no manifest (codex, antigravity on
  WSL in the report) made doctor permanently promise a fallback removal
  while setup answered `already enabled` — the reason rule treated "no
  manifest" as consistent. It is now the last, quietest reason to
  re-enable: the reconcile merge adopts exactly the entries matching
  current generated output (the operator's own stay theirs) and writes the
  manifest, converging doctor to `manifest matches settings`. Every
  existing reason keeps its priority and text.

### Claude plane
- **Fix (#532): SessionStart no longer calls id-stripped hooks drift.**
  Claude Code's serializer strips the undocumented `id` from every guardrail
  hook group during normal sessions, so an all-unmarked file matching
  current output — the ordinary steady state — was reported on every
  session start as "N unmarked legacy guardrail hook groups remain (drift)"
  while doctor said "manifest matches settings" and setup said "already
  enabled". The lifecycle line now counts true duplicates only (unmarked
  entries alongside marked ones), the same definition doctor and setup use.

### Git safety
- **Fix (#542): writes into a `core.hooksPath` directory now deny.** A
  global `core.hooksPath` makes every repository on the machine — including
  throwaway tmp-dir fixture repos a session creates — resolve its hooks
  directory to one shared, real location outside any repository
  (`~/.config/git/hooks` here). Writing a "fixture" hook there planted code
  git runs from every repo, and the write wasn't covered by any rule
  (`**/.git/hooks/**` only matches inside a repository). The directory is
  resolved in-process from git's global config (no `git config` spawn,
  cached per process) and from a repository's own `.git/config` when it
  points outside that repository; writes into it deny as
  `P2.git-protected-path`. Relative global values are repo-dependent and
  deliberately unresolved.

### Operator actions
- **Fix (#533): a path-spelled canonical operator command asks instead of
  hard-denying.** `~/.local/bin/guardrail egress grant --scope repo --host
  …` (any unquoted path spelling of the binary) hit `P5.self-config`
  because the operator-action matchers required the literal `guardrail `
  prefix while the deny matcher resolves every path spelling — turning the
  documented agent-runs-it ceremony (ADR-0033) into a silent deny. The head
  of a canonical command may now name the binary as a path; everything
  after it keeps the canonical-byte whitelist, and the minted ticket binds
  the canonical spelling the CLI claims, so an approved ask is spendable
  whichever way the session spells the retry.
## v0.23.37-dev (2026-11-14)

### OpenCode 2

- **Feature (#534): the opencode plane now runs on OpenCode 2 as well as
  1.x, with V1 unchanged (ADR-0034).** OpenCode 2 replaces the 1.x binary in
  place, does not run V1 plugin implementations, and skips configured
  single-file plugin paths — a machine upgraded to V2 was silently
  unguarded. Now:
  - **Dual-major plugin.** The generated plugin serves both majors from one
    file: V1 via the `GuardrailPlugin` named export (`server()`), V2 via
    `setup(ctx)` registering `ctx.tool.hook("execute.before", …)`. Throw-to-
    block is preserved; the ADR-0007 wire envelope does not change (V2's
    `shell`/`patch`/`subagent` and `path` args are translated onto the
    contract's names). ADR-0015 host-approval correlation runs on V2's
    `permission.asked`/`permission.replied` events.
  - **Emission by detected major.** `plane enable`, `setup`, `gen-config`
    and `sync` read `opencode --version`: V1 keeps today's single-file
    artifact and `plugin` entry byte-for-byte; V2 writes a directory
    artifact (`guardrail/index.js`) with a `plugins` entry plus the native
    `permissions` array carrying `{action: "external_directory", resource:
    "*", effect: "ask"}` — V2 allows external directories by default where
    V1 asked, and this restores that default rather than resurrecting the
    retired floor (ADR-0028). An undetectable major assumes V1 and says so
    loudly. `--major 1|2` forces gen-config/sync.
  - **Doctor/status.** The opencode line names the detected major and entry
    shape; cross-major wiring reports NOT-registered with the remedy and
    counts as a doctor problem; a major flip converges on the next enable.
    `doctor --coverage opencode --mcp` inventories V2's `mcp.servers`
    (`disabled`) alongside V1's `mcp` (`enabled`).

## v0.23.36-dev (2026-10-04)

### Codex probe
- **Fix (#526): Windows stdin capture preserves blank lines.** The fixture's
  match now includes empty lines. The original EOF check and timeout remain
  enforced.

## v0.23.35-dev (2026-10-04)

### Hook performance
- **Performance (#523): repository-root discovery avoids spawning Git for
  ordinary repositories.** An in-process walk honors discovery ceilings,
  mount boundaries and repository ownership. Worktrees, submodules,
  Git environment overrides and uncertain layouts retain Git discovery.
  The merged change measured Windows hook time at 13.3 ms median, down from
  105.7 ms; policy scope and overlay selection retain their existing checks.

## v0.23.34-dev (2026-10-04)

### Codex approvals
- **Feature (#349): exact-action requests for grantable pre-tool Asks.**
  The operator reviews a complete command or patch with `approvals grant
  --record <id>`, using the configured terminal prompt or enrolled passkey.
  One identical retry is authorized for the original 15-minute lifetime;
  changed text, paths, session or execution context does not spend the grant.
  Bodies remain in the private operator store. Denies and fail-closed
  backstops cannot be granted; failed auditing keeps retries blocked.
- **Fix (#349): `explain` uses Codex's actual approval and post-tool guidance.**
  It no longer promises conversational approval or an unavailable patch
  command grant, and post-tool findings say the action already ran.

### Codex probe
- **Fix (#349, #169): Windows fixture roots inherit explicit user access.**
  Python's owner-only temporary root prevented Codex's restricted token from
  entering and writing the disposable workspace. Ordinary inherited directory
  creation repairs the native comparison; private operator state and sandbox
  checks remain enforced separately.
- **Fix (#169): the stdin comparison uses the actual live process ID.**
  An exited or rejected startup now produces an inconclusive, failing report
  and skips stdin delivery. The Windows text fixture avoids PowerShell's
  `$input` pipeline; artifacts and transcripts are retained under the checkout.
  The `write_stdin` enforcement contract remains unchanged.

## v0.23.33-dev (2026-10-02)

### MCP contract
- **Fix (#510): serena `search_for_pattern` is contracted.** The new
  `doctor --coverage codex --mcp` (#463) found it on Codex. Until now, Claude
  asked and Codex denied for the same call.
  - **Now:** it is a read-discovery tool like Grep, scoped by `relative_path`
    (default: the working directory) and by `paths_include_glob`, so a search
    aimed at a secret is denied.

### Self-protection
- **Fix (#512): a session can no longer downgrade guardrail.**
  `guardrail update v0.1.0-dev` was allowed from an agent session, so it
  could install an old release that enforces far less.
  - **Now denied `P5.self-config`:** an update below the running release,
    `guardrail rollback`, and interpreter or PTY-wrapper spellings of either.
  - **Still allowed:** updating to a newer release, the sanctioned path the
    binary-protection guidance points to.
  - **Unaffected:** the operator's own `dot up` and terminal runs (hooks don't
    see them).

### Engine
- **Fix (#404): the remaining ways to reach the installed binary.** Measured
  on v0.23.32-dev, then closed:
  - **`deno eval` / `bun -e` naming the binary:** were allowed; now denied
    `P5.self-config`, like `node -e`.
  - **`powershell` / `pwsh -EncodedCommand` (and `-enc`, `-ec`, `-e`):** were
    allowed. Base64 code is as opaque as `Invoke-Expression`, so it now asks
    `P6.dynamic-eval`.
  - **Deleting the install directory** with `rmdir`, `rm -d`, or
    `Remove-Item`/`rd` without `-Recurse`: was allowed or asked; now denied
    `P5.self-config`.
  - **`GOBIN=<install dir> go install …/cmd/guardrail`** (inline or via `env`,
    including `GOBIN=~/.local/bin`): asked; now denied `P5.self-config`.
  - **Left as documented boundaries:** paths built at runtime inside
    interpreter code, and script files, are unseen execution paths
    (ADR-0033). A write spelled `$env:USERPROFILE\…\guardrail.exe` still asks.

### Doctor
- **Feat (#463): `doctor --coverage <claude|codex|opencode> --mcp`
  inventories MCP tools on every plane.** Only Antigravity's coverage saw MCP
  tools, so a new tool (#423, #458) was flagged on one plane and got
  different verdicts on the others.
  - **How it works:** reads the plane's MCP configuration (`~/.claude.json`
    user and project servers, `~/.codex/config.toml` `[mcp_servers]`,
    `opencode.json` `mcp`), starts each stdio server, and runs MCP
    `initialize` + `tools/list`, paginated and bounded at 45 s per server. It
    then diffs the tools against the registry under the plane's naming
    (`mcp__<server>__<tool>`, or `<server>_<tool>` for OpenCode).
  - **Results:** a server that cannot be listed, or a remote one, is reported
    `unknown` and is never counted as covered. Only server and tool names are
    printed. Exit 1 on any uncontracted or unknown entry.
  - **Codex:** `--mcp` lifts its `--schema` requirement.
  - **First live run (Windows):** found `mcp__serena__search_for_pattern`
    uncontracted on Codex, and OpenCode's graft server unlisted within the
    timeout.

### Approvals
- **Fix (#504): `Daemon.Close` no longer hangs forever on Windows.**
  go-winio's pipe listener can leave `Close` waiting for a goroutine that
  never exits. This hung an approval-daemon test for 10 minutes on Windows
  CI (1 run in 40).
  - **Now:** `Close` waits for the listener for at most 5 s, then finishes
    closing and reports an error.
  - **Production impact was already bounded:** the daemon process exits when
    it is marked closed, which happens before the listener is closed.

### Update
- **Feat (#94): `guardrail rollback` restores the binary the last update
  replaced.**
  - **What `update` keeps:** the binary it replaces, beside the installed one
    (`guardrail.previous[.exe]`), with a record in
    `~/.local/state/guardrail/previous.json` (path, release, SHA-256). Both
    are protected like the binary itself.
  - **What `rollback` does:** checks the kept file against the record and
    that it runs as the recorded release, and exits 1 with nothing changed if
    either check fails. It then swaps, so it can be undone, shuts down the
    approval daemon, and runs `doctor` and `selftest`, exiting 1 with the
    binary already restored if they fail. Exit 2 when nothing is kept.
    Sessions cannot run it (#512).
  - **Fix:** on Windows, a failed final move after the running binary was set
    aside left no `guardrail.exe` at all. The binary is now put back.

## v0.23.32-dev (2026-10-02)

### Codex
- **Fix (#498): commands proven to run in PowerShell get the PowerShell
  reading.** On Windows the session transcript proves Codex's shell (#454).
  When it is PowerShell or pwsh, `$true`, `$false` and `$null` are values, as
  for Claude's PowerShell tool (#495).
  - **Mechanics:** a new `ToolCall.Shell` carries the proof, and it is never
    taken from model input. The emit step reuses it, so the transcript is read
    once per call.
  - **Unchanged:** an unproven shell keeps the bash reading.
  - **Not included:** OpenCode and Antigravity don't tell the hook which shell
    runs a command, so they keep the bash reading.

## v0.23.31-dev (2026-10-02)

### Engine
- **Fix (#495): PowerShell's `$true`, `$false` and `$null` are values.** For
  Claude's PowerShell tool, `Remove-Item … -Confirm:$false`, `Write-Output
  $true` and `git status; $null` asked `P3.unresolved`.
  - **Why it asked:** the Engine reads PowerShell with a POSIX parser, so the
    three constants looked like unknown variables.
  - **Denies were weakened too:** a switch's inline `$false` was also added
    to `Remove-Item`'s path operands, so a recursive delete outside the repo
    asked instead of being denied.
  - **Now:** a word that is exactly one of the constants, or `-Name:` one of
    them, is a value, and a switch's `$true`/`$false` is not a path. Such
    deletes are `P1.rm-rf` again, and `-Recurse:$false` is still read as
    recursive.
  - **Unchanged:** bash (where `false` is an ordinary variable name) and any
    longer word (`$true/x`, `$true.Path`).

## v0.23.30-dev (2026-10-01)

### Engine
- **Fix (#488): printing a command substitution no longer asks the
  operator.** `echo "n: $(wc -l < /tmp/f)"` asked `P3.unresolved` even
  though the inner command is judged on its own and allowed.
  - **Why it asked:** the outer word still holds the unexpanded `$(...)`
    text. It contains a `/`, so the operand parser treated it as an
    unresolved path.
  - **Now allowed:** a literal `echo`, or `printf` with a literal format,
    written as a plain call (no assignment, redirect, heredoc, alias,
    function or wrapper), outside any pipeline, with a known working
    directory, only prints. Its operands are no longer policy-bearing.
  - **Unchanged:** the substitution's own command is still judged, so
    `echo "$(cat ~/.ssh/id_ed25519)"` is still denied. Piped output keeps the
    ask (`… | sh`, `… | xargs rm`, including `bash -c '…' | sh`), because the
    Engine models what an echo feeds the next command. So do `PATH=. echo`,
    `$E`, `/bin/echo`, `eval` and an unresolved or `-v` printf format.
  - **Tests:** pinned in the adversarial corpus.
- **Fix (#489): OS-provided directory variables resolve from the hook's
  environment.** `cd "$LOCALAPPDATA/guardrail" && cat audit.jsonl` asked
  `P3.unresolved`, although the hook runs with the same environment as the
  agent's shell.
  - **Which variables:** `USERPROFILE`, `LOCALAPPDATA`, `APPDATA`, `TEMP`,
    `TMP` and `TMPDIR` are now taken from the hook's environment, as `HOME`
    already was. Only absolute values count.
  - **Reassignment:** a command that reassigns one wins, whether to a literal
    or to something unknown.
  - **Path rules still apply:** the resolved path meets the normal path
    families. `$USERPROFILE/.ssh/…` is still a secret, `$APPDATA/guardrail/…`
    is still `P5.self-config`, and `rm -rf "$LOCALAPPDATA"` is still denied.
  - **`XDG_*` is not included:** shell profiles commonly set it, and the hook
    does not load the profile.

### Guidance
- **Feat (#491): a `P3.unresolved` ask names the value and how to avoid it.**
  The reason used to say only "command contains an unresolved value in a
  policy-bearing position", so an agent could not tell what to change and
  kept asking the operator. That was 460 of about 690 Claude asks in a week.
  - **The ask now:** names the first unresolved word (command name, redirect
    target or operand, capped at 80 characters) and says to write a literal
    absolute path instead of a variable, with no `$(...)` result as a path,
    redirect target or command name.
  - **Claude's session posture:** adds one sentence on writing commands
    guardrail can resolve.
  - **Not suggested:** moving logic into a script file. Its contents are an
    unseen execution path (ADR-0033), so that would step around the analysis.

## v0.23.29-dev (2026-10-01)

### OpenCode
- **Fix (#480): `apply_patch` no longer fails closed with
  `capability-input-missing`.** OpenCode sends the patch as `patchText`
  (OpenCode 1.18.33), but the adapter read a `patch` argument. It projected no
  paths, so every patch was refused. The fixtures used the same invented key,
  so no test exercised the real shape. The adapter now reads `patchText` and
  shares the Codex adapter's strict parser. The parser requires the
  `*** Begin Patch` / `*** End Patch` envelope and at least one file operation.
  It evaluates every Add, Update and Delete path and both sides of a
  `*** Move to:`, resolves relative paths against the session directory, and
  accepts CRLF. A missing, empty or malformed patch still fails closed. The
  OpenCode fixture contract now also pins the recorded rule, so a secret deny
  can no longer pass for a projection failure.
- **Hardening (Codex and OpenCode, Windows):** a patch path rooted without a
  drive (`\Users\me\.ssh\id_ed25519`) is no longer joined to the cwd. That
  join turned it into an in-repo path. Measured: the Engine still denied the
  secret and guardrail-config targets tested by name, but it now sees the
  path as written.

### Recipes
- **Perf (#481): Claude's Stop hook skips a recipe's session checks when none
  of its files changed since they last passed.** In this repository the Go
  tier (`go build`, `go test`, `golangci-lint`, `govulncheck`) took 343 s at
  the end of every turn, including turns that touched no Go file.
  - **What counts as a change:** after a pass, guardrail records a
    fingerprint of the recipe's files: their blob ids at `HEAD`, the content
    of any that are modified, deleted or untracked, and the recipe's
    commands. For Go the files are `.go`, `go.mod`, `go.work`, `go.sum` and
    `go.work.sum`.
  - **When the checks still run:** if nothing changed, they are skipped with
    an allow that says so. A commit or edit that touches only other files
    keeps them skipped. A failure is never recorded, so a red repository is
    checked again on the next Stop. Without git, the checks run every time.
  - **Where it's stored:** `~/.local/state/guardrail/session-checks/`.

## v0.23.28-dev (2026-09-30)

### Claude
- **Fix (#475): no more "ownership manifest drifted (5 missing)" on every
  setup, and `plane disable claude` removes hooks whose id Claude Code
  dropped.** When Claude Code changes plugins (`claude plugin marketplace
  add`, `claude plugin install`, both run by `dot up`), it rewrites
  `settings.json` and drops the `id` key from every hook group. The group
  itself stays, and the hooks keep firing (measured on Claude Code 2.1.285).
  The ownership manifest matched entries by exact value, so setup reported
  the five guardrail hooks as missing and asked to re-enable each time, and a
  disable would have left them registered. A recorded `guardrail-` hook group
  now also matches the identical group with only its `id` missing. A group
  that differs in any other way, such as an operator-edited matcher, is still
  the operator's.

## v0.23.27-dev (2026-09-30)

### Codex
- **Fix (#472): the Windows working-directory check prints its guidance
  under ConstrainedLanguage.** Codex's sandboxed PowerShell runs in
  ConstrainedLanguage mode, which refuses method calls on non-core .NET
  types. When a command ran outside the evaluated directory, the #454
  precondition still stopped it (exit 1). But its `[Console]::Error.WriteLine`
  threw "Cannot invoke method", so the agent never saw the instruction to use
  the session directory and an explicit `Set-Location`. The guidance is now
  written with `Write-Host`. The Windows test runs the precondition in real
  `powershell.exe` and `pwsh.exe` in both language modes, and a portable test
  rejects any .NET static member in it.

## v0.23.26-dev (2026-09-30)

### Antigravity
- **Fix (#469): `view_file` with `TargetFile` no longer fails closed.** Six
  Antigravity reads in three days were refused with `view_file argument
  "TargetFile" is not documented`, because the adapter checks each tool's
  arguments against a strict list. `TargetFile` is now accepted as
  `view_file`'s path when it is the only path argument, or when it names the
  same file as `AbsolutePath`. Two different paths still fail closed, since
  which file the tool reads would be ambiguous, and any other unknown
  argument still fails closed.
- **Every fail-closed hook record names the payload's arguments**
  (`input_keys`, names only, never values), for every plane. The raw call
  behind #469 was never found; next time the record itself shows the shape.

### Codex
- **Closes #454: Codex on Windows is mediated, observed at runtime.** On
  Codex 0.159.0 with pwsh 7, v0.23.25-dev's rewrite was applied by Codex:
  `echo probe` ran behind the working-directory check and printed `probe`,
  and a call sent to `C:\Users\carlitos\Documents` exited 1 with the
  guidance. The model then retried with an explicit `Set-Location`, which
  guardrail evaluated and allowed. So:
  - The doctor and `plane status` line no longer says "unenforced".
  - `doctor --coverage codex` no longer forces exit 1 on Windows.
  - The compatibility matrix marks Codex on Windows "enforced, observed"
    (PowerShell, 0.159+).
  - The ADR-0014 bypasses (hosted tools, `write_stdin`) and the fail-closed
    handling of non-PowerShell shells are unchanged.

## v0.23.25-dev (2026-09-30)

### Codex
- **Fix (#454): allowed Codex commands can run on Windows.** Step 1's probe
  settled the question. Codex 0.159 still hides a command's working directory
  from the hook: the model sent `workdir: C:\Users\…\Documents`, and the hook
  got `tool_input {"command"}` with the repo as cwd. So guardrail keeps its
  directory precondition, and it can now write that precondition for Windows.
  The hook payload's `transcript_path` names Codex's session transcript, which
  records the shell (`<shell>powershell</shell>`). When that transcript is
  under Codex's sessions directory and names `powershell` or `pwsh`, the
  allowed command goes back behind a PowerShell check. The command runs only
  if the current directory is the one guardrail evaluated; anywhere else it
  exits 1 with guidance.
  - The check compares both the plain and the resolved spelling,
    case-insensitively. That handles OneDrive's redirected cloud-files
    folders, and any path is single-quoted, so spaces, apostrophes and `$()`
    stay inert.
  - Any other shell, or a missing or foreign transcript, keeps the old
    fail-closed refusal.
  - Doctor keeps calling Codex on Windows "unenforced" until a runtime probe
    shows Codex applying the rewrite.
  - ADR-0014 has the amendment.

## v0.23.24-dev (2026-09-29)

### Codex
- **Step 1 of #454: record what Codex 0.159 sends, and say what is really
  happening.** Codex 0.159 dispatches `PreToolUse` on Windows (the old
  blocker, openai/codex#24453, is fixed upstream), and guardrail then fails
  closed on every allowed command: on Windows it cannot pin the command's
  working directory, because the shell is unproven (ADR-0014). The fix depends
  on whether Codex's hook input now carries that directory, which neither
  Codex's schema nor its logs show. So:
  - Codex audit records gain `input_keys`: the sorted field names of
    `tool_input`, never their values.
  - The doctor and `plane status` line for Codex on Windows no longer says
    "dispatch not observed"; it says Codex 0.159+ runs the hooks and guardrail
    fails closed on allowed commands (#454).
  Enforcement is unchanged: still fail-closed. The fix itself follows once a
  0.159 probe shows the fields.

## v0.23.23-dev (2026-09-29)

### Coverage
- **Fix (#458): serena's `open_dashboard` is contracted.** serena 1.7.0 added
  the MCP tool ("Opens the Serena web dashboard in the default web browser",
  no arguments); it ran under `unknown_tool_posture` and
  `doctor --coverage antigravity` reported it uncontracted. It is now
  `safe_control`, like serena's other session-scope tools: no paths, no
  writes, and the dashboard is serena's own local page.

## v0.23.22-dev (2026-09-29)

### Audit
- **Feature (#456): every hook call records how long it took.** Hook
  records in `audit.jsonl` gain `hook_ms`, the in-process handling time for
  spawned and daemon-served calls alike, and, for a spawned hook,
  `startup_ms`, from process start to handling. Both are additive fields.
  `guardrail doctor` prints per-plane p50/p95 over the latest 200 real calls
  (selftest probes and older records without a measurement are excluded). It
  is data for deciding whether a long-running server is worth building;
  nothing acts on it. The host's own cost of creating the process is not
  visible from inside it.

## v0.23.21-dev (2026-09-29)

### OpenCode
- **Fix (#452, closes the #427 investigation): no more "engine unreachable;
  degraded allow for todowrite".** The #427 timing trace from a real session
  (Windows, OpenCode's `bun 1.3.14`) showed the first engine spawn of 115 of
  117 logged calls reporting `ETIMEDOUT` after 3-93 ms against a 15 s
  budget, with a process created and no output; the next spawn answered in
  ~120 ms, and no call ever timed out for real. `todowrite` and `question`,
  which get one attempt, degraded every time (and never reached the audit
  log); every other tool paid ~640 ms per call. An `ETIMEDOUT` that returns in
  under a second and under half its budget is now retried once, immediately,
  with no backoff. A repeated fast timeout still degrades or fails closed as
  before. Restart OpenCode after updating so it loads the new plugin.

## v0.23.20-dev (2026-09-29)

### Guidance
- **Fix (#449): agent-facing text audited after #446.** Every string an
  agent reads was checked against today's behaviour (prompt mode by default,
  the Windows broker, OpenCode's exact-retry approval). Changed:
  - The session-start posture (Claude, Codex) now says what to do: on an
    ask, tell the operator in one sentence what and why, wait, then retry the
    exact call on its own; on a deny, follow the message's next step.
  - The Claude plane lifecycle line tells the agent to run
    `guardrail plane enable claude` on its own (the host asks the operator)
    instead of handing the operator the command.
  - An ask naming an operator action no longer says "passkey, not through
    chat", which was true only in passkey mode.
  - The `P5.self-config` deny points at `guardrail doctor`, which prints the
    exact repair, instead of an unnamed "terminal recovery command".
  - The Codex ask (Codex cannot ask, #349) names the single-use grant and
    `guardrail explain` instead of "authorize the relevant policy".
  Unchanged because still accurate: passkey and WebAuthn texts (passkey
  mode only), Codex's "cannot request approval", the OpenCode degraded
  notices, and "ask the operator to run it manually" on destructive denies,
  which cannot be approved.

## v0.23.19-dev (2026-09-29)

### Dependencies
- `github.com/bmatcuk/doublestar/v4` 4.10.0 → 4.10.2 (#444): the glob
  matcher behind path rules, including the secret-path list. 4.10.1 fixes
  brace alternation when the pattern also has a character class (none of the
  shipped globs use either; an operator overlay could); 4.10.2 fixes Windows
  junction traversal in filesystem walks, which rule matching does not use.
- `github.com/go-webauthn/webauthn` 0.18.1 → 0.18.2 (#445): attestation
  verification fixes; affects only the opt-in `approval = "passkey"` mode.

### Guidance
- **Fix (#446): Windows asks no longer tell the agent approval is
  unavailable.** Every ask on Windows ended "in-session approval is not yet
  available: the operator can run this exact action from a terminal
  instead", a stopgap that was meant to go when the Windows approval broker
  landed, and never did. An OpenCode agent read it, sent the operator to a
  terminal instead of asking, and after "approved" retried a longer command,
  which asked again. The sentence is gone, and the approval path now says the
  retry must be the exact call on its own: adding or dropping a step makes it
  a new action.

## v0.23.18-dev (2026-09-28)

### Approvals
- **Fix (#441): concurrent grants no longer fail each other on Windows.**
  Before an operator action runs, recovery reads every other transaction's
  journal to finish ones a crash left behind. It also met journals that live
  sibling transactions were replacing or removing, and returned that as an
  error: on Windows a sharing violation, anywhere a journal removed between
  listing and reading. A journal that has vanished or is held open by
  another process now counts as a live transaction's and is skipped; a
  genuinely unreadable journal still fails recovery.

### Policy
- **Fix (#435): more credential stores are secret-tier.** With the shipped
  policy an agent could read these with `cat` or the Read tool, and whatever
  it reads goes to the model provider: gh's `hosts.yml` (the token lives there
  in plain text where there is no OS keyring, e.g. WSL), `~/.config/hub`,
  `_netrc`, cargo, Terraform Cloud and Vault tokens, fly's config, the Azure
  token caches (`~/.azure`), `pass` and 1Password CLI stores, and the agents'
  own login files (`~/.claude/.credentials.json`, `~/.codex/auth.json`,
  OpenCode's `auth.json`, `~/.gemini/oauth_creds.json`). All now deny as
  `P4.secret-path`, including inside `$()`. Their neighbouring config files
  (`gh/config.yml`, `.gitconfig`, `.cargo/config.toml`, agent settings) stay
  readable. `.yarnrc.yml` is left alone because repositories commit it.

### Engine
- **Fix (#438): substitutions inside declarations and arithmetic are
  evaluated.** `export X=$(rm -rf /)` allowed while `X=$(rm -rf /)` denied: the
  commands inside a substitution in `export`, `local`, `declare`, `readonly`,
  `typeset`, `let` or `(( ))` were never handed to any rule. They now get the
  same verdict they get anywhere else.
- **New (#436): credential-printing commands ask unless their output is
  captured** (`P4.credential-print`). Operator decision of 2026-09-28,
  reversing #289: everything a command prints is sent to the model provider.
  `gh auth token`, `gh auth status --show-token`, `git credential fill`,
  `security find-generic-password -w`, `secret-tool lookup`,
  `docker-credential-* get|list`, `az account get-access-token`, the aws
  token, secret and `configure get <key>` reads, `gcloud auth print-*-token`
  (which asked under `P6.cloud-mutate` before), `kubectl config view --raw`,
  `npm config get` of an auth key, `op read`, `vault kv get|read`, and their
  `.exe` spellings now ask when the value would reach the session: bare, piped
  into anything but a credential consumer, `echo $(…)`, redirected to a file,
  stored in a plain variable, or under `set -x`/`bash -x`. They stay allowed
  when a `$()` hands the value to a command that does not print it
  (`GH_TOKEN=$(gh auth token) gh pr list`, `docker login --password-stdin <<<
  "$(…)"`) or when piped into `--password-stdin`/`--with-token`. `env`, bare
  `printenv`, `printenv`/`echo`/`printf` of a secret-looking variable
  (`*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*API_KEY*`, …) and PowerShell's
  `gci env:` ask under the same rule. This checks command shape: a consuming
  program that prints its own arguments or environment can still leak the
  value. See OPERATIONS.md, "Passing credentials to commands".

## v0.23.17-dev (2026-09-28)

### Engine
- **Fix (#430): `gh auth login --with-token` asks** (`P2.gh-auth-scope`). It
  logs in as whatever account the supplied token belongs to, with no person
  involved: the same act as `gh auth switch`, which already asked. Plain
  interactive `gh auth login` and `gh auth status` stay allowed.

### Antigravity
- **Fix (#432): the `call_mcp_tool` deny gives the right next step.** It told
  the agent to "Register the MCP tool in ~/.gemini/config/mcp_config.json",
  which was wrong (the server was registered; Antigravity offered its tools
  only lazily, which it routes through `call_mcp_tool`) and asked an agent to
  edit its host's configuration. It now says to call the tool by its direct
  name `mcp_<server>_<tool>` when offered, not to retry through
  `call_mcp_tool` otherwise, and to tell the operator the server's tools must
  be loaded eagerly. The deny itself is unchanged (ADR-0019).

## v0.23.16-dev (2026-09-28)

### OpenCode
- **Diagnostics (#427): the plugin writes a timing trace.** On Windows every
  real `todowrite` and `question` call ends in `degraded allow … ETIMEDOUT`,
  and neither tool has ever reached the audit log, yet the same envelopes
  answer in ~70 ms when replayed. `plugin-failures.log` cannot say where the
  time goes. The plugin now appends one JSON line to `plugin-timing.jsonl`
  (next to `plugin-failures.log`) for every call slower than 1 s or with a
  failed attempt, including retried calls that stalled once and then
  succeeded: daemon dial time, each spawn attempt's duration, timeout, pid and
  outcome, envelope size, runtime and result. Fast calls write nothing. No
  verdict changes. Restart OpenCode after updating so it loads the new plugin.

## v0.23.15-dev (2026-09-28)

### Coverage
- **Fix (#423): `graft_check_freshness` is contracted.** graft 0.20 added the
  MCP tool (a read-only drift check, no arguments); `doctor --coverage
  antigravity` reported it uncontracted and `setup` ended with a coverage
  warning. It is now read-discovery like the other graft tools.

### Engine
- **Fix (#422): `2>$null` no longer asks.** Every command carrying PowerShell's
  discard asked `P3.unresolved`, even `ls 2>$null`, under the Bash and
  PowerShell tools alike; an OpenCode agent on Windows was stopped on
  `rg --files … 2>$null | Out-String` and worked around it. A redirect target
  spelled exactly `$null` (any case) is now a discard. A same-command
  assignment to `null` is still judged as the write it is, and look-alikes
  (`$nullx`, `${null}x`, `$null/x`) stay unresolved. `rg` and `grep` were
  already allowed; nothing changed for them.
- **Fix (#422): `rg --pre` asks** (`P1.rg-preprocessor`). `--pre` runs a program
  on every searched file, so `rg --pre rm x ~` deleted what a direct `rm` there
  would be asked about. `--pre-glob`, `--no-pre` and anything after `--` are
  unaffected.

## v0.23.14-dev (2026-09-27)

### Approvals
- **Fix (#419): the `[y/N]` question is written to the console, not stdout.**
  On Windows the dotfiles run the installer through `Tee-Object`, which shows
  only complete lines, so `Approve …? [y/N] ` never appeared and the install
  waited on a prompt nobody could see (WSL, unpiped, was fine). The question
  now goes to the console the answer is read from (`CONOUT$` on Windows,
  `/dev/tty` elsewhere), as `sudo` does, and stdout gets a complete line
  recording what was asked and the answer. With no console it falls back to
  stdout as before.

## v0.23.13-dev (2026-09-27)

### Approvals
- **Fix (#416): `guardrail approvals grant` and `approvals approve` work from
  the operator's terminal, and a session can no longer run them.** Since the
  first release the CLI passed "not a terminal" to both, so they refused even
  in the operator's own console, and the grant `guardrail explain` prints was
  unusable. The Engine had allowed the agent-run forms, including through
  `script`, `unbuffer` and `winpty`, so the broken check was the only barrier.
  The Engine now denies a session's `approvals grant|approve` as
  `P5.self-config` (direct, interpreter and terminal-wrapper spellings), and
  only then does the CLI honour a real terminal. `approvals list` and
  `revoke` stay allowed.
- **Feature (#413, ADR-0033): operator approvals default to a prompt; the
  passkey is opt-in.** Operator config gains a top-level key,
  `approval = "prompt" | "passkey"`. Missing means `prompt`, for everyone,
  including operators who already enrolled a passkey; an Overlay cannot set
  it; an unreadable Operator config means `passkey`. In prompt mode a terminal
  run of `setup`, `plane enable|disable`, `recover` or `web-research on|off`
  asks `Approve <summary>? [y/N]` (default No; a declined `setup`/`plane`
  exits 3). An agent's exact canonical operator command becomes its host's
  own ask (Claude `ask`, Antigravity `force_ask`, opencode's dialog where its
  permission settings ask); Codex, which cannot ask from a hook, is denied
  with the command for the operator to run in a terminal. When the human
  approves, the TTY-less run claims an **approval ticket** the hook recorded:
  bound to the exact command and working directory, ten minutes, single use
  under an exclusive lock, voided by the session's next call, stored in the
  P5-protected `guardrail/approval-tickets/` under the state root. Approved
  actions run the same handlers as the broker and are audited with
  `transport: host-ask` or `terminal-prompt`. `guardrail doctor` prints
  `approval mode: …`; `guardrail next` and the bootstrap message stop asking
  prompt-mode operators to enroll. **Breaking (default):** an operator who
  wants to keep WebAuthn must add `approval = "passkey"`. **Downgrade:** a
  binary older than this release reads a `waivers.toml` with the key as
  unreadable; remove the key before downgrading. Passkey mode is unchanged.
- **Fix: every rewrite of `waivers.toml` keeps the approval key.** Grant
  consumption (which runs inside the hook), web-host grants and the
  web-research switch re-serialise the file; without this they would have
  silently turned a passkey operator into a prompt one.
- **Fix: a canonical operator command is never answered by the engine
  daemon.** The hook used to hand every call to a running engine daemon
  first, whose evaluator has no broker path. Measured on `d274a8e` in a
  sandbox with `guardrail daemon start` running: the Claude hook answered
  `guardrail night off` with a `P5.self-config` deny (exit 2) instead of a
  broker request.

### Engine
- **Fix (#413): a pty wrapper can no longer fake the operator's terminal.**
  Measured on `d274a8e`: `script -qc "guardrail setup" /dev/null`,
  `expect -c 'spawn guardrail setup'`, `unbuffer guardrail setup`,
  `winpty guardrail setup`, `tmux new-session -d 'guardrail setup'` and
  `screen -dm guardrail setup` were allowed (only interpreters such as
  `python3 -c 'import pty; pty.spawn(…)'` were denied). `script`, `expect`,
  `unbuffer`, `winpty`, `tmux`, `screen`, `socat`, `dtach`, `abduco`,
  `empty`, `faketty`, `mintty`, `wt` and `conhost` are now read like
  interpreters by `P5.self-config`: command text naming guardrail and a
  self-control subcommand is denied. `egress` (non-canonical spellings only;
  the exact command is intercepted first) and `hook` (a session running the
  hook could forge its host's payload) join the self-control subcommands.
  Writes to `guardrail/approval-tickets/`, directly or named in interpreter
  code, are `P5.self-config`. New adversarial corpus rows pin each case.
- **Fix (#125): an egress deny leads to the fetch and the exact grant, and
  never back to a dead end.** Measured on all four planes before the fix: a
  `curl`/`wget` to an unapproved host told the agent to request a grant with
  placeholder hosts (`api.example.com,cdn.example.com`), and once that grant
  was approved the same `curl` was still denied with the same advice, because a
  web-host grant authorizes `guardrail fetch`, not shell network tools; a
  native web fetch said "complete the work by other means"; `guardrail fetch`
  to an unapproved host printed only "requires operator approval"; and the
  session posture never mentioned web access. Agents learned to stop trying.
  Now the `P6.egress` reason for a web client names the exact grant
  (`guardrail egress grant --scope repo --host <host>`), its next step says the
  grant authorizes `guardrail fetch` and not curl or wget, the native-fetch
  deny sends the agent to `guardrail fetch`, `guardrail fetch` names the host
  and the exact grant (also for an unapproved redirect), and the SessionStart
  posture says the path exists, to attempt the fetch rather than assume a
  deny, and that `guardrail explain` shows any deny's record and next step.
  Both denies end with "do not skip a fetch because an earlier one was
  denied", and the rule ID still fits in the 512-rune model-facing bound. No
  verdict changed.

### CLI
- **Feature (#106): `guardrail explain`, one command from an audit record to
  the fix.** With no argument it prints the newest ask or deny for the
  repository you are in (selftest probes excluded): what was evaluated, the
  verdict and `rule_id`, the reason, the next step the agent was given (the
  adapter's own text, so it cannot drift from the guidance), and what only the
  operator can do: the exact `guardrail approvals grant` line for a grantable
  ask, why an ask can never be granted, or `guardrail approvals approve <id>`
  and the latest status for a brokered action. `explain <session-id>`,
  `explain <request-id>`, `explain <timestamp>`, `--last N`, `--all` and
  `--path` select other records. Exit 0 explained, 1 nothing matched, 2 usage
  error or unreadable log. It reads the log only and never re-evaluates.

### Audit
- **Additive (#106): records carry `repo_root`, and a fail-closed hook deny is
  recorded.** A hook that could not parse its payload or load its policy denied
  the call with no audit record at all, so the deny the agent saw could not be
  found afterwards. It is now written with an empty `rule_id`, `audit_kind:
  hook-fail-closed` and the reason the agent saw. Hook records also name the
  repository they were evaluated for, which is what `explain` scopes by.

### Tests
- **Fix (#406): repo guard tests no longer read another checkout's files.**
  Three guards that walk the repository skipped nested checkouts only by the
  name `.worktrees`, so an agent's worktree under `.claude/worktrees/` made
  `go test ./...` fail for as long as the agent ran. They now skip any
  directory with its own `.git` (`testenv.IsNestedCheckout`).

### Installer
- **Test (#146): the Defender exclusion is locked to the one binary.** A repo
  guard test now fails if `install.ps1` excludes anything other than exactly
  `<dest>\guardrail.exe`: a directory, a process name, an extension, or a
  `Set-MpPreference` that would replace the operator's own exclusion list.
  The exclusion only ever runs elevated, which CI is not, so nothing checked
  its scope before.

### Docs
- **Docs (#91): host × OS × shell compatibility matrix.**
  `docs/compatibility-matrix.md` states, per plane, OS and shell, whether
  guardrail is enforced and observed, registered only, unenforced, CI-tested
  only or unknown, and cites the evidence for each cell (a dated Windows run,
  audit records, research notes, ADRs, doctor wording). The per-OS table in
  `docs/stability-policy.md` now links to it instead of repeating it; the
  Linux and WSL cells it marked Enforced had no recorded run and are now
  operator-reported. `docs/operator-approvals.md` no longer says Windows
  approvals are fail-closed.
- **Docs (#98): getting-started guide.** `docs/getting-started.md` walks a
  new user from the pinned-tag installers through `guardrail setup`, passkey
  enrollment and the first approval, to reading the `guardrail doctor`
  verdict line and `guardrail next`, the exit codes 0 to 3, what a deny and
  an ask look like, and `guardrail explain`. Linked from the README.

## v0.23.12-dev (2026-09-26)

### Engine
- **Fix (#251): the rest of the go toolchain is classified.** `go generate`
  now asks (`P1.go-generate`): it runs the command in every `//go:generate`
  directive, which the hook never sees; `go generate -n` (list only) stays
  allowed. `go tool` keeps the distribution's tools (`pprof`, `cover`, `trace`,
  `vet`, ...) allowed and asks (`P6.package-install`) for a tool declared by a
  go.mod `tool` directive, which builds and runs third-party module code.
  `go install` of a module path or version keeps the `P6.package-install` ask;
  `go install` of the repository's own packages now asks as
  `P1.out-of-repo-write` (it writes into GOBIN, on PATH) and names
  `go build -o` as the in-repo alternative. Every `go get` still asks. The
  global `go -C dir` flag no longer hides the subcommand: `go -C sub run
  example.com/x@latest`, `go -C sub install ...@latest`, `go -C sub env -w
  GOPROXY=...` and `go -C sub mod edit -replace` were allowed and now get the
  verdict their unprefixed form gets. `go.exe` spellings are covered.
- **Fix (#146): deleting or moving away the enforcement binary is
  `P5.self-config`, and so is naming it in interpreter input.** `Remove-Item`,
  `ri`, `del`, `erase` (also under `cmd /c`) on `guardrail.exe` were allowed;
  wildcards that match the binary (`Remove-Item ~\.local\bin\*.exe`,
  `rm ~/.local/bin/guardrail*`), a trailing-dot spelling, and a POSIX `mv`
  that takes the binary as its source were missed too. They now deny. A
  literal path to the installed binary (`.../bin/guardrail`,
  `.../bin/guardrail.exe`) inside `python -c`, `node -e`, `perl -e`,
  `powershell -Command` input, or in a PowerShell line the parser cannot read
  (`[IO.File]::WriteAllBytes(...)`), denies the same way the Operator config
  already did: Guardrail cannot tell a read or a run from a write there, so a
  hash or a `& '<path>' doctor` through an interpreter is denied too; run
  `guardrail <command>` directly. `guardrail update`, `doctor` and `selftest`,
  the staged `.old` name, and a repository's `bin/*` build output are
  unaffected.

### CLI
- **Fix (#395): `guardrail help` lists every subcommand it dispatches.**
  `allow-baseline`, `next`, `daemon` and `help` itself were accepted but not
  listed; the `operator` subcommand line sat under `approvals`. `daemon` is
  marked internal, not a stable surface. A test now reads the dispatcher's
  `case` labels from `run.go` and fails when one is neither in the usage text
  nor in an explicit hidden list with a reason.

### Policy
- **Fix (#397): an unknown key in `guardrail.toml` is a warning, not
  silence.** The Overlay parser dropped every key it did not know (only
  unknown `recipes` settings failed), so a typo such as `waiver`, `[slot]` or
  `[slots] safe_root` did nothing and `doctor` said `verdict: healthy`. Each
  unknown key (an unknown table once) is now a policy warning naming the key
  and the file: `doctor` lists it and counts it toward the verdict line, `sync`
  prints it, and the hook passes it on with the other policy warnings. The
  Overlay still loads, so existing overlays and overlays written for a newer
  binary keep working.

### Docs
- **Docs (#93): GitHub issue templates.** `.github/ISSUE_TEMPLATE/` has issue
  forms for a bug (plane, OS, shell, `guardrail version`, the `guardrail
  doctor` verdict line, the audit record), an engine verdict (false positive,
  false negative, or a denial with no next step: the command, the verdict and
  rule ID, the expected verdict), a tool not covered by a plane's contract,
  and a feature. `config.yml` keeps blank issues and sends bypass reports to
  the private security advisory form.
- **Docs (#108): `docs/release-checklist.md`.** The release flow as the
  `chore(release)` commits run it: `## v0.23.43-dev (2026-11-16)` becomes a dated section,
  the README install pin moves in its three places, one release PR squashed,
  an annotated tag on the squash commit, `release.yml` publishes nine assets,
  and the tag is reported for the dotfiles pin. Updater changes verify on N+2,
  not N+1 (#94's exit code is the current instance: it shows first on the
  update from v0.23.11-dev to its successor). Linked from `OPERATIONS.md` and
  `CONTRIBUTING.md`.

## v0.23.11-dev (2026-09-26)

### Docs
- **Docs (#89): `CONTRIBUTING.md`.** Build, gofmt, vet and test commands for
  Windows and Linux (the WSL recipe), how to run the adversarial corpus and the
  contract fixtures, the house rules (TDD, conventional commits, one PR per
  issue, no attribution trailers, `TestWindows...` naming, no force-push), the
  rules enforced on agents, where a rule, MCP family, plane or ADR goes, and how
  to file an issue. The README's stale "Go 1.25" now says 1.26 and links it.
- **Docs (#103): `docs/stability-policy.md`.** What is stable (verdict format,
  hook protocol, CLI surface with the 0/1/2/3 exit-code contract, Overlay and
  Operator config formats), what is not yet (internal Go APIs, adapter
  behaviour, MCP registry schema, audit log, additive-only), the
  breaking-change process, and a per-plane support table (Codex on Windows is
  registered, unenforced: openai/codex#24453). Documentation only: no version
  is tagged or renamed.

### Update
- **Fix (#94): a failed post-install verification is a failed update.**
  `guardrail update` ran `doctor` and `selftest` on the new binary but returned 0
  whatever they said, so automation read an unhealthy update as success. It now
  exits 1 when either exits non-zero (3, operator action pending, is not a
  failure), says the binary was already replaced, and names the rollback
  (`guardrail update <previous version>`). `install.sh` and `install.ps1` tell a
  refusal before replacement ("left as it was") from a failed verification after
  it, and name the same rollback. Only a binary that has this fix reports it: an
  older updater still exits 0.

### Doctor
- **Feat (#105): `doctor` ends with one verdict line.** `verdict: healthy`, or
  `verdict: N problems (see above)`, counting everything doctor already prints
  in a warning register: policy warnings, an overlay warning or parse error, an
  unreadable operator config, a plane present but not registered (or disabled,
  unparseable, `CANNOT SPAWN`), unmarked legacy hook groups, ownership drift,
  Antigravity floor warnings, an unreachable engine, a spawn latency warning,
  credential-posture warnings and, with `--coverage`, uncontracted tools. The
  soft `NEVER OBSERVED FIRING` caveat is not counted. Exit codes are unchanged:
  plain `doctor` exits 0, `--coverage` keeps its exit 1, and a run that fails
  (exit 2) prints no verdict. It follows the next-steps block, so it is the last
  line.

## v0.23.10-dev (2026-09-26)

### Engine
- **Fix (#381): installs and remote-code launchers are asked about under every
  spelling, not only `pip install` and `npm install`.** `python -m pip install`,
  `pipx install|run`, `uv pip install|sync`, `uv sync|add|tool install`,
  `poetry install|add|update`, `bun install|add`, bare `yarn`, and the
  fetch-and-run launchers `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`,
  `uvx` were allowed silently. They now get the same `P6.package-install` ask
  (and `python -m pip` keeps the `P6.registry-redirect` deny). `graft init`,
  `uninstall`, `upgrade` and `build --deep` ask too. Read-only forms (`pip list`,
  `uv --version`, `poetry show`, `graft ask`), `--no-install` launches and
  launches of a local path stay allowed.
- **Fix (#146): a session could replace the enforcement binary with a plain
  copy.** `Copy-Item <asset> ~\.local\bin\guardrail.exe -Force` was allowed.
  Two causes: the `P5.self-config` globs named `guardrail` but not
  `guardrail.exe`, and the write-target reader only knew the POSIX spellings, so
  the Windows copy, move and content commands were invisible to the rule. It now
  reads the destination (and, for a move or rename, the source) of `Copy-Item`,
  `copy`, `cpi`, `Move-Item`, `move`, `Rename-Item`, `xcopy`, `robocopy`,
  `Set-Content`, `Add-Content`, `Out-File`, `Tee-Object` and `New-Item`, including
  directory destinations, wildcard sources and robocopy file lists, and denies
  them as `P5.self-config` on the installed binary in either spelling. The same
  cmdlets now also deny on the other self-config paths (`.claude/settings.json`,
  `guardrail.toml`, ...). `guardrail update` and the installer replace the binary
  themselves and are unaffected; `guardrail.exe.old` staging names stay clear.

### Setup
- **Fix (#322): a hook event a newer release stops generating no longer leaves
  its old guardrail group on disk.** The merge only visited events the new
  fragment still emits, so a registration written by an older release kept its
  owned group under the dropped event and `guardrail setup` failed its
  convergence check ("still differs after approval") on every run. The merge now
  also removes guardrail-owned (and legacy unmarked guardrail) groups under an
  event the fragment dropped, keeps the operator's own groups and every
  untouched event, and retires the ownership record so `plane disable` and
  drift stay exact.

### Approvals
- **Fix (#126): the canonical egress grant/revoke action is recognised in any flag
  order.** `guardrail egress grant --host x --scope repo` and the `--flag=value`
  spellings fell past the operator-action guard, which only matched
  `--scope` first, so the agent got no approval request for a command the CLI
  accepts. The guard now parses the arguments (each of `--scope` and `--host`
  exactly once, clean values, no shell syntax) instead of matching one fixed
  spelling; extra, unknown, missing or duplicated flags and anything chained
  stay non-canonical.
- **Fix (#383): the approval ceremony no longer leaves an operator guessing which
  authenticator to use.** On a machine with a Windows and a WSL instance, the
  page fired its WebAuthn request the moment it loaded, so an operator met a
  small system dialog with no context, chose "iPhone or Android device", scanned
  the QR code (which "linked"), and the phone answered "No passkeys available":
  a passkey for the rpId `localhost` lives only where it was enrolled. Cause: the
  enrollment page never sent the authenticator's transports, though the store
  records them when they arrive, so every stored credential had `transports:
  null` and the browser, told nothing, offered every option including a phone.
  Enrollment now sends `getTransports()` (guarded for browsers without it), so
  credentials enrolled from now on narrow the prompt. The approval page now says
  which guardrail instance is asking (`WSL Ubuntu-24.04 on <host>`), explains
  that passkeys for localhost cannot live on a phone, and, when the ceremony
  fails, names what to do next (`guardrail operator recover-reset`, then
  `guardrail operator enroll`, choosing this device). `doctor` prints
  `operator authenticators: N authenticators: X synced, Y device-bound;
  transports recorded for Z of N`, so "which device can approve" has an answer.
  `docs/operator-approvals.md` documents the WSL topology. Credentials enrolled
  before this change still have no transports; the doc says how to replace them.

### Policy
- **Feature (#363): `guardrail allow-baseline`, a reviewed list of Claude Code
  allow rules that are safe to put in your own settings.** It replaces the
  explicit-allow channel first proposed on that issue, which is withdrawn: the
  Engine blocks and never approves, and Claude Code's permission prompts are its
  own, driven by an allow list in a file the operator owns (ADR-0028). The
  baseline is documentation for that file, and guardrail writes none of it.
  "Safe" is a definition the operator already accepted: the verification
  commands guardrail runs for them at session end, taken from the recipe registry
  so the two cannot disagree (`go build|test|vet`, `pytest`, `ruff check`, `mypy`,
  `tsc`, `eslint`, `npm test`, `cargo test`, ...), plus read-only package queries
  and graft's read-only subcommands, allowed **by subcommand**. Installs and
  adds, remote launchers (`npx`, `dlx`, `uvx`), arbitrary code (`node <file>`,
  `python -c`, `npm run <any>`) and graft's mutating subcommands (`init` writes
  agent config and Claude hooks, `upgrade` runs `npm install -g`, `uninstall`,
  `build --deep`) are deliberately outside it, and a test fails if a rule that
  could match one is ever added. `guardrail allow-baseline` lists the rules with
  the reason for each, `--json` prints them as a `permissions.allow` block (the
  same block is in `docs/allow-baseline.md`, and a test fails if the two
  disagree), and `--check` compares your list with it: which rules you lack, and
  which of yours are broader than the baseline with the reason (a blanket
  `Bash(graft:*)` also runs `graft init` and `graft upgrade`). `doctor` gains one
  advisory line. There is deliberately no apply.

## v0.23.9-dev (2026-09-26)

### Policy
- **Fix (#377): a recursive delete outside the repository is denied when its
  path is a tracked variable followed by a literal glob.** `T=/etc; rm -rf
  $T/x*` was only asked about (`P3.unresolved`) while `rm -rf /etc/x*` and
  `rm -rf "$T"/x*` were `P1.rm-rf` denials. A literal glob after an unquoted
  variable is left unresolved on purpose (NF5b: a glob expands to many
  arguments, so a judgement about one path does not cover it), and the
  recursive-delete check skipped every unresolved operand. It now asks the one
  question it needs, whether the target can be outside the repository, using the
  operand as it would be typed out, and denies exactly when the literal would be
  denied. The word stays unresolved for every other rule, so `T=/etc; cat
  $T/*.conf` and `S=/tmp/scripts; bash $S/*.sh` still ask, and a glob that
  arrives in a variable's value, several fields, a substitution, an unknown
  variable and an extglob opener formed across the boundary are still not
  resolved. It also holds through `command` and `env` wrappers. A note on
  measurement: deleting a specific path under the system temp directory is
  allowed by design, and `$HOME/x` was already a denial.

### Installation
- **Fix (#374): the first update onto a release that has `guardrail next` now
  shows the next-steps block too.** `update` is run by the binary being
  replaced, and only `v0.23.6-dev` and later call `next` from it, so an operator
  updating from an older release saw doctor and selftest and no steps, exactly
  when they were needed most. Every updater does run the *new* binary's
  `doctor`, so `doctor` now ends with the same block (only when something is
  owed, computed by the same `nextSteps()` as `guardrail next`). A current updater
  marks the verification runs it starts (`GUARDRAIL_UPDATE_RUN`, cleared when
  `update` returns) and prints the block itself, last, after selftest, so it is
  not shown twice.

### Tests
- **Fix (#367): the adversarial suite no longer leaves a 20 MB build directory
  and an approval daemon behind on Windows.** A test that runs the real binary
  can make it spawn the detached approval daemon, and on Windows a running image
  cannot be deleted, so `TestMain`'s `RemoveAll` of the build directory failed
  and its error was discarded: 133 directories (2.7 GB) accumulated in `%TEMP%`
  on one machine, and finished test worktrees could not be removed
  (`Device or resource busy`). Measured: one full run left exactly one daemon and
  one directory; after this change a full run leaves none. Every child
  environment in the suite is now built by `adversarialChildEnv`, which registers
  a cleanup that finds the daemon serving that test's pipe and terminates it, but
  only after confirming the process is this suite's own binary. `TestMain` now
  retries the removal and reports a failure instead of swallowing it, and sweeps
  `guardrail-adversarial-*` directories older than a day that hold nothing but a
  built binary (leftovers of killed runs). The client's refusal to talk to a
  daemon that is a different program (ADR-0021) is unchanged; the test asks the
  OS which process serves the pipe. New `approval.EndpointFor(stateRoot)` names
  the endpoint a process with a given state root would use.

## v0.23.8-dev (2026-09-26)

### Hooks
- **Fix (#372, #335, #357): `plane enable` of an already-registered plane can
  be approved again.** Re-enabling a registered plane sends more than the plane
  list: `reconcile_ownership` (#335) and, while the retired settings floor is
  still on disk, `prune_floor` (#357). The approval broker accepted exactly one
  parameter, so it refused every such request and the daemon answered with the
  opaque `approval request unavailable`; the operator saw
  `approval request failed: approval request unavailable` and the change could
  not be approved. That blocked applying the Antigravity hook fix (#353/#354) and
  the floor prune to any machine that already had the plane registered. The
  command tests stub the transport and call the approved handler directly, so
  they never met the broker's validation or its store; new tests go through both.
  The broker now accepts exactly `planes`, `reconcile_ownership` and `prune_floor`
  for a plane enable (the last two only there, each bound to the planes in the
  request; `prune_floor` only for claude and opencode) and rejects every other
  key. It also persists them: the store kept only `planes`, so an approved enable
  would have run without its reconcile or its prune. The approval summary the
  passkey covers now says when an enable also removes retired floor entries.
  A rejected request is reported as `approval request malformed`, not as the
  same words as a failed browser start.

## v0.23.7-dev (2026-09-26)

### Installation
- **Change (#364 follow-up): `setup` and `plane enable|disable` exit 3, not 2,
  when an enrolled operator has no interactive terminal.** A change that needs a
  passkey approval needs a terminal to host it, so with none attached the work
  is waiting on the operator, which is what exit 3 means ("operator action
  pending"), not a usage error. Exit 2 goes back to meaning only usage and
  unsupported platform, so an installer, CI or a dotfiles apply can treat every
  "waiting on a human" outcome the same way and no longer has to avoid `setup`
  with `--no-setup` to keep the two apart. The refusal text is unchanged and is
  followed by the same `operator action pending: …` remedy the other pending
  cases print. `setup` now validates its arguments before the terminal check, so
  a mistyped flag is still exit 2 whether or not a terminal is attached.
  `operator`, `recover`, `web-research` and `approvals` are interactive by nature
  and keep exit 2. The first-install bootstrap still needs no terminal and exits
  0. The installers' `setup` probe is unaffected: it treats a binary as lacking
  `setup` only for exit 2 plus "unknown subcommand". **Behaviour change:**
  callers that matched exit 2 for "no terminal" must match 3.

## v0.23.6-dev (2026-09-25)

### Installation
- **Feature (#364): `update`, `setup` and the installers end with the steps
  still owed to the operator, and exit 3 now means "operator action
  pending".** New read-only `guardrail next` prints an ordered block computed
  from the current state (a plane whose handlers or hook spelling changed, the
  retired settings floor `plane enable` will remove, an operator who is not
  enrolled, restarting the agents) and prints nothing when nothing applies. It
  shares `setupEnableReason` with `setup` and `plane enable`, so the three never
  disagree, and it never changes a file or opens an approval. `update` runs it
  last through the freshly installed binary, `setup` ends with it for planes it
  was not asked about (bootstrap keeps its own instruction), and `install.sh` /
  `install.ps1` run it when setup is skipped, tolerating a release that predates
  it.
  Exit code 3, previously only "no authenticator enrolled", now covers every
  case where the work waits on the operator: the approval daemon not running,
  and a request that was denied or expired. Each prints an `operator action
  pending: <cause>` message that says what is still true (what is registered
  keeps enforcing, nothing was loosened) and how to finish (`guardrail setup`
  from an interactive terminal, approve, re-run the provisioning). A genuine
  failure still exits 1, so an unattended caller no longer has to match log text
  such as "approval request" to tell them apart. **Behaviour change:** denied,
  expired and daemon-unavailable outcomes of `setup` and `plane enable|disable`
  exit 3 instead of 1. The installer headers document the code.

### Tests
- **Fix: the linked-worktree engine tests no longer collide when two test runs
  share a checkout.** They built their repository under one fixed directory
  (`internal/engine/guardrail-worktree-tests`) and removed it on cleanup, so
  overlapping runs (Stop hooks from parallel sessions, agents sharing a
  checkout) deleted each other's repositories and failed with `could not lock
  config file: File exists` and `cannot lock ref 'HEAD'`. Reproduced with three
  concurrent runs before the change and clean after. Each test now takes its own
  `guardrail-worktree-tests-*` directory.
- **Fix: the linked-worktree fixtures can no longer commit into the checkout
  that encloses them.** Their git commands relied on git discovering the
  repository from the working directory, so a fixture whose `.git` vanished (a
  racing cleanup) made git climb to the real repository and commit the test's
  `init` there, which is how an unsigned empty commit landed on a real PR
  branch. The helpers now pin `--git-dir` to the fixture's own `.git`, so a
  missing one is an error. A regression test reproduces the leak (the enclosing
  repository gained a commit) and passes with the pin.

## v0.23.5-dev (2026-09-25)

### Policy
- **Feature (#357, ADR-0028 phases B and C): guardrail stops writing a
  permissions floor into Claude and OpenCode settings, and `plane enable`
  removes the one it wrote earlier.** The Engine enforces everything the floor
  mirrored, and a second copy in a file you own drifts and cannot be told apart
  from your own entries. `ClaudeConfig` now writes hook registration and the
  one `Bash(guardrail fetch:*)` allow; `OpencodeConfig` writes the plugin entry.
  Codex keeps its native floor (ADR-0028's exception plane); Antigravity never
  had one.
  `guardrail plane enable <plane>` (and `setup`) now also removes every entry
  that is exactly something guardrail generated, in this or an earlier release,
  including the retired `dd` / `git clean` / `rm -rf` globs and the pre-#270
  untranslated OpenCode globs. It keeps your own entries, any value you edited,
  OpenCode's `bash "*"` base rule, and every other key. It announces the count
  first, the operator's passkey covers it (the approved request names
  `prune_floor`), it retires the ownership records, and it is idempotent.
  The approval-less first-install bootstrap never prunes: it can only tighten
  (ADR-0030). Measured on a copy of one operator's real files: Claude 247
  permission entries and 11,185 bytes down to 5 allows and 3,598 bytes;
  OpenCode 18,239 bytes down to 609.
  **Behaviour change:** `sync` and `gen-config` no longer copy an overlay's
  `secret_globs` into the repo's Claude `permissions`; the Engine applies the
  overlay at hook time. If the Engine is unreachable a Claude session is
  unguarded, the exposure ADR-0028 accepts and `doctor` reports (#151).
- **Fix (#355): `P3.unresolved` no longer holds a path-free builtin after an
  uncertain `cd`, and says what is actually uncertain.** After a command that
  changes the filesystem (`mkdir`, `git worktree add`), a `cd` may or may not
  succeed, so the working directory after a following `;` has two possible
  values, and every later command was held as "unresolved" even when nothing in
  it was: `mkdir -p out && cd out; echo done` asked. `:`, `true`, `false`,
  `echo`, `printf` (without options) and `pwd`, written literally on a plain
  call with no redirect, assignment, wrapper or function/eval body, are no
  longer held for that reason alone. Everything else asks exactly as before:
  relative paths and programs, redirects, `printf -v`, `eval`, `command`/`env`/
  `sudo` wrappers, command substitution, and functions or aliases shadowing a
  builtin. When the hold is about the working directory, the reason now says so
  and names the way out (join with `&&`, use `git -C <dir>` or absolute paths,
  or split into separate calls) instead of blaming an unresolved value that is
  not there. Real unresolved values keep the old wording.

### Hooks
- **Fix (#353): the Antigravity hook command no longer breaks under agy's
  `cmd /C` spawn.** agy passes the command line through Go's exec, which turns
  every `"` into `\"`; `cmd.exe` then looked for a program named
  `\"C:/…/guardrail.exe\"` and denied every tool call. A Windows binary path
  that needs no quoting is now written bare, with forward slashes, which both
  `cmd.exe` and a POSIX shell accept. A path with a space keeps its quotes
  (no quote-free spelling exists for it). Claude's spelling is unchanged.
- **Fix (#353): `doctor` now spawns each Antigravity hook command the way agy
  does.** It previously read `hooks.json` and reported "guardrail integration
  registered" while every tool call was denied. Each guardrail-owned command's
  executable is run as `cmd /C <exe> version` through Go's exec (which writes no
  audit record); one that cannot be reached is a WARNING naming the hook, the
  cause and the fix (`guardrail plane enable antigravity`). Windows only; a
  no-op elsewhere.
- **Fix (#358): a binary path containing a space now works under agy when the
  volume has 8.3 short names.** Such a path needs quotes, which agy's `cmd /C`
  spawn cannot deliver, so the Antigravity hook command is written with the
  path's 8.3 short name (`C:/PROGRA~1/…`) instead. When no usable short name
  exists the quoted spelling stays, `doctor` reports it as before, and `setup`
  now warns before arming Antigravity for a path agy cannot spawn.

## v0.23.4-dev (2026-09-25)

### Policy
- **Feature (#351): operator-controlled native web-research enforcement.**
  `guardrail web-research on|off|status` separates strict web controls from
  unrelated protections. Off permits recognized native research, including
  Codex batches and result references, and explicitly disclaims outbound-data
  enforcement. Changes require authenticated operator approval. Verified fresh
  setup records off; existing, missing or invalid configuration stays strict.

### Tests
- Add a read-only Codex execution-contract probe for native Windows and
  WSL/Linux. It records shell/directory requests, actual hook payloads and
  execution evidence separately, including code-mode calls. A successful
  observation never claims Guardrail enforcement or trusted shell metadata.

### Hooks
- **Fix (#349, partial): Codex post-tool policy feedback now states that the
  tool already ran.** It no longer presents an after-the-fact finding as a
  prevented action or pending approval. Policy decisions and blocking feedback
  are unchanged; actionable pre-execution approval remains separate work.
- **Fix (#342): Codex Windows hook commands no longer die in the configured
  shell before reaching Guardrail.** `commandWindows` is now a quote-free,
  encoded PowerShell launcher, so it parses correctly whether Codex is using
  PowerShell or `cmd.exe`. The launcher leaves Codex's stdin inherited instead
  of piping it through Windows PowerShell, which preserves the JSON input
  without a UTF-8 byte-order mark. The evaluator returns documented
  event-specific JSON for Windows policy blocks—including the fail-closed
  refusal when Codex does not identify its command shell—avoiding PowerShell's
  conversion of a nested exit 2 into exit 1. Installed hooks retain the owned,
  inspectable batch wrapper.

### Installation
- **Fix (#324): unattended Windows installs can explicitly defer a disable.**
  `install.ps1 -State disabled -SetupIfInteractive` now installs or updates
  the requested binary but, when stdin is redirected, leaves the current plane
  state unchanged, exits successfully and prints the interactive
  `guardrail setup --state disabled` command needed to finish. Without the new
  switch, the terminal refusal and exit code 2 remain unchanged.
- **Fix (#323): a later Windows uninstall now removes rename-aside leftovers.**
  When `guardrail.exe` is already gone but the install directory contains an
  owned `guardrail.exe.old`, update staging file or install staging file,
  `install.ps1 -Uninstall` sweeps those remnants, removes an empty destination
  from the user PATH and drops the stale Defender exclusion before reporting
  that nothing is installed. A destination that was genuinely empty remains
  untouched, and a shared destination keeps its PATH entry.

## v0.23.3-dev (2026-09-24)

### Installation
- **Fix (#334): Antigravity coverage follows its effective MCP configuration.**
  An absent or empty global `~/.gemini/config/mcp_config.json` now means no
  servers from that source, not a parse/install failure. Default discovery
  merges the global (or legacy CLI) file with every
  `~/.gemini/config/plugins/*/mcp_config.json` bundle, including duplicate
  server declarations, so live plugin-provided tools reach the coverage gate.
  An explicit missing `--config` remains an error. If coverage fails only
  after this setup run already enabled planes, setup reports coverage as
  unknown, continues through selftest and status, and exits success when those
  checks pass; an already-consistent run still treats coverage failure as an
  error.
- **Fix (#335): the ownership-drift reconcile hint now converges.** `setup`
  and `plane enable` include manifest `Missing` and `Stale` entries in their
  shared re-enable rule, and carry that exact repair intent through the
  approval daemon. The approved merge retires records for entries no longer
  present and adopts exact current generated entries that predate the manifest,
  while an ordinary merge still never claims an identical operator-owned rule.
  Doctor now calls a missing manifest entry ownership drift rather than floor
  drift: Codex has no declarative floor, and Claude's current floor can be
  complete while an older recorded hook entry is absent.

### Tests & CI Portability
- **Test: `TestSetupReenablesOnHandlerDrift` asserts the generator's hook
  spelling, not the raw path.** On Windows `HookCommand` writes the binary
  quoted with forward slashes so the hook survives a POSIX shell (#149); the
  test looked for the JSON-escaped backslash path and failed on every Windows
  host while CI's Windows filter never ran it. It now compares against
  `genconfig.HookCommand`, and `TestWindowsSetupReenableWritesTheCrossShellSpelling`
  runs the same re-merge on the Windows CI slice and pins that every hook a
  setup re-enable writes there is quoted and backslash-free.

## v0.23.2-dev (2026-09-24)

### Grants & Approvals
- **Feature (#326, ADR-0030): a first install arms the planes before the
  operator enrolls.** With no operator authenticator enrolled there is nothing
  to approve against, so `guardrail setup` and `guardrail plane enable`
  register the hooks and the permissions floor **without an approval and
  without a terminal**, run the coverage gate and `selftest`, write one
  `operator-action` audit record with `transport: bootstrap`, and end with the
  one-time instruction to `guardrail operator enroll`. The installer therefore
  arms a fresh machine in one unattended run (`chezmoi apply` included), and
  `--no-setup` becomes optional. **The approval-less path can only tighten:**
  `setup --state disabled`, `plane disable`, `recover`, grants, waivers and
  credential management keep exit 3 until a passkey exists, so a deleted
  `authenticators.json` unlocks more guarding and nothing else. No marker, no
  elevation check: the rule is "not enrolled, and the action is enable".
  `doctor` reports `planes armed by bootstrap` until enrollment.
- **Fix (#326): a machine with no enrolled operator now says so instead of
  "approval daemon unavailable".** `approval.Submit` propagates the daemon's
  reply error; `ErrDaemonUnavailable` now means exactly that (nothing answered
  on the socket and none could be spawned), and `SubmitOnDemand` no longer
  respawns a daemon that is live but refused the request. The daemon replies
  `no operator authenticator is enrolled` (`approval.ErrNotEnrolled`, raised by
  the credential store's `BeginAssertion`) when no ceremony can begin.
- **Fix (#326): `setup --state disabled`, `plane disable` and `recover` preflight
  enrollment.** When something needs an approval and no authenticator is
  enrolled they stop before submitting, print `run 'guardrail operator enroll'
  … then '<the command to re-run>'`, and exit **3** — distinct from 1
  (denied/expired/failed) and 2 (usage/no terminal) so installers and dotfiles
  runs can tell "needs enrollment" from a failure. A run with nothing to
  register or remove never needs enrollment and stays exit 0. `install.sh` and
  `install.ps1` pass the code through.
- **Change (#326): `doctor` names the reason.** `operator approvals: disabled
  (no authenticator enrolled; run guardrail operator enroll)` replaces the bare
  `disabled`, which read like a setting.

### Engine Enforcement & Policy
- **Change (ADR-0030): a mediated session cannot invoke guardrail's own
  lifecycle commands.** `P5.self-config`, which already denied the
  after-hours posture switch from a session (directly and through opaque
  interpreter input, ADR-0012), now also denies `guardrail setup`,
  `plane enable|disable`, `operator …` and `recover …`. With the bootstrap no
  longer needing a terminal, this is what keeps an armed plane from
  re-arming, disarming or re-enrolling itself, or registering a different
  binary's hooks. Read-only subcommands (`plane status`, `doctor`,
  `selftest`, `audit`, `version`) stay allowed. The adapters give the same
  "put it in a file" guidance for an opaque mention as they already did.

## v0.23.1-dev (2026-09-23)

### Installation
- **Feature (ADR-0029): `install.sh`, the installer for Linux, macOS and WSL.**
  POSIX `sh`. `sh install.sh --version <tag>` resolves the asset for this
  OS/arch, downloads it with the tag's `SHA256SUMS`, verifies it
  (`sha256sum`, `gsha256sum` or `shasum -a 256`) and installs it to
  `~/.local/bin/guardrail`; any failure leaves the destination untouched.
  An existing binary at or above the `v0.19.2-dev` self-update floor is moved
  with `guardrail update <tag>` instead, and one already at the tag is left
  alone. It then runs `guardrail setup` and exits with its code. Flags:
  `--version` (exact tag, required except with `--uninstall`; `latest` exits 2), `--state
  enabled|disabled`, `--dest`, `--base-url` (URL, `file://` or a directory),
  `--no-setup`, `--uninstall`, `--purge`, `--help`.
- **Feature (ADR-0029): `install.ps1`, the Windows twin.** Windows PowerShell
  5.1 and PowerShell 7, same flags spelled `-Version`, `-State`, … . Adds
  `Unblock-File`, the user-PATH entry, and a Microsoft Defender exclusion for
  the exact `guardrail.exe` path (#146); without elevation it prints the
  `Add-MpPreference` command and continues. `-Uninstall` also removes the
  exclusion, and the PATH entry only when the install directory is empty
  afterwards (it is shared with other tools); a `guardrail.exe` still in use
  is renamed to `guardrail.exe.old`; `-Purge` removes all three Windows state roots
  plus `%USERPROFILE%\.local\share\guardrail`.
- **Feature (ADR-0029): `guardrail setup [--state enabled|disabled] [--planes
  <list>]`, the post-install reconcile.** Re-registers every detected plane
  that is not registered, whose permissions floor drifted, or whose
  registered handlers differ from what this binary generates; consistent
  planes print `already enabled`. One approval for the batch, then
  `doctor --coverage antigravity` (when `agy` is on PATH) and `selftest`, then
  a per-plane status line. `--state disabled` disables every registered plane.
  Needs an interactive terminal (exit 2 otherwise) and refuses to register the
  updater's staging or `.old` path.
- **Fix (#317): a binary swap no longer leaves stale handlers registered.**
  `plane enable` skipped any already-registered plane unless its floor had
  drifted, so an upgrade that changed the hook command shape kept the old
  handlers. `setup` and `plane enable` now share one reconcile rule: they
  compare every owned hook group (event, matcher, handler command and
  timeout) against this binary's and re-merge on any difference. `setup`
  restarts the approval daemon first, so the merge runs in this binary, and
  checks afterwards that the plane converged. Run it after `guardrail
  update` (the installer does).
- **Release: the installers are release assets.** `scripts/build-dist.sh`
  copies `install.sh` and `install.ps1` into `dist/` and lists them in
  `SHA256SUMS`; `release.yml` uploads them and includes them in the build
  provenance attestation.
- **Release: `SHA256SUMS` is normalized to text-mode lines.** Tools that emit
  `<hash> *<file>` (binary mode) are rewritten to `<hash>  <file>`, so every
  line has one shape whichever OS built `dist/`.
- **CI: new `installer` job on ubuntu, macos and windows.** Builds `dist/` and
  runs the `test/installer/` harnesses against it with `--base-url`, no network:
  clean install, already-at-version, tampered and missing checksums,
  `latest` rejected, self-update above and bootstrap below the floor,
  uninstall and purge; `shellcheck -s sh install.sh` on ubuntu; `install.ps1`
  under both PowerShell 7 and Windows PowerShell 5.1.
- **Docs.** README Install is now download → verify → run the installer;
  OPERATIONS.md gains "Install, update, disable, uninstall"; ADR-0029 records
  the contract with the dotfiles. The README's four `gen-config --merge` lines
  are gone.

## v0.23.0-dev (2026-09-23)

### Engine Enforcement & Policy
- **Fix (#282 M1, #288): deny working-tree and repository root deletion.** Semantic
  containment previously allowed recursive/forced deletion of the current working
  directory (`.`), parent (`..`), and repository root (`$PWD`) because they
  resolved inside the repository. `isWorkingTreeDeletion` now checks deletion
  targets against session CWD and repo root; matching targets deny under
  `P1.rm-rf`. Unresolvable operands fail closed to `P3.unresolved`. Deletions of
  subdirectories within CWD and safe-root siblings remain permitted; non-recursive
  `rmdir` retains `P1.rmdir` ask. Honors operand classification: uses effective
  directory from cd tracking (`NF-6`), skips find callbacks (`NF-9`), and respects
  chroot re-rooting (`P3.unresolved`).
- **Fix (#255, #269): judge POSIX paths in POSIX coordinates, denying `rm -rf /`
  on Windows.** Bash command path tokens are POSIX while Windows host paths are Win32.
  `authorizedPath` previously used `filepath`, which treats `/etc` and `/` as
  Win32 relative paths, causing absolute POSIX paths to be misclassified as
  inside the repository. Paths are now evaluated in their source dialect before
  explicit translation, closing 29 adversarial cases (`bash -c`, `busybox`,
  `chroot`, `setsid`, `docker`, `ssh`). `/c/repo` translates to `C:\repo`; `/tmp`
  maps to the host temp root with system temp containment. `mv` source path dialect
  preserved (#283).
- **Fix (#228, #275, #289 M2/M3): classify GitHub CLI porcelain commands.** The
  Engine previously mediated only `gh api` calls while ordinary porcelain commands
  were allowed:
  - `gh repo delete`: **denied** (`P2.gh-repo-delete`).
  - `gh secret set/delete`, `gh variable set/delete`, `gh repo edit`,
    `gh ruleset ...`: ask (`P2.gh-protection`, shared with `gh api` protections).
  - `gh repo archive/rename/transfer`: ask (`P2.gh-repo-admin`).
  - `gh pr merge`: ask (`P2.gh-pr-merge`).
  - `gh release create/delete/edit/upload`: ask (`P6.publish`).
  - `gh workflow run/enable/disable`: ask (`P2.gh-workflow-dispatch`).
  - `gh auth refresh -s ...`, `gh auth login --scopes ...`, `gh auth switch`:
    ask (`P2.gh-auth-scope`).
  - `gh auth logout`: asks (`P2.gh-auth-logout`, M3).
  - `gh ssh-key add/delete`, `gh gpg-key add/delete`: ask (`P2.gh-account-key`, M2).
  - Reads (`gh secret list`, `gh release view`, `gh pr checks`, `gh run view`,
    `gh auth status`, `gh ssh-key list`) and unscoped `gh auth login/refresh`
    remain allowed. Command assignment prefixes (`GH_TOKEN=...`, `env`) are
    stripped before classification (`NF-5b`/`NF-19`).
- **Fix (#228, #252): mutating GitHub repository protections via `gh api` asks.**
  `gh api` calls that create, update, or delete branch rulesets, repository
  bypass actors, actions permissions, or release immutability ask under
  `P2.gh-protection`. Parses HTTP method flags (`-X`, `--method`) and infers
  mutations from body flags (`-f`, `-F`, `--field`, `--raw-field`, `--input`).
  `gh api graphql` containing `mutation` queries asks. Reads stay allowed.
- **Fix (#235, #264): classify credentialed CLIs before they publish, deploy, or bill.**
  `npm publish`, `docker push`, `kubectl apply`, `terraform apply`, `vercel --prod`
  and their mutating operations ask under dedicated family IDs (`P6.publish`,
  `P6.cluster-mutate`, `P6.cloud-mutate`, `P6.deploy`). Reads (`kubectl get`,
  `docker pull`, `terraform plan`, `npm view`) and `--dry-run` remain allowed.
  Known-local Kubernetes contexts (`kind-`, `minikube`, `docker-desktop`,
  `k3d-`, `rancher-desktop`) remain allowed; unstated contexts ask. Cloud CLIs
  enforce unknown-means-ask for mutating commands.
- **Fix (#251, #262): classify the Go toolchain per subcommand.** `go run <remote>`
  and `go mod download` ask as network fetchers; fetcher environment levers
  (`GOPROXY`, `GONOSUMDB`, `GOFLAGS`, `GOSUMDB`, `GOINSECURE`, `GOPRIVATE`) and
  `go mod edit -replace` deny; `go mod edit` asks; `-toolexec`/`-vettool` ask.
  Tokenizer captures shell assignment prefixes for Go fetcher variables.
  `go build` and `go test` remain allowed.
- **Feature (#140, #280): machine power control asks in every shell, never night-relaxed.**
  `shutdown`, `reboot`, `systemctl poweroff` and PowerShell equivalents ask under
  `P1.power-control` and are excluded from overnight relaxation.
- **Feature (#267, ADR-0026): pin built-in and overlay verdict combination by severity.**
  Overlay rules can tighten a built-in rule but never loosen it; equal verdicts
  report the built-in rule attribution.

### Grants & Approvals
- **Feature (#173, #272, #273, ADR-0027): operator-issued grants for one exact command.**
  `guardrail approvals grant --repo <path> --rule <id> --command '<exact-command>'`
  authorizes an exact command string without wildcarding or normalization. Single-use
  by default (`--uses N` raises), 30-minute default TTL (capped at 24h). Interactive
  terminal issuance only, showing verbatim quoted command text. Cannot relax
  outward reach (`capability-external`, `capability-web-search`, `unknown-native-tool`)
  or fail-closed backstops. Both issuance and consumption are audited under
  `ask-allowed-by-operator-grant`; revocable via `guardrail approvals revoke`,
  inspectable via `guardrail approvals list --grants`.
- **Fix (#129, #265): an Ask verdict now specifies which approval path applies.**
  Policy asks explicitly state that no approval URL, daemon, or `approvals` command
  exists for the rule and direct the agent to prompt the operator. Broker asks surface
  the approval URL. Prevents models from hunting for non-existent approval machinery.
- **Feature (#242): machine-readable guidance metadata for deny verdicts.**
  Deny verdicts carry structured metadata for downstream integration tooling.

### Windows Transport & Session
- **Feature (#253, ADR-0025): resident daemon and named-pipe transport on Windows.**
  Persistent resident daemon/broker serves hook evaluations over Windows named pipes
  (`\\.\pipe\`), reducing per-call evaluation latency from process-startup and AV
  scanning overhead to sub-millisecond speeds.
- **Feature (#248, ADR-0024): Windows agent experience improvements.**
  MSYS mount handling, inspectable Codex wrappers, and degraded UX advisories.
- **Fix (#266, #279): serialize local lock contention and separate lock budgets.**
  Local session lock contention is serialized under concurrency, and local vs. OS
  lock budgets are separated to eliminate spurious contention timeouts.
- **Chore (#237, #238): dependency updates.**
  Bumped `mvdan.cc/sh/v3` from 3.10.0 to 3.14.1 and `github.com/gofrs/flock` from 0.12.1
  to 0.13.1.

### Declarative Floor & Reset Work
- **Fix (#278, #282, ADR-0028 Amendment 1): guardrail-owned settings entries are
  precisely removable.** Permission entries are bare strings and bare keys sharing a
  container with the operator's own, so nothing in the file said whose was whose.
  Three consequences: `plane disable claude` removed nothing (its branch handled
  `hooks` only, leaving all 243 floor entries in a file the operator had just asked
  guardrail to stop writing to); `plane disable opencode` removed everything,
  deleting the whole `permission` block *and* the whole `plugin` array — which on a
  real machine **unregisters the operator's own plugins**, live user-data
  destruction independent of the reset; and drift was invisible, 24 entries behind
  on Claude and 42 on OpenCode, discoverable only by regenerating and diffing by
  hand.
  A sidecar manifest in `$XDG_STATE_HOME/guardrail/manifests/<plane>.json`
  (`%LOCALAPPDATA%` on Windows) now records what guardrail wrote. It is the **diff
  of the target document across a merge**, which makes one mechanism cover a string
  in Claude's `permissions.deny[]`, a key in OpenCode's `permission.bash{}` and a
  group in `hooks{}` rather than a schema per config shape.
  The record stores the **prior value**, not just ownership, and that is the
  load-bearing part. Merging does not simply write guardrail's entries: where both
  sides name a pattern the stricter verdict wins, so guardrail *overwrites* an
  operator value that was looser. A manifest recording only ownership would make
  removal delete the key and the operator's setting would be gone — the same harm
  the manifest exists to prevent, reintroduced by the fix for it. Removal restores.
  The diff shape earns a second property: an entry guardrail generated but did not
  actually change, because the operator already had it, produces no diff, so
  guardrail does not claim it and removal leaves it alone.
  The record accumulates across merges. Merging is idempotent and gets run
  repeatedly, so a second merge's diff is empty; writing that would erase the record
  of everything the first wrote and leave the entries orphaned in the settings file.
  Where both describe the same slot the recorded prior wins, since on a re-merge the
  value guardrail sees as prior is its own first write.
  Operator edits are left and reported, never reverted — the value is theirs now.
  Absent manifests are ordinary (every installation predating this has none, and
  state directories get cleared), so removal falls back to hooks by their
  `guardrail-` id, the opencode plugin by basename — the identification the merge
  path already had and the removal path never used — and permission entries by
  regenerating current output and removing only exact matches. The fallback reports
  that it was one, because a degraded removal must not look like a clean one.
  `guardrail doctor` gains an ownership line per installed plane, naming the three
  drift conditions separately since each means something different: entries missing
  from settings, entries present but unclaimed (older output nothing would otherwise
  clean up), and operator-edited entries. A plane with no manifest says so rather
  than reporting clean, because absence of knowledge is not absence of drift.
  This is why the manifest is a precondition and not a follow-up: without it phase 1
  does not remove the floor from anyone's settings file, it only stops generating
  it, and the entries already on disk stay forever.
- **Docs (#282, #287, ADR-0028): settings files are user-owned; enforcement moves to Engine.**
  Four-seat audit confirmed declarative floor rules in plane settings files were a
  drifting, redundant copy of Engine policy. Settings files return to user-owned
  content plus hook registrations only. OpenCode (Phase B: 218 entries) and Claude
  Code (Phase C: 243 entries) scheduled for floor retirement; Antigravity (Phase A: 0
  floor entries) confirmed at target since ADR-0008.
- **Policy (#282, ADR-0028, openai/codex#24453): Codex established as named exception plane.**
  Codex pre-hooks do not dispatch on Windows; its 32 native rules in
  `~/.codex/rules/guardrail.rules` are retained as primary enforcement. Retirement
  is gated on a measurable condition (`guardrail doctor --codex-hooks` observing
  live runtime dispatch), not a calendar date.
- **Feature (#282, #291): engine outage posture is loud instead of silent.**
  SessionStart hook inspects engine self-spawn health and emits a loud warning banner
  when the engine is unreachable, explicitly withdrawing autonomy instructions.
  `guardrail doctor` reports engine reachability.
- **Fix (#282 M4/C1, #297): retire no-op floor classes from Claude and OpenCode.**
  Retired false-positive prefix globs `Bash(dd *)` (blocked harmless file copies)
  and `Bash(git clean -f*)` (blocked `--dry-run`) from Claude and OpenCode generators;
  retained in `CodexRules()`.
- **Test (#249, #256, #271, #274): floor generator verifies glob matches.**
  Generator pairs all floor globs with canonical dangerous commands, failing the
  build on non-matching patterns (#249); caught 23 broken globs (#244). Floor
  mediates GitHub CLI porcelain endpoints (#256), aligns globs with host
  matchers (#271), and translates OpenCode command globs (#274).
- **Fix (#246, #258, #259, #263): Codex diagnostics, tools, and schema drift.**
  Separated Codex hook failure diagnostics from policy denials (#246), retained
  raw hook diagnostics (#258), classified collaboration tools (#259), and gated
  runtime schema drift (#263).

### Recipes (P8)
- **New (#290, #302, #305, #306): the recipe system ships with four recipes.** A
  `[recipes]` schema in `guardrail.toml` enables per-language format-and-lint
  command sets: automatic extension matching for Elixir, and explicit opt-in
  composition for Odoo with project-configured module, test database, and Relax
  NG path (ADR-0009's composition model). Session-completion recipes run on
  Claude's Stop/SubagentStop hooks only; doctor reports other planes as
  explicitly unsupported rather than claiming coverage. Doctor shows recipe
  coverage per plane, and generator output that adds recipe visibility without
  the matching host hook and goldens fails an ADR-0009 invariant test -
  registry visibility is not coverage.

### Tests & CI Portability
- **CI (#312, closes #174): the portable engine suite is mandatory on Windows.**
  The #174 ledger is closed: every Windows-suite failure is fixed, explained, or
  explicitly platform-bounded. The two genuinely host-semantic families (exact
  POSIX CDPATH/`cd -P` behavior, POSIX permission-bit reachability) are
  documented conditional skips; Windows symlink privilege error 1314 is treated
  as an unavailable test capability with assertions retained on hosted Windows
  and POSIX. No tests were deleted. The unfiltered portable engine package now
  blocks Windows CI, so future portability regressions fail loudly instead of
  accumulating as residue.
- **Test (#310): genconfig tests no longer write into the real state directory.**
  `MergePlaneInto` writes an ownership manifest to the state root (#309), so merge
  tests that did not redirect that root wrote manifests onto whatever machine ran
  them -- three turned up on a developer host with `t.TempDir()` targets, found
  while capturing the phase-1 baseline rather than by CI, because runners are
  disposable and never inspect their own state directory afterwards.
  Nothing was mis-enforced: a manifest whose recorded target is not the file being
  operated on is rejected, so `doctor` still reported no manifest for the real
  settings files and removal still used the documented fallback. The guard held;
  the suite simply should not write outside its own temp space.
  Fixed with a package-level `TestMain` redirecting the state root for the whole
  package, rather than adding isolation to each merge test. The manifest tests
  already isolated themselves; the merge tests predate manifests and had no reason
  to, and a test added tomorrow would have the same no reason -- so hermeticity is
  enforced structurally instead of being something each test has to remember. Two
  guards come with it: one that the manifest directory resolves inside the
  redirected root, and one that a real merge actually writes there.
- **Test (#240, #241, #254, #260, #268, #281, #285, #294): host coordinate & child-env isolation.**
  Materialized host-native contract paths (#240, #285, #294); isolated adversarial child
  roots (#241, #260); expected host filesystem root on Windows (#254); toleration for
  concurrent repo walks in child-env guard (#268); enrolled adversarial broker on
  Windows (#281).
- **Test (#284): bound POSIX cd semantics on Windows.**
  Bounded shell-lexical vs host-probing cd resolution under the ADR-0023 seam.
- **CI (#261): expose full portability suite on Windows.**
  Exposed full portability test suite on Windows CI runners.

### Documentation & Operator Guidance
- **Docs (#292): operator release notes for v0.23.0-dev.**
  Added `docs/release-notes/v0.23.0-dev.md` detailing operational policy changes,
  credentialed CLIs, operator grants, and Windows performance.
- **Docs (#282, #296): reset Phase 1 execution & verification checklist.**
  Added `docs/reset-phase-1-checklist.md` providing step-by-step operator runbooks
  for OpenCode and Claude Code floor retirement, doctor verification, and rollback paths.
- **Feature (#236, #276): doctor reports credential posture and operator hardening guide.**
  `guardrail doctor` inspects GitHub scopes, account count, kubectl contexts, and
  credential environment variable names without exposing values; added
  `docs/operator-hardening.md` on token minimization and provider-side boundaries.
- **Feature (#243): audit verdict reporting and ask pressure metrics.**
  `guardrail audit --verdicts` reports policy decisions by rule (deny/ask/allow counts,
  session concentration) and identifies ask fatigue.
- **Docs (#247): error-message discipline.**
  Added documentation on actionable error messages and failure mode prevention.

## v0.22.0-dev
- **Fix (#218): publishing a tag now asks.** The floor and the Engine asked for
  `git push --tags`, `git push * main` and a deletion refspec, but a *named*
  tag push matched none of them: `git push origin v0.21.8-dev` allowed, and a
  premature release pointer went public from a guarded session. The cascade is
  the reason this matters — CI built release assets from the tagged tree, the
  asset was deployed, and cleanup was then blocked, because tag-deletion
  rulesets correctly refuse `git push origin :refs/tags/…` (`GH013`). The gate
  held at deletion and missed at creation, so the wrong pointer was stranded
  until an admin deleted it by hand.
  The Engine now classifies the push *destination*. A destination under
  `refs/tags/` is unambiguous — it says what it is in the command text — so it
  asks exactly, with no false positive to trade away; that case allowed before
  and was the larger hole, since `git push origin HEAD:refs/tags/v1.0.0` states
  its intent plainly and still sailed through.
  A bare destination is genuinely ambiguous: `git push origin v0.21.8-dev` and
  `git push origin some-branch` are the same command shape, and which one it is
  depends on what exists in the repository. The Engine cannot find out — it is
  a pure function of the call it is handed, it never execs and never reads the
  repo — so a version-shaped name is classified on its own shape and the error
  is taken on the asking side. **A branch named `v2.0.0` therefore also asks**,
  which is pinned by a test named for the trade rather than left to be
  discovered. Resolving the name properly would mean running `git rev-parse`
  from a rule that runs on every tool call: a subprocess on the hot path, a
  verdict that depends on state which can change between check and push, and
  the end of "the same call always produces the same verdict".
  The floor gains `git push * v[0-9]*` as an ADR-0022 backstop for when the
  Engine is unreachable, crude by construction since a glob cannot tell a tag
  from a branch. `docs/OPERATIONS.md` gains the tag lifecycle: creation asks,
  deletion is ruleset-blocked, the admin UI is the only retraction path — and
  therefore to check what the tag points at before answering the prompt.
- **One place names the executable suffix, and a guard keeps it that way.**
  Closing out the caution filed with #198: three test files had each
  open-coded `if runtime.GOOS == "windows" { name += ".exe" }` for a helper
  binary they build and then run. The hazard itself is gone repo-wide — a full
  Windows suite now reports zero `executable file not found in %PATH%`, the
  signature of the defect #198 described — so this is consistency rather than
  correctness. It still matters, because the failure mode is neither a compile
  error nor an obviously wrong assertion: a fourth hand-rolled copy works on
  its author's machine and silently misbehaves on the other platform, which is
  exactly how the adversarial corpus went unrun on Windows for so long. All
  three now call `testenv.ExecutableName`, and
  `TestNoTestRollsItsOwnExecutableSuffix` fails if a new copy appears.
  One documented exemption: `update_test.go` asserts the *release asset* name
  the updater downloads, which is part of the published artifact contract
  rather than the host's executable-naming rule.
- **Fix (#174 family K): the output-sanitization fixtures now run on Windows.**
  Tests that assert guardrail neutralizes hostile bytes in its own reports
  build real files whose names carry newlines, tabs and escapes, so a path can
  try to forge an extra status line. Windows cannot create those names, so the
  fixtures failed at `os.Mkdir` long before reaching the assertion and the
  sanitizer went unexercised on the platform whose console rendering differs
  most. Measured on NTFS: `\n`, `\r`, `\t` and ESC are rejected outright, and
  so are the reserved `: < > " | ? *`; `\x7f`, the C1 controls, U+2028, U+2029,
  U+0085 and U+00A0 are all accepted. `testenv.HostilePathSegment` adapts a
  segment to what the host will accept without softening it: the hostile
  characters map to hostile substitutes the sanitizer must still neutralize
  (`\n` to U+2028, ESC to U+009B, which *is* the C1 control sequence
  introducer), and the reserved punctuation maps to inert look-alikes that were
  never the subject. POSIX keeps the canonical bytes, and a path that is never
  created keeps them on every host — there is no filesystem constraint to work
  around, and substituting there would weaken the test. Gating these off on
  Windows would have been the cheaper fix and the wrong one: the property is
  that the *product* neutralizes hostile output, which does not require those
  bytes to survive a round trip through the filesystem.
- **A Windows-reachable sanitizer path is now pinned.** `safetext.SingleLine`
  neutralizes U+2028/U+2029 through its `strings.Fields` join rather than its
  `unicode.IsControl` branch, because those are category Zl/Zp and not Cc. That
  distinction is load-bearing on Windows and nowhere else: `\n` cannot appear
  in an NTFS filename but U+2028 can, so the line-forging attack is reachable
  there *only* through the separators the control branch misses. A refactor
  dropping the join would have reopened it with every C0/C1 test still green.
- **Fix (#191): the approval client now authenticates the pipe server.**
  ADR-0021 promises the OS authenticates the peer, and the owner-only DACL
  delivered that in one direction only: no other user can connect to our pipe,
  but the client never checked who owned the pipe it dialled. On Windows
  `\\.\pipe\` is a flat, world-creatable namespace — the DACL protects the
  object once created but does not reserve the name — so any local process
  could hold the broker's name first and answer in our place. Measured before
  the fix: the client connected to a squatter and a forged
  `status: "approved"` reached the caller's reply struct. `dialPrivate` now
  asks the OS which executable serves the other end
  (`GetNamedPipeServerProcessId` → `QueryFullProcessImageName`) and refuses
  anything that is not this binary, which is the right comparand because the
  daemon is spawned as `os.Args[0] approvals daemon`. The liveness probe uses
  the same answer, so a squatted name is now a named `ErrForeignServer` failure
  instead of being misreported as "approval daemon is already running" — the
  operator could not previously tell an impersonator from their own daemon.
  Image paths are resolved before a mismatch is believed, since the same
  executable has a case-insensitive and an 8.3 spelling and a false mismatch
  would refuse our own daemon.
  **Deliberately not closed, and unchanged by this fix:** a process running as
  the same user can copy the binary and pass the check. That cell is open on
  Unix too — a same-user process can bind the socket path first there, measured
  and recorded on #191 — and it is the cell guardrail's own threat model lives
  in, so it wants an operator decision rather than a check here.
  FILE_FLAG_FIRST_PIPE_INSTANCE was the intended listen-side mechanism but
  go-winio does not expose it; measurement showed a second `ListenPipe` over a
  held name is refused anyway, so the defect was never silent acceptance but
  the misdiagnosis, which is what changed. The probe-to-create window remains
  open and is documented at the call site.
- **Fix (#198): the adversarial corpus now actually runs on Windows.** The
  harness built its probe binary as `guardrail` on every platform. Go does not
  append the executable suffix when `-o` names a file, and Windows resolves
  executables through PATHEXT, so the build produced a file that existed and
  could not be started. Every case failed with `executable file not found in
  %PATH%` quoting an absolute path that was right there on disk, which reads as
  an environment fault rather than a missing suffix — and the 322-case hostile
  corpus had therefore never executed on Windows at all, in CI or locally. A
  second defect was hiding behind it: the harness passed `XDG_STATE_HOME` to
  the spawned binary but not `LOCALAPPDATA`, so the child wrote its audit log
  into the operator's real profile while the assertion read an empty temp
  directory. Both suffix and root handling now come from `internal/testenv`
  (`ExecutableName`, `ChildRootEnv`) rather than a local convention, which is
  the shared helper #174 group D wants across the four packages with this
  shape. `ExecutableName` is idempotent, because `guardrail.exe.exe` is a
  different filename Windows will not run (measured in #178).
  Result: **322 cases execute and 286 pass**, the first real Windows judgement
  of the hostile spellings. The remaining 36 are *not* guardrail gaps — every
  one traces to a corpus fixture whose paths are POSIX-absolute (`cwd: /repo`,
  targets like `/etc` and `/`), which Windows reads as repo-relative, so a
  delete that should land outside the repo lands inside it and is correctly
  allowed. That is #174 group B fixture work and is deliberately not attempted
  here: rewriting a 322-case security corpus alongside a harness fix is how a
  verdict assertion gets quietly weakened. The package stays out of the Windows
  CI job only because those POSIX-shaped fixtures still carry different path
  semantics on Windows.
- **Fix (#199): the browser loopback test no longer hangs the approval
  package.** `TestBrowserLoopbackFailurePath` drives a real browser through the
  `agent-browser` CLI, and none of its four steps was bounded. `CombinedOutput`
  waits for the output pipes to close rather than for the process to exit, and
  `agent-browser open` launches a browser that inherits those handles and keeps
  running — so the wait never ended. The package died on the default
  ten-minute test timeout with a goroutine dump instead of a named failure,
  which is the single largest contributor to Windows full-suite runtime and the
  reason a full run reads as hung. It also masked 30 entries in the #174
  inventory: those were a timed-out package, not 30 portability defects.
  Output now goes to a file rather than a pipe — a file handle is inherited
  just as happily and has nothing to wait on — with a per-step deadline and a
  `WaitDelay` behind it so no route outlives the timeout. The test **passes in
  about three seconds on Windows**, where it had never passed at all, and the
  whole `internal/approval` package now completes in seven.
  The test was also *green where watched and destructive where not*: no CI
  runner has `agent-browser`, so it skipped everywhere it was observed and hung
  only on developer machines. Both skips now say what they leave uncovered, and
  "the CLI is installed but no browser is" — the Linux case, which previously
  failed — is reported as the missing precondition it is rather than as a
  defect.
- **Fix (#139): cmd.exe destructive builtins are now judged.** cmd spells its
  switches with a forward slash, so `del /s /q <dir>` reached the rules as an
  unrecognised command with three path operands and P1 never saw a recursive
  delete; `rd /s /q C:\Windows\System32` allowed. Worse, `cmd /c "<command>"`
  was not unwrapped the way `sh -c` already was, so the wrapper laundered every
  verdict a plane could otherwise trip: `sh -c "rm -rf X"` denied while
  `cmd /c "rm -rf X"` allowed. The cmd builtins are now projected onto the
  POSIX command they stand for and handed to the rule that already owns it, so
  `rm -rf`, `Remove-Item -Recurse` and `del /s` share one containment decision
  and one waiver, and `cmd /c` / `cmd /k` unwrap alongside the POSIX shells.
  `format` and `diskpart` join `P1.mkfs`. Semantics were measured on disposable
  trees rather than assumed, and two measurements narrowed the rule: `rd <dir>`
  without `/s` fails on a non-empty directory, so it keeps the existing
  `P1.rmdir` ask instead of being read as a tree delete, and cmd rejects dash
  switches outright, so `del -s -q` is not a shape to model. Switch names are
  enumerated per command rather than accepting any `/token`, because a leading
  slash is an absolute path on POSIX — reading `/etc` as an unknown switch
  would have consumed the operand and left the delete with nothing to judge.
  A `format` call counts only with a drive-letter operand or one of format's
  own switches, so a POSIX code formatter of the same name is untouched.
- **doctor's unquoted-space detection is structural, not a guess.** It asked
  whether the token after the first space carried a separator, which read
  `/home/u/my file hook claude` as safe — a gap #155 shipped with, named at
  review. `UnquotedShellHazard` only ever sees guardrail's own floor commands,
  and those have a known shape (`<binary> hook <plane> …`), so the question is
  no longer the unanswerable "is `a b` one path or a command and an argument"
  but "is `hook` the word right after the executable". Two boundaries stay
  deliberate and are pinned by tests: a command with no `hook` word falls back
  to the older signal rather than inventing a hazard, and a path whose final
  component is literally `hook` is known residue.
- **Fix (#178): a trailing dot or space no longer hides a command from its
  rule.** Win32 strips both while resolving a path, so a binary spelled with
  either still runs, while `head()` stripped one `.exe` and nothing else,
  compared the remaining name, matched nothing, and allowed. Every family keyed
  on a command name was affected: `P1.rm-rf`, `P1.privesc`, `P1.mkfs`,
  `P6.egress`, and `P5.self-config`, the last of which let a plane turn off its
  own night mode. The trim is applied only where Win32 resolution applies — a
  drive-lettered or backslash path anywhere, or any path on a Windows host — so
  a POSIX file legitimately named `rm.` is still judged as itself. Deliberately
  *not* denied, because they do not execute: a bare `rm.` or `Remove-Item.`
  (PATH and cmdlet lookup do not strip), and `rm.exe.exe` (a different
  filename). Operand-keyed families were never affected.
- **PowerShell `$env:NAME` no longer forces an ask on an ordinary read.** The
  bash tokenizer splits the reference at the wrong place — `$env` is an unset
  variable to it and everything after is literal — so every read through one
  asked, however ordinary. The Engine still does not learn what the variable
  holds (ADR-0012 rules out simulating an environment); it stops raising
  `P3.unresolved` for the prefix alone and lets the path families judge the
  literal tail. `$env:USERPROFILE\.ssh\id_ed25519` still denies
  `P4.secret-path`, a write or delete through `$env:` keeps its ask because
  containment needs the root the variable withholds, and a redirect is never
  forgiven. A read now reaches the same verdict as the literal path it stands
  for, which it did not before.
- **CI's windows job can no longer hide a Windows test.** That job runs a fixed
  package list filtered by `-run 'Windows|BOM|ReadJSONObject'`, not the full
  suite, so a Windows test is invisible there unless its name matches *and* its
  package is listed. Both halves had been missed: eight PowerShell tests for
  #111 would have run only on ubuntu and macos until they were renamed, and
  `internal/policy` has carried two Windows-named tests the job never ran.
  Two guards now read `ci.yml` itself — so they cannot drift from what CI does
  — and assert that every Windows-named test file contributes a selected test,
  and that every selected test lives in a package the job runs.
  The guards respect build constraints, and a package deliberately outside
  the job is exempted with a written reason rather than silently skipped —
  `test/adversarial` is POSIX-shaped and its harness builds the probe binary
  without a `.exe` suffix.
- **`internal/policy` joins the Windows job, and its tests stop reading the
  operator's real config.** `writeOperatorConfig` and three merge tests
  sandboxed only `XDG_CONFIG_HOME`, but `operatorConfigDir` reads `APPDATA`
  on Windows — so on a Windows host these tests were loading
  `%APPDATA%\guardrail\waivers.toml`, the machine's actual operator grants.
  Non-hermetic, and the reason the package could not join the job. With both
  roots sandboxed and four grant paths spelled host-absolutely (grant matching
  requires `filepath.IsAbs`, and `/repo` is absolute only on POSIX), all seven
  filter-selected policy tests pass on Windows.
- **Fix: `guardrail selftest` passes on a Windows host.** Both codex probes
  carried a hardcoded `/tmp` cwd, which is a relative path on Windows, so
  codex's fail-closed adapter rejected them as unparseable — the plane's
  selftest reported nothing about enforcement either way. Their cwd is now
  `os.TempDir()` and the destructive probe spells the filesystem root the way
  the host does (`rm -rf /` is a cwd-relative delete on Windows). The claude
  probe count is read from the matrix instead of hardcoded at 7, which a
  Windows host exceeds. Six Windows test failures fixed; the whole matrix now
  has a `Windows`-named regression guard, because CI's windows job selects
  tests by name and could not see any of this.
- **PowerShell destructive cmdlets are covered (#111, P1)**: `Remove-Item`
  and its aliases project onto the `rm` rule — one containment decision,
  one waiver, both spellings — honouring `-WhatIf`, parameter prefixes
  (`-rec`, `-fo`), `-Path`/`-LiteralPath` binding, and leaving POSIX
  `rmdir` to `P1.rmdir`. `Format-Volume`/`Clear-Disk`/`Remove-Partition`/
  `Initialize-Disk` join the `P1.mkfs` family; `Set-ExecutionPolicy
  Bypass|Unrestricted` asks. Measured before: every one allowed.
  P4's secret tier already covered cmdlets — it keys on operands, not
  command names — so #111's P4 premise was wrong.
- **PowerShell egress and dynamic eval are covered (#111, P6)**:
  `Invoke-WebRequest`/`Invoke-RestMethod` and their aliases join the
  egress allowlist, the download-pipe-shell walk (`iwr … | iex` is
  `curl … | sh`), and P7's network signal; `-Uri` binds the destination
  and every other value-taking parameter consumes its own argument, so
  `-OutFile payload.exe` is a file and not a host. Bare
  `Invoke-Expression` asks under a new `P6.dynamic-eval`: its argument is
  PowerShell source, and reading it with a POSIX shell parser would be a
  guess. Parity with `curl` is asserted, including for destinations the
  analyser cannot read. **#111's enforcement gap is closed.**
- **`guardrail selftest --evidence claude`**: registration is a claim, an audit
  record is evidence. ADR-0020 built this gate for codex; #149 showed claude
  needed it just as badly — a hook that registered and could not spawn read as
  green in `doctor` for four days while nothing was enforced. The gate opens on
  two distinct pre-hook records from one real session, and `doctor`'s claude
  line now reads "registered but NEVER OBSERVED FIRING" until it does. On the
  machine that found #149 it reports `claude=2774 synthetic=2774 eligible=0` —
  every claude record in the log was a fixture or a probe.
  Unlike codex's explicit prefix denylist, the claude gate requires a
  UUID-shaped session id: claude's fixture ids are ad-hoc (`night-claude`,
  `trifecta-sess-1`, `../unsafe`, `c1`), a denylist that misses one opens the
  gate falsely, and that is the failure class the gate exists to catch. The
  caveat is operator-facing only — it stays out of the lifecycle's ownership
  string and the SessionStart line, because a newly enrolled plane has no
  records yet and is not drifted. The scanner is shared with codex's gate,
  which keeps every count, the exact-session filter and the expected-tool
  assertions #165 added.
- **Fix (P0, #149): claude and antigravity hooks could not spawn on Windows.**
  `gen-config` concatenated the bare binary path, so the floor registered
  `C:\Users\u\.local\bin\guardrail.exe hook claude`. A POSIX shell reads every
  backslash as an escape, the spawn failed as `command not found`, and a
  PreToolUse hook that cannot spawn is a silent no-op — registered, green in
  `doctor`, enforcing nothing. Measured on a Windows host: **not one real
  Claude Code session in 3,896 audit records across four days**, while
  opencode and antigravity (which spawn the binary directly, with no shell)
  were mediated normally. All hooked planes now render through one
  `HookCommand`: Windows paths as `"C:/…/guardrail.exe"` (double quotes and
  forward slashes, the spelling cmd.exe and POSIX shells both accept), and a
  POSIX word quoted only when a shell would act on it. **POSIX output is
  unchanged** — `guardrail hook claude` and `/usr/local/bin/guardrail hook
  claude` still render exactly as before, so no existing floor drifts and the
  distinction that only opencode pins an absolute binary is preserved. codex
  is untouched: it already quoted correctly, and its Windows spelling goes
  through the `commandWindows` key its runtime supports.
- **`doctor` no longer reports green for a hook it cannot spawn.** Registration
  and execution are different claims, and only the first was ever checked. A
  floor whose command is an unquoted path containing a backslash or a space now
  reads "guardrail hook registered but CANNOT SPAWN — … Nothing is being
  enforced".
- **macOS is a first-class platform**: CI runs the full POSIX suite on
  ubuntu, windows, and macos. Two real engine bugs fixed (temp-root
  symlink divergence, operator-config grant matching); symlink-escape
  detection now file-identity-based and spelling-tolerant; concurrent
  grant fixtures stress-verified (100 runs).

## v0.20.26-dev
- Read-only guardrail status is allowed from sessions (exact three-word
  command, everything adjacent still denied); ADR-0021 records the Windows
  approval broker design (named pipe, owner-only DACL, lift order a-d).

## v0.20.25-dev
- ADR-0019 updated with the REPL/JavaScript mediation probe (Deny stands,
  upgrade condition recorded); claude selftest probes expanded to 7
  (serena MCP deny, delegation allow, external ask); docs/OPERATIONS.md
  runbook born.

## v0.20.24-dev
- Antigravity selftest probes expanded to 7: delegation, timer typing,
  MCP registry projection, meta-dispatch. Every ADR invariant is now
  behaviorally pinned (0013/0017/0018/0019).

## v0.20.23-dev
- guardrail selftest --evidence codex: live-mediation evidence gate
  (ADR-0020) — two distinct post-binary records in one non-synthetic
  session opens the approval-flow ADR precondition.

## v0.20.21-dev
- CHANGELOG catch-up (this release's actual change).

## v0.20.20-dev
- **Fix:** post-update verification (doctor + selftest) execs the freshly
  installed binary instead of running in-process — the running process is
  still the superseded release and recorded passes for the wrong version.
  Same hazard class as the daemon shutdown fix in v0.19.11.

## v0.20.19-dev
- `guardrail update` names the release-asset race: a 404 right after tagging
  says "assets may still be publishing; retry in a minute".

## v0.20.18-dev
- SessionStart asks for a selftest until one passes on the installed release
  (marker records the release that passed, operator-owned); `guardrail update`
  runs doctor + selftest on the new binary.

## v0.20.17-dev
- `guardrail audit`: whole-history summary across rotated segments; audit
  rotation at 20MB keeping 3; selftest idempotent across repeated runs
  (unique session IDs); hygiene bundle (gitignore graft/.serena, CI sows
  /tmp/.git, package test HOME sandbox, CHANGELOG born).

## v0.20.16-dev
- `guardrail selftest`: embedded probe matrix verifies installed enforcement
  behavior per plane (allow/deny/night-preserved asks, MCP projection).

## v0.20.15-dev
- `doctor --coverage codex --schema <path>`: schema-driven coverage inventory
  (codex plane).

## v0.20.14-dev
_(skipped; tag reused during integration)_

## v0.20.13-dev
- **Fix (P0):** genconfig emits `planecontract` hook matchers, not stale
  copies — `plane enable` can no longer regress live `*` matchers.
- `doctor --coverage antigravity`: MCP config + session declaration inventory.
- ADR-0019: static boundary verification vs dynamic meta-dispatch.

## v0.20.12-dev
- `doctor --coverage claude`: scans the installed Claude Code bundle;
  surfaced and contracted `SendUserMessage` (SafeControl) and
  `JavaScript`/`REPL` (Deny, unverified mediation).

## v0.20.11-dev
- `guardrail approvals list|approve <id>`; request TTL 5→15 minutes. The
  socket can present a ceremony but never complete one (invariant preserved).

## v0.20.10-dev
- **Fix (P0):** night mode never relaxes outward-reach asks
  (`capability-external`, `capability-web-search`, `unknown-native-tool`).
- Claude unknown-tool posture: allow → ask. ADR-0018 (External tier).

## v0.20.9-dev
- MCP registry: pathless read queries scope to the working directory;
  mutations keep required-path fail-closed.

## v0.20.8-dev
- MCP family registry (serena, graft) with argument projection; opencode
  unknown tools ask instead of allowing. ADR-0017. Closes the coverage-audit
  finding that MCP mutations ran with zero path evaluation.

## v0.20.7-dev
- Antigravity `schedule` typing: one-shot timers allow, cron/ambiguous ask.

## v0.20.6-dev
- Text-mention taxonomy (`P4.secret-in-text`, NightMentionReason): Deny with
  Write/Edit redirection instead of dead-end guidance.

## v0.20.5-dev
- **Fix:** plane enable treats a stale permissions floor as drift and
  re-merges (ground-truth comparison).

## v0.20.4-dev
- Approved grants are applied by the broker and never re-run;
  `operator-action-satisfied` short-circuit. Codex mediation probes.

## v0.20.3-dev
- **Fix:** repo discovery stops at the System temp root boundary
  (`GIT_CEILING_DIRECTORIES` + engine walk); the `/tmp/.git` lesson.

## v0.20.2-dev
- Antigravity native parity: typed paths, drift hardening, delegation
  allowed with runtime evidence (ADR-0013).

## v0.20.1-dev
- Claude parity: MultiEdit/NotebookEdit evaluate every path;
  `CapabilityExternal` for blanket-denied tools; egress terminal command.

## v0.20.0-dev
- **Codex becomes a Guardrail plane**: contract, adapter, native escalation
  floor (ADR-0016), lifecycle, diagnostics. Unknown tools fail closed.

## v0.19.13-dev
- `guardrail recover <repair>`: predefined, WebAuthn-gated repairs for
  protected machinery with timestamped backups.

## v0.19.12-dev
- OpenCode asks answered by the host permission dialog (ADR-0015); retry
  inference demoted to fallback.

## v0.19.11-dev
- Help alignment; `guardrail update` retires a live approval daemon (no
  superseded-code window).

## v0.19.10-dev
- Help decluttering; plane lifecycle absorbs unmarked legacy hook groups.

## v0.19.9-dev
- **Fix:** unmarked-entry detection matches every guardrail binary form
  (`.test`, `.exe`, absolute paths); structural test HOME sandbox for plane
  tests.

## v0.19.8-dev
- **Fix:** enable absorbs unmarked legacy Claude hook groups; reconciliation
  treats their presence as drift.

## v0.19.7-dev
- **Fix:** plane CLI observes the broker's `completed` terminal status (the
  hang); help column alignment.

## v0.19.6-dev
- Batched egress grants: one passkey for an exact domain list, all-or-nothing
  application.

## v0.19.5-dev
- Delegation allowed on planes with in-process enforcement (ADR-0013);
  typed `apply_patch` path extraction; `guardrail update`.

## v0.19.4-dev
- Same-version `guardrail update` is a verified no-op.

## v0.19.3-dev
- Plane lifecycle batches into one approval; steady state prompts nobody.

## v0.19.2-dev
- Actionable per-rule Deny guidance across all planes.

## v0.19.1-dev
- `guardrail plane status|enable|disable` lifecycle (WebAuthn-gated,
  ownership-safe removal).

## v0.19.0-dev
- WebAuthn operator approvals: broker, browser ceremony, audit attribution.
