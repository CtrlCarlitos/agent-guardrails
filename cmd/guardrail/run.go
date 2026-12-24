package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/CtrlCarlitos/agent-guardrails/internal/engine"
	"github.com/CtrlCarlitos/agent-guardrails/internal/fetch"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
	"golang.org/x/term"
)

// version is overridden at build time via -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

const usage = `guardrail — one guardrail policy across AI coding-agent planes

usage: guardrail <command> [arguments]

  help                              print this text (also -h, --help)
  delivery status|enable|revoke|finish
                                    bounded repository-authorized merge and cleanup
  version                           print the release version
  hook <plane> [phase]              evaluate a hook payload on stdin
      plane: claude | opencode | antigravity | codex (antigravity also needs a phase: pre | post)
  gen-config <plane> [flags]        emit/merge the declarative floor (global paths)
      plane: claude | opencode | antigravity | codex
      --print              write the JSON fragment to stdout (default)
      --merge <path>       deep-merge it into <path> in place, idempotently
      --binary <path>      guardrail path to register in hook commands (default "guardrail")
      --floor              (codex only) print native escalation rules
      --plugin-dir <dir>   (opencode only) where to deploy the embedded plugin
  sync [flags]                      regenerate a PROJECT's plane configs from Base+Overlay
      --dir <path>         repo directory to sync (default ".")
      --planes <list>      comma-separated planes (default "claude,opencode,antigravity,codex")
      --binary <path>      guardrail path to register in hook commands (default "guardrail")
  night on                          relax ask verdicts to allow until morning
      --until HH:MM | --for 8h      optional window (default 8h)
      --scope global|repo|session   optional lease scope (default global; --repo <path> or --session <id>)
  night off                         restore normal enforcement
  night status                      print night-mode state
  web-research on|off|status         operator-controlled native research enforcement
  egress grant|revoke               authorize (or withdraw) web hosts for guardrail fetch (or --ssh for egress_allowlist)
      --scope repo|global --host a.example.com,b.example.com [--ssh]
  session-messages grant|revoke|list  authorize local peer SendMessage to a receiver repo
      --to <receiver-repo>
  operator <subcommand>                 manage operator authenticators and repository trust
      subcommands: enroll | add-authenticator | remove-authenticator | recover-reset | trust [repo-path] | untrust [repo-path]
  approvals list                       show pending approval requests
  approvals list --records             show pending Codex exact-action requests (operator terminal)
  approvals approve <id>               re-open an approval ceremony and wait
  selftest                           probe installed enforcement per plane
      --evidence codex     check retained audit evidence after this binary's mtime (heuristic)
      --session <id> --since <time|duration> --expect-tool <name>  scope Codex evidence
  audit [--path <file>]              summarize the audit log (decisions, rules, drift)
      --follow             stream new records live (alias for guardrail tail)
  tail [flags]                       stream audit log decisions live across rotations
      --format compact|json  --plane <name>  --verdict allow|ask|deny|complete
      --lines N (-n N)       --path <file>
  explain [last|<ts>|<request-id>|<session-id>]  why a call was asked/denied and the next step
      default: newest ask/deny for this repository (selftest probes excluded)
      --last N             show the N newest matching records
      --all                search every repository, not only this one
      --path <file>        read this audit log instead of this repository's
  report                             print a ready-to-paste GitHub issue for an ask/deny (prints only)
      default: newest ask/deny for this repository; secrets redacted, home shown as ~
      --id <ts|request-id|session-id>  report that record instead
      --last N             report the Nth newest matching record
      --all                search every repository, not only this one
      --path <file>        read this audit log instead of this repository's
  next                              print the next steps for this machine's state
  status [--json]                   print unified enforcement proof per plane and verdict
  doctor [flags]                    print resolved policy/overlay/audit/hook state
      --codex-hooks         inspect Codex registration, trust, direct runnability, and evidence
      --coverage claude    diff the installed Claude Code tool surface against the contract
      --bundle <path>      scan this bundle instead of the claude on PATH
      --coverage codex --schema <path>  inventory a captured Responses tool schema
  plane status                      print per-plane Guardrail integration state
  plane enable <plane>|--all        (re)register Guardrail integration (operator approval)
  plane disable <plane>|--all       remove Guardrail integration (operator approval)
      plane: claude | opencode | antigravity | codex
  setup [flags]                     install-time reconcile: enable planes, verify, selftest (operator approval)
      --state enabled|disabled     desired plane state (default enabled)
      --planes <list>              comma-separated subset (default: every detected plane)
      no operator enrolled: enable arms without approval (ADR-0030); --state disabled: exit 3 (plane disable, recover too)
  fetch <URL>                       fetch normalized text through Guardrail
  update <version>                  self-update to an exact checksum-verified release
  rollback                          restore the binary the last update replaced
  recover <repair>                  repair Guardrail-protected machinery (operator approval)
      repair: claude-settings | opencode-config | antigravity-hooks
  daemon start|stop|status          resident engine daemon that hook calls use when it runs (ADR-0025)
      internal: not a stable surface
      --endpoint <pipe|socket>   custom endpoint (all three)
      --idle <duration>          idle shutdown for start (default 30m)
`

// operatorTerminal reports whether stdin is an interactive console, the gate
// for commands only the operator may run by hand. A variable so tests can
// exercise the run() wiring without a real console (#416).
var operatorTerminal = func(stdin io.Reader) bool {
	file, ok := stdin.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// The Engine judges `guardrail update <version>` against the release
	// enforcing the call (#512).
	engine.RunningVersion = version
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "setup", "plane", "recover", "night", "egress", "web-research":
		// The operator actions: a prompt-mode approval binds this exact argv
		// (a host ticket) or reads the terminal's answer (ADR-0033).
		operatorInvocation = append([]string(nil), args...)
		operatorInput = stdin
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintf(stdout, "guardrail %s\n", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "hook":
		return cmdHook(args[1:], stdin, stdout, stderr)
	case "gen-config":
		return cmdGenConfig(args[1:], stdout, stderr)
	case "sync":
		return cmdSync(args[1:], stdout, stderr)
	case "night":
		file, terminal := stdin.(*os.File)
		return cmdNight(args[1:], terminal && term.IsTerminal(int(file.Fd())), stdout, stderr)
	case "web-research":
		file, terminal := stdin.(*os.File)
		return cmdWebResearch(args[1:], terminal && term.IsTerminal(int(file.Fd())), stdout, stderr)
	case "egress":
		file, terminal := stdin.(*os.File)
		cwd, _ := os.Getwd()
		return cmdEgress(args[1:], terminal && term.IsTerminal(int(file.Fd())), cwd, stdout, stderr)
	case "session-messages":
		file, terminal := stdin.(*os.File)
		cwd, _ := os.Getwd()
		return cmdSessionMessages(args[1:], terminal && term.IsTerminal(int(file.Fd())), cwd, stdout, stderr)
	case "delivery":
		return cmdDelivery(args[1:], operatorTerminal(stdin), stdin, stdout, stderr)
	case "approvals":
		// The Engine denies a session's `approvals grant|approve` (#416), so
		// the terminal gate here is the operator's, not the only barrier.
		return cmdApprovalsInput(args[1:], operatorTerminal(stdin), stdin, stdout, stderr)
	case "operator":
		file, terminal := stdin.(*os.File)
		return cmdOperator(args[1:], terminal && term.IsTerminal(int(file.Fd())), stdin, stdout, stderr)
	case "audit":
		return cmdAudit(args[1:], stdout, stderr)
	case "tail":
		return cmdTail(args[1:], stdout, stderr)
	case "explain":
		cwd, _ := os.Getwd()
		return cmdExplain(args[1:], cwd, stdout, stderr)
	case "report":
		cwd, _ := os.Getwd()
		return cmdReport(args[1:], cwd, stdout, stderr)
	case "next":
		return cmdNext(args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "selftest":
		return cmdSelftest(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "plane":
		file, terminal := stdin.(*os.File)
		return cmdPlane(args[1:], terminal && term.IsTerminal(int(file.Fd())), stdout, stderr)
	case "setup":
		file, terminal := stdin.(*os.File)
		return cmdSetup(args[1:], terminal && term.IsTerminal(int(file.Fd())), stdout, stderr)
	case "update":
		return cmdUpdate(args[1:], stdout, stderr)
	case "rollback":
		return cmdRollback(args[1:], stdout, stderr)
	case "recover":
		file, terminal := stdin.(*os.File)
		return cmdRecover(args[1:], terminal && term.IsTerminal(int(file.Fd())), stdout, stderr)
	case "fetch":
		return cmdFetch(args[1:], stdout, stderr)
	case "daemon":
		return cmdDaemon(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "guardrail: unknown subcommand %q\n", args[0])
		return 2
	}
}

func cmdFetch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		fmt.Fprintln(stdout, "usage: guardrail fetch <url>")
		return 0
	}
	if len(args) != 1 {
		fmt.Fprintln(stderr, "guardrail: fetch requires exactly one URL")
		return 2
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(stderr, "guardrail: fetch: cannot determine working directory")
		return 2
	}
	base, err := policy.LoadBase()
	if err != nil {
		fmt.Fprintln(stderr, "guardrail: fetch: cannot load base policy")
		return 2
	}
	root, ok := policy.FindRepoRoot(cwd)
	if !ok {
		root = cwd
	}
	var ov *policy.Overlay
	if p, ok, _ := policy.FindOverlayPath(cwd); ok {
		ov, err = policy.LoadOverlay(p)
		if err != nil {
			fmt.Fprintln(stderr, "guardrail: fetch: cannot load overlay")
			return 2
		}
	}
	op, _ := policy.LoadOperatorConfig()
	pol, _, err := policy.Merge(base, ov, version, op, root)
	if err != nil {
		fmt.Fprintln(stderr, "guardrail: fetch: cannot merge policy")
		return 2
	}
	body, verdict, err := fetch.Fetch(context.Background(), args[0], pol)
	if err != nil {
		fmt.Fprintln(stderr, "guardrail: fetch failed")
		return 1
	}
	if verdict.Decision != policy.Allow {
		if verdict.RuleID != "" {
			fmt.Fprintf(stderr, "%s (%s)\n", verdict.Reason, verdict.RuleID)
		} else {
			fmt.Fprintln(stderr, verdict.Reason)
		}
		return 1
	}
	fmt.Fprint(stdout, body)
	return 0
}
