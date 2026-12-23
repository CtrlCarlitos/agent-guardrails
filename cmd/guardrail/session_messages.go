package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
	"github.com/CtrlCarlitos/agent-guardrails/internal/safetext"
)

const sessionMessagesUsage = `usage:
  guardrail session-messages grant --to <receiver-repo>
  guardrail session-messages revoke --to <receiver-repo>
  guardrail session-messages list

Authorizes local peer SendMessage calls from the current repository to a
session rooted in <receiver-repo> (by session name or a local cc-socks/<pid>.sock
reply address; bridge:, did:, and other sockets stay denied). Must be run from
an operator terminal.

Risks not removed by this grant:
- Prompt-injected instructions can hop from a peer session, though the
  receiving session remains guarded on every action it takes.
- A peer session acts under its own repository's guardrail posture.
`

func cmdSessionMessages(args []string, operatorTerminal bool, cwd string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, sessionMessagesUsage)
		return 2
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, sessionMessagesUsage)
		return 0
	}
	action := args[0]
	if action != "grant" && action != "revoke" && action != "list" {
		fmt.Fprintf(stderr, "guardrail: unknown session-messages action %q\n", safetext.SingleLine(action))
		return 2
	}
	senderRoot, ok := policy.FindRepoRoot(cwd)
	if !ok {
		fmt.Fprintln(stderr, "guardrail: session-messages must be run inside a git repository")
		return 2
	}
	senderRoot = filepath.Clean(senderRoot)

	if action == "list" {
		op, err := policy.LoadOperatorConfig()
		if err != nil {
			fmt.Fprintf(stderr, "guardrail: %s\n", safetext.SingleLine(err.Error()))
			return 2
		}
		repos := op.SessionMessageRepos(senderRoot)
		if len(repos) == 0 {
			fmt.Fprintf(stdout, "no session-message grants for %s\n", senderRoot)
			return 0
		}
		for _, r := range repos {
			fmt.Fprintln(stdout, r)
		}
		return 0
	}

	if !operatorTerminal {
		fmt.Fprintln(stderr, "guardrail: session-messages "+action+" is an operator action; run it from your own terminal")
		return 2
	}
	fs := flag.NewFlagSet("session-messages "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	var to string
	fs.StringVar(&to, "to", "", "receiver repository path")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, sessionMessagesUsage)
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || strings.TrimSpace(to) == "" {
		fmt.Fprintln(stderr, "guardrail: session-messages "+action+" requires --to <receiver-repo>")
		return 2
	}
	absTo, err := filepath.Abs(to)
	if err != nil {
		fmt.Fprintf(stderr, "guardrail: invalid --to path: %s\n", safetext.SingleLine(err.Error()))
		return 2
	}
	receiverRoot := filepath.Clean(absTo)
	if found, ok := policy.FindRepoRoot(receiverRoot); ok {
		receiverRoot = filepath.Clean(found)
	}

	op, err := policy.LoadOperatorConfig()
	if err != nil {
		fmt.Fprintf(stderr, "guardrail: %s\n", safetext.SingleLine(err.Error()))
		return 2
	}
	if op.Repos == nil {
		op.Repos = map[string]policy.RepoGrant{}
	}
	key := op.GrantKey(senderRoot)
	grant := op.Repos[key]
	if action == "grant" {
		warnLooserReceiverPosture(senderRoot, receiverRoot, op, stderr)
		grant.SessionMessageRepos = updateHost(grant.SessionMessageRepos, op.GrantKey(receiverRoot), true)
	} else {
		grant.SessionMessageRepos = updateHost(grant.SessionMessageRepos, op.GrantKey(receiverRoot), false)
	}
	op.Repos[key] = grant
	if err := writeOperatorConfig(op); err != nil {
		fmt.Fprintf(stderr, "guardrail: %s\n", safetext.SingleLine(err.Error()))
		return 2
	}
	verb := "granted"
	if action == "revoke" {
		verb = "revoked"
	}
	fmt.Fprintf(stdout, "session-messages %s (%s -> %s)\n", verb, senderRoot, receiverRoot)
	return 0
}

func warnLooserReceiverPosture(senderRoot, receiverRoot string, op *policy.OperatorConfig, stderr io.Writer) {
	sOv, _ := policy.LoadOverlay(filepath.Join(senderRoot, "guardrail.toml"))
	rOv, err := policy.LoadOverlay(filepath.Join(receiverRoot, "guardrail.toml"))
	if err == nil && rOv != nil {
		if rOv.UnknownToolPosture == policy.UnknownAudit && sOv != nil && sOv.UnknownToolPosture == policy.UnknownDeny {
			fmt.Fprintf(stderr, "warning: receiver repository %s uses unknown_tool_posture=audit; sender %s uses deny\n", receiverRoot, senderRoot)
		}
		if len(rOv.Waive) > 0 || len(rOv.SafeRoots) > 0 || len(rOv.EgressAllowlist) > 0 || len(rOv.WebHosts) > 0 {
			fmt.Fprintf(stderr, "warning: receiver repository %s declares overlay waivers/roots/egress; verify its posture before trusting peer requests\n", receiverRoot)
		}
	}
	if op != nil && op.WebResearchEnforcement == "off" {
		fmt.Fprintln(stderr, "warning: web_research enforcement is off machine-wide")
	}
}
