package adapter

import (
	"fmt"
	"strings"

	"github.com/CtrlCarlitos/agent-guardrails/internal/engine"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
	"github.com/CtrlCarlitos/agent-guardrails/internal/safetext"
)

func Guidance(v policy.Verdict, action string) string {
	switch v.Decision {
	case policy.Ask:
		if v.RuleID == OperatorActionAskRuleID {
			return operatorAskGuidance(v)
		}
		tail := askAuditTail(v.RuleID)
		if v.FreshApproval || policy.RequiresFreshApproval(v.RuleID) {
			return fmt.Sprintf("Operator authorization required: %s. Exact action: %s. %s%s", v.Reason, action, askApprovalPath(v), tail)
		}
		// #446: a Windows-only suffix here ("in-session approval is not yet
		// available … run it from a terminal") outlived the ADR-0021 broker it
		// waited on and sent agents to the operator's terminal instead of
		// asking. The exact-retry approval works on every OS.
		return fmt.Sprintf("Operator authorization required: %s. Request authorization for this exact action: %s. If the operator approves, retry this exact tool call within 10 minutes. If the authorization expires, stop and wait for the operator to return — say what you were doing and that approval expired; do not keep retrying. Do not alter or broaden the action. %s%s", v.Reason, action, askApprovalPath(v), tail)
	case policy.Deny:
		return fmt.Sprintf("Guardrail denied this action: %s. %s If this verdict seems wrong or blocks legitimate work, report it to the operator with: the exact tool call, the rule ID (%s), your guardrail version, what you were trying to do, and what you did instead. Do not work around it silently.", v.Reason, denyNextStep(v), v.RuleID)
	default:
		return v.Reason
	}
}

func askAuditTail(ruleID string) string {
	if ruleID == "" {
		return " Details: `guardrail explain` or `guardrail report`."
	}
	return fmt.Sprintf(" Rule ID (%s). Details: `guardrail explain` or `guardrail report`.", ruleID)
}

// NextStep is the continuation Guidance gives the model for v, without the
// surrounding boilerplate: the approval path for an ask, the rule's next step
// for a deny, and the brokered-action text for a completed operator action.
// `guardrail explain` prints it as the fix (#106), so the operator and the
// agent read the same sentence and the two can never drift. Empty for allow.
func NextStep(v policy.Verdict) string {
	switch v.Decision {
	case policy.Ask:
		return askApprovalPath(v)
	case policy.Deny:
		return denyNextStep(v)
	case policy.Complete:
		return operatorActionGuidance(v)
	default:
		return ""
	}
}

// askApprovalPath names which of the approval paths applies, because the
// observed failure was not agents missing an instruction but agents looking
// for machinery that does not exist (#129).
//
// "Request authorization" reads to a model as "find the technical approval
// mechanism", so a P5.ci-infra-lockfile ask sent one agent hunting for a URL
// and reporting "no approval path", and a P2.git-push-delete ask sent another
// to `guardrail approvals list`. Both should have said a sentence to the
// operator and retried. Naming the wrong turns is what closes that, which is
// why this rules them out explicitly instead of only describing the right one.
//
// The path is decided by whether the verdict actually carries broker state,
// not by a list of rule names: a rule list would silently misroute every rule
// added after it was written, and the broker fields are already the ground
// truth for whether a ceremony exists.
func askApprovalPath(v policy.Verdict) string {
	if v.RuleID == OperatorActionAskRuleID {
		return operatorAskNextStep
	}
	if v.FreshApproval {
		return freshApprovalToolCallPath
	}
	if policy.RequiresFreshApproval(v.RuleID) {
		return "Approve this exact call in the host permission prompt. If no prompt appears, give the command to the operator to run in their terminal."
	}
	if v.ApprovalURL != "" {
		return fmt.Sprintf("Approval path: this is a broker approval — open %s and complete the passkey ceremony. Telling the operator in chat will not clear it.", v.ApprovalURL)
	}
	if v.OperatorAction != "" {
		// #449: was "through the broker with a passkey, not through chat",
		// true only in passkey mode; prompt mode (the default) asks in the host.
		return "Approval path: this is an operator action. Run the exact command once on its own: the host asks the operator to approve it. If the verdict carries an approval URL, surface it instead (passkey mode). If no prompt appears, tell the operator the command; they run it in their own terminal."
	}
	conversational := "Approval path: this is a conversational approval. There is no approval URL, no daemon and no `guardrail approvals` command you can run for it — say what you need to the operator, and retry the exact call once they approve, on its own: a retry that adds or drops a step is a new action and asks again."
	if policy.NeverGrantable(v.RuleID) {
		return conversational
	}
	// A grant exists for this rule, so claiming no machinery exists would be
	// the #129 failure in reverse: an agent told there is no path, when the
	// operator has one. What the agent must not do is compose it. The command
	// is refused to anything but an interactive operator terminal, and it
	// authorizes one exact command -- so the thing to ask for is the command
	// that was just refused, never a broader shape of it.
	return conversational + " If the operator would rather authorize it in policy than approve it in chat, they can issue a single-use grant for this exact command from their own terminal. Ask for the command you just ran, never a broader form of it."
}

// OperatorActionAskRuleID is the prompt-mode ask for a canonical operator
// command (ADR-0033). Its text is read by two audiences: the human, in the
// host's permission prompt, and the agent afterwards.
const OperatorActionAskRuleID = "operator-action-ask"

const operatorAskNextStep = "If the operator approves, this exact command runs once and applies; do not run it again or another way. If they decline, or no prompt appears, do not retry or rephrase it: tell the operator what you need; they can run the command in their own terminal. Continue other work."

// freshApprovalToolCallPath is the approval path for a tool call the plane
// contract marks (#777): one an exact retry cannot answer. The host prompt
// approves it; where the host asks nothing, the operator does the call
// themselves, as they run a fresh-approval command in their own terminal.
const freshApprovalToolCallPath = "Approve this exact call in the host permission prompt. If no prompt appears, this call needs the operator to do it themselves: say what you need, then wait. Do not retry this call on your own; a retry is not an approval."

func operatorAskGuidance(v policy.Verdict) string {
	return "Approve this " + v.Reason + "? Approve only if you asked for it. " + operatorAskNextStep
}

// denyNextStep returns the concrete continuation for a denied call. Every
// denial must tell the model how to keep working; a bare "not allowed"
// manufactures a stuck agent.
func denyNextStep(v policy.Verdict) string {
	if v.RuleID == "P5.self-config" && (v.Reason == engine.NightMentionReason || v.Reason == engine.SelfControlMentionReason) {
		return "Only a mention was seen, but interpreter input cannot be inspected. Put this content in the file with the Write or Edit tool instead of a shell literal, then continue."
	}
	// #760: the OpenCode Code Mode deny names the route this plane does offer.
	if v.RuleID == "capability-deny" && v.Reason == engine.OpencodeCodeModeReason {
		return "Do not retry execute. Call the tool by its direct name (<server>_<tool>) instead; if it is not listed, run guardrail doctor and tell the operator what it prints; then continue."
	}
	switch v.RuleID {
	case "P4.secret-in-text":
		return "The secret-tier path was mentioned in the command's text, not accessed. Content like this belongs in the file, not a shell literal: write it with the Write or Edit tool, then continue."
	case "call-mcp-tool-generic":
		// #432: the old text told the agent to register the tool in its MCP
		// config. The server was registered; Antigravity offers only lazily
		// loaded tools through call_mcp_tool, and eager ones by direct name.
		return "Call it by its direct name, mcp_<server>_<tool>, if offered. If not, do not retry through call_mcp_tool: work with native tools and tell the operator the server's tools must be loaded eagerly."
	case "capability-deny":
		return "This tool is blocked by design because it is outside the Guardrail boundary on this plane. Do not retry it: reach the outcome with in-session tools, or tell the operator this step needs them; then continue."
	case "capability-invalid":
		return "This tool is outside the Guardrail boundary on this plane (it moves data or control to another principal). Do not retry it: reach the outcome with in-session tools, or tell the operator this step needs them; then continue."
	case "capability-delegation-unverified":
		return "This capability is unavailable on this plane. Do not delegate and do not retry: perform the work yourself in this session, then continue."
	case "unknown-native-tool":
		return "This tool is unclassified on this plane. Accomplish the same outcome with a supported tool (edit, read, or explicit command), then continue."
	case "capability-input-missing", "capability-input-invalid":
		return "The call could not be projected for evaluation. Re-issue the work with a supported form — edits with explicit file paths, an explicit command, or a full HTTP URL — then continue."
	case "P4.secret-path", "P4.secret-path-ambiguous":
		return "This is a secret-tier path: it is denied here, and only an authorized Overlay secret_allow can allow a matching file secret (never directory secrets). Exclude this path and continue the rest of the task."
	case "P5.self-config":
		// #449: "the Guardrail terminal recovery command" named no command.
		return "This is Guardrail-protected machinery: never edit it from a session. If it genuinely needs repair, tell the operator; `guardrail doctor` prints the exact repair command. Continue other work."
	case engine.UnsupervisedChildRule:
		return "A child agent must run under the same hooks as this session. Start it again without the flag or environment change this message names, or do the work in this session. Continue other work."
	case "operator-action-terminal", "operator-action-ticket":
		return "This is an operator action this plane cannot ask for here. Tell the operator the exact command from this message; they run it in their own terminal and answer its prompt. Do not retry it or run it another way. Continue other work."
	case "host-auto-ask-escalated":
		// #605: the reason carries the plane's handoff; the generic default
		// ("involve the operator only if required") contradicted it.
		return "Don't retry it as is; continue other work."
	case "operator-action-satisfied":
		return "The grant already holds: do not request it again. Use it now (guardrail fetch <url>) and continue."
	// The two egress continuations are what #125 measured agents giving up on:
	// the old P6.egress text pointed at a grant with placeholder hosts that,
	// once approved, still left curl denied (a web-host grant authorizes
	// `guardrail fetch`, not curl), and a native fetch fell through to "complete
	// the work by other means". Keep them inside the 512-rune model bound.
	case "P6.egress":
		if strings.Contains(v.Reason, "guardrail operator trust") {
			return "Overlay already requests this host; operator trust is pending. `guardrail fetch` is also blocked until trusted; continue offline work."
		}
		if strings.Contains(v.Reason, " --ssh") || (strings.Contains(v.Reason, "non-allowlisted host:") && !strings.Contains(v.Reason, "guardrail egress grant")) {
			return "Non-web egress (ssh/scp/nc): `guardrail fetch` is for web pages only; an unapproved host takes `guardrail egress grant --scope repo --host <host> --ssh` (passkey; auto host: the operator runs it). Git over SSH to this host is exempt."
		}
		// The exact grant for a web host is in the reason (engine
		// checkEgress), which is why this text can stay short enough to
		// keep the rule ID. #616: the grant's addressee depends on the
		// host's permission mode — running it asks on a default host and
		// denies on an auto-approving one, so both paths are named.
		return "Web pages: `guardrail fetch <url>`, not curl or wget (if unapproved, `guardrail fetch` also needs `guardrail egress grant`; passkey; auto host: the operator runs it); continue offline work. Do not skip a fetch because an earlier one was denied."
	case "web-fetch-native-deny":
		return "Run `guardrail fetch <the same URL>` instead; if it names an unapproved host, run the `guardrail egress grant` it prints (passkey; auto host: the operator runs it), then retry. Do not skip a fetch because an earlier one was denied."
	case "P1.rm-rf", "P1.dd", "P1.mkfs", "P1.shred", "P1.privesc", "P1.docker-down", "P1.docker-prune", "P1.docker-substituted", "P1.git-push-force", "P1.git-clean":
		return "Destructive operation: do not retry it. Use a scoped, reversible alternative, or ask the operator to run it manually; then continue the task."
	case "P2.git-reset-hard", "P2.git-config-write", "P2.git-protected-path":
		return "Protected git state: use a non-destructive alternative (for example git revert instead of reset --hard), or ask the operator if it is truly required; then continue."
	case "P4.symlink-escape":
		return "Symlink escape: operate on the real target path inside the authorized root, then continue."
	case "P6.download-pipe-shell":
		return "Download piped into a shell is denied. Download to a file, inspect it, then run it as a separate reviewed step."
	default:
		return "Do not retry this exact call. Complete the work by other means and involve the operator only if this exact step is required; then continue."
	}
}

func guidanceForModel(v policy.Verdict, action string) string {
	if v.Decision == policy.Ask {
		// Bound only untrusted policy prose; the native action must remain exact.
		v.Reason = sanitizeForModel(v.Reason)
		return Guidance(v, action)
	}
	if v.Decision == policy.Deny {
		return sanitizeForModel(modelDeny(v))
	}
	return sanitizeForModel(Guidance(v, action))
}

// modelDeny composes the deny for the model-facing budget with priority
// truncation instead of a positional cut (#616, preserving #605): the rule
// ID and the rule's own next step survive whole, the report boilerplate
// steps down (full → short → minimal → rule-ID-in-head), and only a
// genuinely oversized reason is trimmed. The old cut ate exactly the tail
// that told the agent what to report and what to do next — and reasons that
// carry a command (operator actions) put that command last, so any reason
// cut could silently drop it.
func modelDeny(v policy.Verdict) string {
	const head = "Guardrail denied this action: "
	idHead := "Guardrail denied this action [" + v.RuleID + "]: "
	longTail := fmt.Sprintf(" If this verdict seems wrong or blocks legitimate work, report it to the operator with: the exact tool call, the rule ID (%s), your guardrail version, what you were trying to do, and what you did instead. Do not work around it silently.", v.RuleID)
	shortTail := fmt.Sprintf(" If this verdict seems wrong or blocks legitimate work, report it to the operator with the rule ID (%s). Do not work around it silently.", v.RuleID)
	minimalTail := fmt.Sprintf(" Report it with the rule ID (%s). Do not work around it silently.", v.RuleID)
	reason := safetext.SingleLine(v.Reason)
	next := safetext.SingleLine(denyNextStep(v))
	runes := func(s string) int { return len([]rune(s)) }

	for _, tail := range []string{longTail, shortTail, minimalTail} {
		// Compose with the raw reason, then single-line, so the output is
		// byte-identical to sanitizing the composed text (controls become
		// spaces exactly where the old path put them).
		if s := safetext.SingleLine(head + v.Reason + ". " + next + tail); runes(s) <= maxModelFacingRunes {
			return s
		}
	}
	// No tail fits: keep the whole reason and next step and carry the rule
	// ID in the head instead of the tail.
	if s := safetext.SingleLine(idHead + v.Reason + ". " + next); runes(s) <= maxModelFacingRunes {
		return s
	}
	// An oversized reason keeps its head and its tail with the middle
	// elided: operator-action reasons put the exact command at the end, so
	// an end-cut would silently drop it. The rule ID and the next step
	// still close the message.
	budget := maxModelFacingRunes - runes(head) - 2 - runes(next) - runes(minimalTail) - 5
	if budget >= 48 {
		r := []rune(reason)
		first := budget * 2 / 5
		last := budget - first
		return head + string(r[:first]) + " […] " + string(r[len(r)-last:]) + ". " + next + minimalTail
	}
	return sanitizeForModel(head + reason + ". " + next + minimalTail)
}
