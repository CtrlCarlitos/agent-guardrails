// Package engine normalizes attempted tool calls and evaluates them against a policy.
package engine

import (
	"encoding/json"
	"strings"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

// ToolCall is a plane-agnostic view of one attempted tool call.
type ToolCall struct {
	Plane             string // "claude", "opencode", "antigravity"
	Event             string // "pre" or "post"
	Tool              string // normalized tool name, e.g. "Bash", "Read", "Edit", "Write"
	NativeTool        string // original plane tool name for model-facing action guidance
	ContractTool      string // canonical native identity matched by the plane contract; empty when unclassified
	Capability        policy.Capability
	NativeWebResearch bool // adapter-validated native research; never a model-supplied permission
	URL               string
	InputShape        string
	Command           string // shell command, when the tool is a shell
	// Shell is the shell that will run Command when the adapter can prove it
	// (ShellPowerShell), and empty otherwise. Never set from model input:
	// for Codex it comes from the session transcript (#454, #498).
	Shell              string
	ShellDiagnostic    string // adapter-supplied explanation when shell proof fails
	Paths              []string
	Arguments          json.RawMessage // complete native argument payload when the plane exposes it
	SessionID          string
	CallID             string // plane-native per-call identity when the plane exposes one
	HostApproved       bool   // host-owned dialog approval evidence supplied by our adapter
	HostAutoApproves   bool   // adapter-validated host posture: the host answers permission asks itself (auto/bypass mode, #559); never model-supplied
	HostPermissionMode string // adapter-observed host permission mode (e.g. "auto", "bypassPermissions")
	// FreshApproval is adapter-resolved from the plane contract: an ask for
	// this call is not answered by an exact retry (#777). Never
	// model-supplied; the call's arguments only narrow the contract's mark.
	FreshApproval  bool
	PeerMessage    *PeerMessage // adapter-resolved local peer SendMessage target (#742)
	PeerTargetKind string       // "name", "uds", or "remote" for SendMessage guidance (#744)
	CWD            string
	RepoRoot       string // git top-level for CWD, or CWD if not a repo
	Raw            json.RawMessage
	PermittedRoots []string // plane-owned writable roots for this call (e.g. Antigravity session brain dir)

	// DegradedAllows carries adapter-reported records of calls that were
	// allowed locally while the engine was unreachable (the B+ communication
	// valve): the engine was down, the ask channel stayed open, and these
	// reports restore the audit evidence the outage would otherwise lose.
	DegradedAllows []DegradedAllowReport
}

// PeerMessage describes an adapter-resolved local SendMessage target (#742).
// Never populated for remote/bridge/cloud targets or unresolvable names.
type PeerMessage struct {
	ReceiverRoot string
	Bytes        int
}

// DegradedAllowReport is one adapter-reported degraded allow. The engine
// validates eligibility and boundedness on parse and writes each report as
// an audit record tagged Transport "plugin-degraded".
type DegradedAllowReport struct {
	Tool   string `json:"tool"`
	CallID string `json:"call_id,omitempty"`
	TS     string `json:"ts"`
}

// PowerShellCommand reports a command known to be PowerShell source: Claude
// Code's PowerShell tool (planecontract), or a call whose adapter proved the
// shell (Shell, #498). Everything else keeps the bash reading (#495).
func (tc ToolCall) PowerShellCommand() bool {
	return tc.Shell == ShellPowerShell || tc.Plane == "claude" && tc.NativeTool == "PowerShell"
}

// ShellPowerShell is the Shell value for proven PowerShell (Windows
// PowerShell or pwsh).
const ShellPowerShell = "powershell"

func (tc ToolCall) IsBash() bool {
	return strings.EqualFold(tc.Tool, "bash") || tc.Command != ""
}
