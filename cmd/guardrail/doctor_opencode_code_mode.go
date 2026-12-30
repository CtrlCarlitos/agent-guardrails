package main

import (
	"fmt"
	"io"

	"github.com/CtrlCarlitos/agent-guardrails/internal/genconfig"
	"github.com/CtrlCarlitos/agent-guardrails/internal/safetext"
)

// doctor's Code Mode line for OpenCode 2 (#760, ADR-0042).
//
// OpenCode 2 lists an MCP server's tools only through Code Mode's `execute`,
// which the Engine denies, so Guardrail writes an `execute` deny into the
// plane's permissions: the host then lists Code Mode's tools directly, where
// the plugin mediates each call. The ownership line cannot announce a
// missing entry — DriftFor reports only manifest-recorded entries as
// missing, and an entry this release adds is in no existing manifest — so
// this line reads the permissions array itself and says whether the host
// still offers Code Mode. It prints only for a registered OpenCode 2: on
// another major, or with the plugin not registered, Guardrail denies
// nothing and the line would be false.

// opencodeCodeMode is what the plane configuration says about Code Mode.
type opencodeCodeMode int

const (
	// opencodeCodeModeUnknown: no configuration, none readable, or no
	// permissions array. Nothing is reported.
	opencodeCodeModeUnknown opencodeCodeMode = iota
	// opencodeCodeModeOff: the last execute rule denies resource *.
	opencodeCodeModeOff
	// opencodeCodeModeOnNoRule: no execute rule at all.
	opencodeCodeModeOnNoRule
	// opencodeCodeModeOnOwnRule: an execute rule of another shape decides.
	opencodeCodeModeOnOwnRule
)

const (
	missingEffect   = "missing effect"
	missingResource = "missing resource"
)

// opencodeCodeModeReportable is whether a Code Mode line can be true:
// OpenCode 2 is detected and Guardrail's integration is registered there.
func opencodeCodeModeReportable() bool {
	return opencodeMajor() == 2 && planeIntegrationRegistered("opencode")
}

// readOpencodeCodeMode reads the global permissions array at path. The last
// execute rule decides, as it does in OpenCode. effect and resource are that
// rule's values as written; a missing or non-string one is named as missing.
// Only the execute deny for resource * that the OpenCode docs prescribe
// counts as off; any other shape is reported, never guessed.
func readOpencodeCodeMode(path string) (mode opencodeCodeMode, effect, resource string) {
	doc, err := genconfig.ReadJSONObject(path)
	if err != nil {
		return opencodeCodeModeUnknown, "", ""
	}
	list, isList := doc["permissions"].([]any)
	if !isList {
		if _, present := doc["permissions"]; !present {
			// No permissions key at all is no execute rule: the host default
			// applies and Code Mode is offered, as with an empty array. A key
			// that is present but not an array is not a state to read.
			return opencodeCodeModeOnNoRule, "", ""
		}
		return opencodeCodeModeUnknown, "", ""
	}
	var last map[string]any
	for _, entry := range list {
		if rule, ok := entry.(map[string]any); ok && rule["action"] == "execute" {
			last = rule
		}
	}
	if last == nil {
		return opencodeCodeModeOnNoRule, "", ""
	}
	var okEffect, okResource bool
	effect, okEffect = last["effect"].(string)
	resource, okResource = last["resource"].(string)
	if !okEffect || effect == "" {
		effect = missingEffect
	}
	if !okResource || resource == "" {
		resource = missingResource
	}
	if resource == "*" && effect == "deny" {
		return opencodeCodeModeOff, effect, resource
	}
	return opencodeCodeModeOnOwnRule, effect, resource
}

// formatOpencodeCodeMode renders a state doctor reports. on is whether Code
// Mode is offered; ok is false for opencodeCodeModeUnknown, which prints
// nothing and counts nothing. recorded is whether a reconcile would record
// the execute deny as the operator's (`genconfig.AdoptionOutcome`, for that
// very rule): the own-rule line promises that `plane disable` leaves the
// rule only when it is true (ADR-0043).
func formatOpencodeCodeMode(mode opencodeCodeMode, effect, resource string, recorded bool) (line string, on, ok bool) {
	switch mode {
	case opencodeCodeModeOff:
		return "opencode code mode: off (execute denied); Code Mode tools and MCP tools are listed directly and mediated", false, true
	case opencodeCodeModeOnNoRule:
		return "opencode code mode: on; Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies; run guardrail setup", true, true
	case opencodeCodeModeOnOwnRule:
		const advice = "To turn Code Mode off, make that rule deny execute for resource *, then run guardrail setup so the manifest records it "
		outcome := "(it is recorded as Guardrail's this time, so plane disable takes it)"
		if recorded {
			outcome = "as yours (plane disable leaves it in place)"
		}
		return fmt.Sprintf("opencode code mode: on; your own execute rule (%s, resource %s) decides and Guardrail leaves it alone; "+
			"Code Mode tools and MCP tools are reachable only through execute, which Guardrail denies. "+advice+outcome,
			safetext.SingleLine(effect), safetext.SingleLine(resource)), true, true
	}
	return "", false, false
}

// printOpencodeCodeMode prints doctor's Code Mode line for a registered
// OpenCode 2 and returns the number of problems: one while Code Mode is on,
// none otherwise. Nothing is printed, or counted, when there is nothing to
// report.
func printOpencodeCodeMode(stdout io.Writer) int {
	if !opencodeCodeModeReportable() {
		return 0
	}
	path, err := planeConfigPath("opencode")
	if err != nil {
		return 0
	}
	mode, effect, resource := readOpencodeCodeMode(path)
	// The rule the advice produces is Guardrail's own execute deny; ask
	// about that rule, not the container, because a record of it may already
	// exist unmarked (ADR-0043).
	var deny any
	for _, rule := range genconfig.OpencodeV2PermissionRules() {
		if r, ok := rule.(map[string]any); ok && r["action"] == "execute" {
			deny = rule
		}
	}
	recorded := genconfig.AdoptionOutcome("opencode", path, []string{"permissions"}, deny)
	line, on, ok := formatOpencodeCodeMode(mode, effect, resource, recorded)
	if !ok {
		return 0
	}
	fmt.Fprintln(stdout, line)
	if on {
		return 1
	}
	return 0
}

// opencodeCodeModeReachability is the `--coverage opencode --mcp` line saying
// how the listed tools are reached. It reads the plane configuration, where
// Guardrail's entry lives, as the doctor line does; never the --config file,
// which holds MCP servers, so the two lines cannot contradict each other.
// ok is false when there is nothing to report: not OpenCode 2, the plane not
// registered, or a configuration with no readable permissions array.
func opencodeCodeModeReachability() (line string, ok bool) {
	if !opencodeCodeModeReportable() {
		return "", false
	}
	path, err := planeConfigPath("opencode")
	if err != nil {
		return "", false
	}
	mode, _, _ := readOpencodeCodeMode(path)
	switch mode {
	case opencodeCodeModeOff:
		return "reachability: listed directly (Code Mode off)", true
	case opencodeCodeModeOnNoRule, opencodeCodeModeOnOwnRule:
		return "reachability: only through execute, which Guardrail denies; see guardrail doctor", true
	}
	return "", false
}
