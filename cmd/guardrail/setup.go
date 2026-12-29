package main

import (
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/CtrlCarlitos/agent-guardrails/internal/approval"
	"github.com/CtrlCarlitos/agent-guardrails/internal/genconfig"
)

// Setup gate seams, overridable in tests so no test runs the real doctor or
// selftest. The doctor and selftest defaults are assigned in init: both reach
// run, which dispatches to cmdSetup, so a static initializer would form an
// initialization cycle.
var (
	setupAgyPresent     = func() bool { _, err := exec.LookPath("agy"); return err == nil }
	setupDoctorCoverage func(stdout, stderr io.Writer) int
	setupSelftest       func(stdout, stderr io.Writer) int
	// setupShutdownDaemon stops a running approval daemon. The daemon applies
	// approved plane actions in its own process, and it was spawned from
	// whichever binary first needed it — possibly one this install replaced.
	// Same function update uses; a not-running error is expected and ignored.
	setupShutdownDaemon = approval.ShutdownDaemon
)

func init() {
	setupDoctorCoverage = func(stdout, stderr io.Writer) int {
		return cmdDoctor([]string{"--coverage", "antigravity"}, stdout, stderr)
	}
	setupSelftest = func(stdout, stderr io.Writer) int { return cmdSelftest(nil, stdout, stderr) }
}

// cmdSetup is the install-time reconcile entrypoint: it registers Guardrail
// integration for the target planes (operator approval), then verifies and
// selftests. It parses arguments, refuses non-terminal and staging paths,
// prints the registered path, then hands off to setupReconcile.
func cmdSetup(args []string, terminal bool, stdout, stderr io.Writer) int {
	state := "enabled"
	var planes []string
	planesSet := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--state" && i+1 < len(args):
			i++
			state = args[i]
		case strings.HasPrefix(arg, "--state="):
			state = strings.TrimPrefix(arg, "--state=")
		case arg == "--planes" && i+1 < len(args):
			i++
			planes = strings.Split(args[i], ",")
			planesSet = true
		case strings.HasPrefix(arg, "--planes="):
			planes = strings.Split(strings.TrimPrefix(arg, "--planes="), ",")
			planesSet = true
		default:
			fmt.Fprintf(stderr, "guardrail: setup: unknown flag %q\n", arg)
			return 2
		}
	}

	if state != "enabled" && state != "disabled" {
		fmt.Fprintln(stderr, "guardrail: setup --state must be enabled or disabled")
		return 2
	}

	if planesSet {
		for _, plane := range planes {
			if !isSupportedPlane(plane) {
				fmt.Fprintf(stderr, "guardrail: setup --planes: unsupported plane %q\n", plane)
				return 2
			}
		}
	} else {
		planes = append([]string(nil), supportedPlanes...)
	}

	// The terminal gate runs after the arguments are validated, so a usage
	// error stays a usage error (exit 2) whether or not a terminal is
	// attached. Parsing is pure: nothing has touched the home directory yet.
	//
	// With no operator enrolled, an enable is a bootstrap (ADR-0030): it
	// hosts no approval ceremony, so it needs no terminal. Every other run
	// keeps the gate: disable always, and enable once a passkey exists.
	//
	// In prompt mode (ADR-0033) a host-approval ticket for this exact command
	// stands in for the terminal, and a run that can ask does ask.
	prompt := promptApprovalMode()
	reachable := reachability(prompt, terminal)
	defer setPromptReachable(reachable)()
	bootstrap := !setupWantsDisable(args) && bootstrapAllowed(prompt, reachable)
	if !reachable && !bootstrap {
		fmt.Fprintln(stderr, "guardrail: setup requires an interactive local terminal (run it from your shell, not from an agent or CI)")
		// Waiting on the operator, not a usage error: exit 3, so an unattended
		// caller treats it like every other operator-action-pending outcome.
		action := "plane-enable"
		if setupWantsDisable(args) {
			action = "plane-disable"
		}
		return pendingApproval(action, "no interactive terminal is attached", stderr)
	}

	exe, err := installedExecutablePath()
	if err != nil {
		fmt.Fprintf(stderr, "guardrail: setup: cannot locate running binary: %v\n", err)
		return 1
	}
	base := filepath.Base(exe)
	if base == ".guardrail-update" || strings.HasSuffix(base, ".old") {
		fmt.Fprintf(stderr, "guardrail: setup refuses to register a staging or superseded binary path: %s\n", exe)
		return 2
	}

	fmt.Fprintf(stdout, "setup: registering %s\n", exe)
	if warning := antigravitySpawnWarning(exe, planes, state); warning != "" {
		fmt.Fprintln(stderr, warning)
	}

	return setupReconcile(planes, state, terminal, stdout, stderr)
}

// setupReconcile dispatches on the requested state.
func setupReconcile(planes []string, state string, terminal bool, stdout, stderr io.Writer) int {
	if state == "enabled" {
		return setupEnable(planes, terminal, stdout, stderr)
	}
	return setupDisable(planes, terminal, stdout, stderr)
}

// setupEnable reconciles every detected target plane against this binary,
// approves the whole batch once, then gates on coverage and selftest.
func setupEnable(planes []string, terminal bool, stdout, stderr io.Writer) int {
	for _, plane := range planes {
		if planeInstalled(plane) {
			if err := initializeWebResearchDefault(stdout); err != nil {
				fmt.Fprintf(stderr, "guardrail: setup: web-research default: %v\n", err)
				return 1
			}
			break
		}
	}
	var batch []string
	for _, plane := range planes {
		if !planeInstalled(plane) {
			fmt.Fprintf(stdout, "%s: not detected\n", plane)
			continue
		}
		reason, err := setupEnableReason(plane)
		if err != nil {
			fmt.Fprintf(stderr, "guardrail: setup: %s: %v\n", plane, err)
			return 1
		}
		if reason == "" {
			fmt.Fprintf(stdout, "%s: already enabled\n", plane)
			continue
		}
		fmt.Fprintf(stdout, "%s: %s\n", plane, reason)
		batch = append(batch, plane)
	}
	prompt := promptApprovalMode()
	bootstrap := len(batch) > 0 && bootstrapAllowed(prompt, promptApprovalReachable)
	if len(batch) > 0 {
		noteOpencodeMajorUnknown(batch, stderr)
		if bootstrap {
			// First install: no passkey exists, so arm without an approval
			// (ADR-0030). Enable only; everything that loosens still needs
			// an enrolled operator.
			if err := bootstrapPlanes("setup", batch, stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "guardrail: setup: %v\n", err)
				return 1
			}
		} else {
			if !prompt {
				setupStopApprovalDaemon()
			}
			if code := planesApproved(batch, "plane-enable", "enabled", terminal, stdout, stderr); code != 0 {
				return code
			}
		}
		// Approval says the daemon ran the merge, not that this binary's
		// shape landed: verify convergence with the same rule that chose
		// the batch. The bootstrap merged in-process; the same check keeps
		// both paths honest.
		for _, plane := range batch {
			reason, err := setupEnableReason(plane)
			if err != nil {
				fmt.Fprintf(stderr, "guardrail: setup: %s: %v\n", plane, err)
				return 1
			}
			if reason != "" {
				fmt.Fprintf(stderr, "guardrail: setup: %s: still differs after approval — the approval daemon may be running another binary; run guardrail setup again\n", plane)
				return 1
			}
		}
	}
	if code := setupGates(len(batch) > 0, stdout, stderr); code != 0 {
		return code
	}
	setupPrintStatus(planes, stdout)
	if bootstrap {
		printBootstrapInstruction("setup", batch, stdout)
	} else if steps, err := nextSteps(); err == nil {
		// Planes this run was not asked about may still be owed work; end
		// with what is left rather than leave it to a doctor line (#364).
		// Bootstrap prints its own instruction, so it is not doubled.
		printNextSteps(stdout, steps)
	}
	return 0
}

// setupWantsDisable reports whether argv asks for --state disabled. It is
// consulted before the full parse, only to decide the terminal gate; the
// parse below still validates every flag.
func setupWantsDisable(args []string) bool {
	for i, arg := range args {
		if arg == "--state=disabled" || arg == "--state" && i+1 < len(args) && args[i+1] == "disabled" {
			return true
		}
	}
	return false
}

// setupEnableReason says why an installed plane needs (re-)enabling, or ""
// when it is already consistent with this binary. The order matters:
// planeHandlerDrift is only meaningful once the integration is registered.
func setupEnableReason(plane string) (string, error) {
	if !planeIntegrationRegistered(plane) {
		// Codex registration includes its native floor. Distinguish intact
		// hooks with a damaged floor from missing hook registration (#151).
		if plane == "codex" {
			path, err := planeConfigPath(plane)
			if err == nil {
				doc, err := genconfig.ReadJSONObject(path)
				if err == nil && genconfig.CodexHooksRegistered(doc) && planeFloorDrift(plane) > 0 {
					return "native floor drifted (rules/guardrail.rules missing, unreadable or changed); re-enabling", nil
				}
			}
		}
		return "not registered; enabling", nil
	}
	if missing := planeFloorDrift(plane); missing > 0 {
		return fmt.Sprintf("permissions floor drifted (%d entries missing); re-enabling", missing), nil
	}
	// The floor guardrail used to write is retired (ADR-0028); re-enabling with
	// the operator's approval removes it (#357). Without an enrolled operator
	// the bootstrap path can only tighten, so it neither removes nor asks.
	// In prompt mode the question is whether this run can obtain an approval.
	if legacyFloorPrunable() {
		n, err := legacyFloorCount(plane)
		if err != nil {
			return "", err
		}
		if n > 0 {
			return fmt.Sprintf("%d floor entries guardrail wrote earlier are still in the settings file; re-enabling removes them", n), nil
		}
	}
	report, err := planeOwnershipDrift(plane)
	if err != nil {
		return "", err
	}
	if len(report.Missing) > 0 || len(report.Stale) > 0 {
		var conditions []string
		if n := len(report.Missing); n > 0 {
			conditions = append(conditions, fmt.Sprintf("%d missing", n))
		}
		if n := len(report.Stale); n > 0 {
			conditions = append(conditions, fmt.Sprintf("%d stale", n))
		}
		return fmt.Sprintf("ownership manifest drifted (%s); re-enabling", strings.Join(conditions, ", ")), nil
	}
	drifted, err := planeHandlerDrift(plane)
	if err != nil {
		return "", err
	}
	if drifted {
		return "registered handlers differ from this binary; re-enabling", nil
	}
	// OpenCode 2: this release adds the execute deny that turns Code Mode off
	// (ADR-0042), and no manifest recorded it before, so nothing above can
	// see it missing. Doctor names the repair; this is it. Only the no-rule
	// state is owed: beside an execute rule of the operator's own the merge
	// changes nothing, and the convergence check would report that as
	// "still differs".
	if plane == "opencode" && opencodeMajor() == 2 {
		path, err := planeConfigPath(plane)
		if err != nil {
			return "", err
		}
		if mode, _, _ := readOpencodeCodeMode(path); mode == opencodeCodeModeOnNoRule {
			return "permissions lack the execute deny that turns Code Mode off; re-enabling writes it", nil
		}
	}
	// Last and quietest: a registered plane with no ownership manifest at
	// all is a pre-manifest install (#521) — the entries match generated
	// output but nothing claims them, so doctor keeps promising a fallback
	// removal that never resolves while setup answers "already enabled".
	// Re-enable reconciles, and reconcile mode adopts exactly the entries
	// that match current output; the operator's own stay theirs.
	if report, err := planeOwnershipDrift(plane); err == nil && report.NoManifest {
		return "ownership manifest missing (entries predate it); re-enabling adopts them", nil
	}
	return "", nil
}

func planeOwnershipDrift(plane string) (genconfig.DriftReport, error) {
	path, err := planeConfigPath(plane)
	if err != nil {
		return genconfig.DriftReport{}, err
	}
	return genconfig.DriftFor(plane, path)
}

// setupDisable removes every registered target plane's integration, approves
// the whole batch once, and skips the coverage and selftest gates entirely:
// disabling this binary's hooks is not a reason to verify them.
func setupDisable(planes []string, terminal bool, stdout, stderr io.Writer) int {
	var batch []string
	for _, plane := range planes {
		switch {
		case planeInstalled(plane) && planeIntegrationRegistered(plane):
			fmt.Fprintf(stdout, "%s: registered; disabling\n", plane)
			batch = append(batch, plane)
		case planeInstalled(plane):
			fmt.Fprintf(stdout, "%s: already disabled\n", plane)
		default:
			fmt.Fprintf(stdout, "%s: not detected\n", plane)
		}
	}
	if len(batch) > 0 {
		if !promptApprovalMode() && !requireOperatorEnrolled("guardrail setup --state disabled", stderr) {
			return exitNotEnrolled
		}
		if code := planesApproved(batch, "plane-disable", "disabled", terminal, stdout, stderr); code != 0 {
			return code
		}
	}
	// Nothing left needs the daemon; stopping it releases this binary so an
	// uninstall can delete it (Windows cannot delete a running image).
	setupStopApprovalDaemon()
	setupPrintStatus(planes, stdout)
	return 0
}

// setupStopApprovalDaemon asks a running approval daemon to exit and waits
// briefly until it stops answering, so the next submit spawns a daemon from
// this binary instead of reaching the one that is closing. The daemon closes
// asynchronously after acknowledging shutdown.
func setupStopApprovalDaemon() {
	socket := approval.DefaultSocketPath()
	if err := setupShutdownDaemon(socket); err != nil {
		return
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := approval.ListPending(socket); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// setupGates runs the antigravity coverage gate (when agy is on PATH) and
// then the selftest against this binary. Once this run has successfully
// enabled a plane, a coverage failure is a warning: returning failure would
// falsely tell an installer that the already-armed plane was not installed.
func setupGates(enabledThisRun bool, stdout, stderr io.Writer) int {
	if setupAgyPresent() {
		if code := setupDoctorCoverage(stdout, stderr); code != 0 {
			if enabledThisRun {
				fmt.Fprintf(stderr, "guardrail: setup: warning: planes were enabled, but Antigravity coverage remains unknown (doctor exit %d); run 'guardrail doctor --coverage antigravity' to inspect it\n", code)
			} else {
				fmt.Fprintf(stderr, "guardrail: setup: doctor --coverage antigravity failed (exit %d)\n", code)
				return 1
			}
		}
	}
	if code := setupSelftest(stdout, stderr); code != 0 {
		fmt.Fprintln(stderr, "guardrail: setup: selftest failed on this binary; investigate before continuing")
		return 1
	}
	return 0
}

// setupPrintStatus ends the run with the per-plane status block.
func setupPrintStatus(planes []string, stdout io.Writer) {
	fmt.Fprintln(stdout, "setup: plane status")
	for _, plane := range planes {
		fmt.Fprintf(stdout, "%s: %s\n", plane, planeStatusState(plane))
	}
}
