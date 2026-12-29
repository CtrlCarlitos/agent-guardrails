package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/CtrlCarlitos/agent-guardrails/internal/audit"
	"github.com/CtrlCarlitos/agent-guardrails/internal/coverage"
	"github.com/CtrlCarlitos/agent-guardrails/internal/genconfig"
	"github.com/CtrlCarlitos/agent-guardrails/internal/planecontract"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
	"github.com/CtrlCarlitos/agent-guardrails/internal/safetext"
)

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	opts, ok := parseDoctorArgs(args, stderr)
	if !ok {
		return 2
	}
	code, problems := printDoctor(stdout, stderr)
	if code != 0 {
		// The diagnosis itself could not run to the end; there is nothing
		// honest to summarise.
		return code
	}
	if opts.codexHooks {
		path, err := planeConfigPath("codex")
		if err != nil {
			fmt.Fprintf(stderr, "guardrail: Codex hooks path: %s\n", safetext.SingleLine(err.Error()))
			return 1
		}
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "guardrail: Codex diagnostic cwd: %s\n", safetext.SingleLine(err.Error()))
			return 1
		}
		diagnosticCode := printCodexHookDiagnostics(path, cwd, runtime.GOOS, stdout, stderr)
		if diagnosticCode == 1 {
			problems++
		}
		return finishDoctor(stdout, diagnosticCode, problems)
	}
	var covCode int
	switch {
	case opts.mcp:
		covCode = printMCPCoverage(opts.coverage, opts.config, stdout, stderr)
	case opts.coverage == "codex":
		covCode = cmdDoctorCodexCoverage(args, stdout, stderr)
	case opts.coverage == "claude":
		covCode = printClaudeCoverage(opts.bundle, stdout, stderr)
	case opts.coverage == "antigravity":
		covCode = printAntigravityCoverage(opts.config, opts.schemas, stdout, stderr)
	}
	if covCode == 1 {
		problems++
	}
	return finishDoctor(stdout, covCode, problems)
}

// finishDoctor ends the run with the verdict (#105). Exit code 1 is a finding
// the run reported and counted; anything higher is a failure to run (bad input,
// an unreadable bundle) whose message is already on stderr, so no verdict is
// printed for it: a "healthy" after an error would be a claim nothing measured.
// The code is passed through unchanged, so the verdict never alters an exit.
func finishDoctor(stdout io.Writer, code, problems int) int {
	if code <= 1 {
		fmt.Fprintln(stdout, doctorVerdictLine(problems))
	}
	return code
}

// doctorVerdictLine is the single line a reader, a runbook and a nudge can all
// point at: everything doctor printed in a warning register, summed.
func doctorVerdictLine(problems int) string {
	switch problems {
	case 0:
		return "verdict: healthy"
	case 1:
		return "verdict: 1 problem (see above)"
	}
	return fmt.Sprintf("verdict: %d problems (see above)", problems)
}

// planeStateIsProblem reports whether a plane's settings line is in the
// warning register. Absent is not a problem (the plane is simply not set up),
// and neither is the soft caveat "never observed firing" (a fresh enrolment
// legitimately trips it, see claudeMediationCaveat) or the codex line that
// states a known external limit on Windows.
func planeStateIsProblem(state string) bool {
	return strings.HasPrefix(state, "present, ") ||
		strings.HasPrefix(state, "unparseable") ||
		strings.HasPrefix(state, "unreadable") ||
		strings.Contains(state, claudeCannotSpawnMarker)
}

type doctorOptions struct {
	schema     string // captured Responses tool schema (codex)
	coverage   string // plane to inventory; "" means none
	bundle     string // explicit bundle path; "" resolves the installed one (claude)
	config     string // explicit mcp_config.json path; "" resolves default (antigravity)
	schemas    string // explicit mcp schemas dir; "" resolves default (antigravity)
	codexHooks bool   // inspect trust, direct execution, and observed Codex runtime evidence
	mcp        bool   // inventory the plane's MCP servers (claude, codex, opencode; #463)
}

func parseDoctorArgs(args []string, stderr io.Writer) (doctorOptions, bool) {
	var opts doctorOptions
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--coverage":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "guardrail: doctor --coverage needs a plane (claude, antigravity, codex)")
				return opts, false
			}
			i++
			opts.coverage = args[i]
		case "--bundle":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "guardrail: doctor --bundle needs a path")
				return opts, false
			}
			i++
			opts.bundle = args[i]
		case "--config":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "guardrail: doctor --config needs a path")
				return opts, false
			}
			i++
			opts.config = args[i]
		case "--schema":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "guardrail: doctor --schema needs a path")
				return opts, false
			}
			i++
			opts.schema = args[i]
		case "--schemas":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "guardrail: doctor --schemas needs a path")
				return opts, false
			}
			i++
			opts.schemas = args[i]
		case "--codex-hooks":
			if opts.codexHooks {
				fmt.Fprintln(stderr, "guardrail: duplicate --codex-hooks")
				return opts, false
			}
			opts.codexHooks = true
		case "--mcp":
			if opts.mcp {
				fmt.Fprintln(stderr, "guardrail: duplicate --mcp")
				return opts, false
			}
			opts.mcp = true
		default:
			fmt.Fprintf(stderr, "guardrail: doctor: unknown argument %q\n", safetext.SingleLine(args[i]))
			return opts, false
		}
	}
	if opts.mcp {
		// MCP inventory for the planes that cache no tool schemas (#463).
		// Antigravity's own coverage already reads its MCP tools.
		if opts.coverage != "claude" && opts.coverage != "codex" && opts.coverage != "opencode" {
			fmt.Fprintln(stderr, "guardrail: doctor --mcp applies with --coverage claude, codex or opencode")
			return opts, false
		}
		if opts.bundle != "" || opts.schema != "" || opts.schemas != "" {
			fmt.Fprintln(stderr, "guardrail: doctor --mcp takes only --config")
			return opts, false
		}
		return opts, !opts.codexHooks || mcpWithCodexHooks(stderr)
	}
	if opts.coverage == "opencode" {
		fmt.Fprintln(stderr, "guardrail: doctor --coverage opencode requires --mcp")
		return opts, false
	}
	if opts.schema != "" && opts.coverage != "codex" {
		fmt.Fprintln(stderr, "guardrail: doctor --schema only applies with --coverage codex")
		return opts, false
	}
	if opts.coverage == "codex" && opts.schema == "" {
		fmt.Fprintln(stderr, "guardrail: doctor --coverage codex requires --schema <Responses-tools.json> (or --mcp)")
		return opts, false
	}
	if opts.bundle != "" && opts.coverage != "claude" {
		fmt.Fprintln(stderr, "guardrail: doctor --bundle only applies with --coverage claude")
		return opts, false
	}
	if (opts.config != "" || opts.schemas != "") && opts.coverage != "antigravity" {
		fmt.Fprintln(stderr, "guardrail: doctor --config and --schemas only apply with --coverage antigravity (or --config with --mcp)")
		return opts, false
	}
	if opts.coverage != "" && opts.coverage != "claude" && opts.coverage != "antigravity" && opts.coverage != "codex" {
		fmt.Fprintf(stderr, "guardrail: doctor --coverage supports claude, antigravity, codex, and opencode with --mcp (got %q)\n", safetext.SingleLine(opts.coverage))
		return opts, false
	}
	if opts.codexHooks && (opts.coverage != "" || opts.bundle != "" || opts.config != "" || opts.schema != "" || opts.schemas != "") {
		fmt.Fprintln(stderr, "guardrail: doctor --codex-hooks cannot be combined with coverage options")
		return opts, false
	}
	return opts, true
}

func mcpWithCodexHooks(stderr io.Writer) bool {
	fmt.Fprintln(stderr, "guardrail: doctor --codex-hooks cannot be combined with coverage options")
	return false
}

// claudeContracted is the coverage seam: the set of native names the Claude
// contract classifies. MCP tools are contracted by prefix and never appear
// as bare names in the bundle, so the check is the plane's static table.
func claudeContracted() (func(string) bool, []string) {
	names := []string{}
	set := map[string]bool{}
	for _, spec := range planecontract.RegisteredTools("claude") {
		set[spec.NativeTool] = true
		names = append(names, spec.NativeTool)
	}
	return func(name string) bool { return set[name] }, names
}

// printClaudeCoverage inventories the installed Claude Code bundle against
// the contract. Uncontracted tools are the finding: under the audit posture
// they allow by default. Exit 1 when any exist so scripts can gate on it.
func printClaudeCoverage(bundle string, stdout, stderr io.Writer) int {
	if bundle == "" {
		path, err := coverage.ClaudeBundlePath()
		if err != nil {
			fmt.Fprintf(stderr, "guardrail: doctor --coverage claude: %s\n", safetext.SingleLine(err.Error()))
			return 2
		}
		bundle = path
	}
	f, err := os.Open(bundle)
	if err != nil {
		fmt.Fprintf(stderr, "guardrail: doctor --coverage claude: cannot open bundle: %s\n", safetext.SingleLine(err.Error()))
		return 2
	}
	defer f.Close()
	contracted, names := claudeContracted()
	inv, err := coverage.ScanClaudeBundle(f, contracted)
	if err != nil {
		fmt.Fprintf(stderr, "guardrail: doctor --coverage claude: %s\n", safetext.SingleLine(err.Error()))
		return 2
	}
	label := "Claude Code"
	if inv.Version != "" {
		label += " " + inv.Version
	}
	fmt.Fprintf(stdout, "claude coverage: %s (%s)\n", label, safetext.SingleLine(bundle))
	for _, line := range inv.Describe(names) {
		fmt.Fprintln(stdout, "  "+safetext.SingleLine(line))
	}
	if len(inv.Uncontracted) > 0 {
		fmt.Fprintln(stdout, "  add each uncontracted tool to internal/planecontract/claude.go with its capability; until then it runs under unknown_tool_posture")
		return 1
	}
	return 0
}

// printAntigravityCoverage inventories configured MCP servers and tool schemas
// against the registry. Uncontracted tools are the finding.
// Exit 1 when any exist so scripts can gate on it; 2 on missing/bad config.
func printAntigravityCoverage(configPath, schemasDir string, stdout, stderr io.Writer) int {
	var configPaths []string
	defaultConfig := configPath == ""
	if configPath == "" {
		paths, err := coverage.AntigravityConfigPaths()
		if err != nil {
			fmt.Fprintf(stderr, "guardrail: doctor --coverage antigravity: %s\n", safetext.SingleLine(err.Error()))
			return 2
		}
		configPaths = paths
	} else {
		configPaths = []string{configPath}
	}
	if schemasDir == "" {
		s, err := coverage.AntigravitySchemasDir()
		if err != nil {
			fmt.Fprintf(stderr, "guardrail: doctor --coverage antigravity: %s\n", safetext.SingleLine(err.Error()))
			return 2
		}
		schemasDir = s
	}

	var inv coverage.AntigravityInventory
	var err error
	if defaultConfig {
		inv, err = coverage.ScanAntigravityConfigs(configPaths, schemasDir, planecontract.MatchMCPTool)
	} else {
		inv, err = coverage.ScanAntigravity(configPath, schemasDir, planecontract.MatchMCPTool)
	}
	if err != nil {
		fmt.Fprintf(stderr, "guardrail: doctor --coverage antigravity: %s\n", safetext.SingleLine(err.Error()))
		return 2
	}

	fmt.Fprintf(stdout, "antigravity coverage: Antigravity (%s)\n", safetext.SingleLine(strings.Join(inv.ConfigPaths, ", ")))
	for _, line := range inv.Describe() {
		fmt.Fprintln(stdout, "  "+safetext.SingleLine(line))
	}
	if len(inv.Uncontracted) > 0 {
		fmt.Fprintln(stdout, "  add each uncontracted tool to internal/planecontract/mcp.go with its capability and path args; until then it runs under unknown_tool_posture")
		return 1
	}
	return 0
}

// printDoctor prints the diagnosis and returns an exit code and the number of
// problems it printed in a warning register (#105). The verdict line is not
// printed here: --coverage adds findings after this returns.
func printDoctor(stdout, stderr io.Writer) (int, int) {
	problems := 0
	nightState, err := loadNightState(time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "guardrail: night marker unreadable (%s); night mode remains inactive\n", safetext.SingleLine(err.Error()))
	} else if nightState.Active {
		fmt.Fprintln(stdout, nightState.Banner())
	}
	fmt.Fprintf(stdout, "guardrail %s\n", safetext.SingleLine(version))

	cwd, _ := os.Getwd()
	fmt.Fprintf(stdout, "cwd: %s\n", safetext.SingleLine(cwd))
	repoRoot := cwd
	if root, ok := policy.FindRepoRoot(cwd); ok {
		repoRoot = root
	}

	if v := os.Getenv("GUARDRAIL_CONFIG"); v != "" {
		fmt.Fprintf(stdout, "GUARDRAIL_CONFIG: %s\n", safetext.SingleLine(v))
	} else {
		fmt.Fprintln(stdout, "GUARDRAIL_CONFIG: (unset)")
	}

	base, baseErr := policy.LoadBase()
	if baseErr != nil {
		fmt.Fprintf(stdout, "base policy: ERROR %s\n", safetext.SingleLine(baseErr.Error()))
		return 0, problems + 1
	}

	pth, ok, warn := policy.FindOverlayPath(cwd)
	if warn != "" {
		fmt.Fprintf(stdout, "overlay: %s\n", safetext.SingleLine(strings.TrimPrefix(warn, "guardrail: ")))
		problems++
	}
	var ov *policy.Overlay
	switch {
	case ok:
		o, err := policy.LoadOverlay(pth)
		if err != nil {
			fmt.Fprintf(stdout, "overlay: %s (PARSE ERROR: %s)\n",
				safetext.SingleLine(pth), safetext.SingleLine(err.Error()))
			problems++
		} else {
			ov = o
			fmt.Fprintf(stdout, "overlay: %s (parsed OK)\n", safetext.SingleLine(pth))
		}
	case warn == "":
		fmt.Fprintln(stdout, "overlay: none")
	}

	op, opErr := policy.LoadOperatorConfig()
	if opErr != nil {
		fmt.Fprintf(stderr, "guardrail: operator config unreadable (%s); treating as empty\n",
			safetext.SingleLine(opErr.Error()))
		problems++
	}
	merged, warnings, err := policy.Merge(base, ov, version, op, repoRoot)
	if err != nil {
		fmt.Fprintf(stdout, "merge: ERROR %s\n", safetext.SingleLine(err.Error()))
		return 0, problems + 1
	}
	fmt.Fprintln(stdout, webResearchPosture(merged.WebResearchOff))
	if len(warnings) == 0 {
		fmt.Fprintln(stdout, "policy warnings: none")
	} else {
		fmt.Fprintln(stdout, "policy warnings:")
		problems += len(warnings)
		for _, w := range warnings {
			fmt.Fprintf(stdout, "  - %s\n", safetext.SingleLine(w))
		}
	}

	waived := policy.SortedWaivers(merged)
	if len(waived) == 0 {
		fmt.Fprintln(stdout, "waivers: none")
	} else {
		fmt.Fprintf(stdout, "waivers: %s\n", safetext.SingleLine(strings.Join(waived, ", ")))
	}
	if ov != nil {
		printDoctorTrustDiff(repoRoot, policy.DiffTrust(ov, op, repoRoot), stdout)
	}
	printRecipeStatus(merged, stdout)

	fmt.Fprintf(stdout, "audit log: %s\n", safetext.SingleLine(audit.DefaultPath(merged.Slots.AuditLog)))
	opForMode, opModeErr := policy.LoadOperatorConfig()
	fmt.Fprintln(stdout, approvalModeLine(opForMode, opModeErr))
	// The enrollment state in every mode (#593), so an operator can check it
	// without trial and error; UNKNOWN when the store cannot be read.
	authStore := defaultOperatorAuthStore()
	line, unreadable := enrollmentLine(authStore)
	fmt.Fprintln(stdout, safetext.SingleLine(line))
	if unreadable {
		problems++
	}
	if approvalModeOf(opForMode, opModeErr) == policy.ApprovalPasskey && !unreadable {
		// Enrollment is what passkey approvals hang on; in prompt mode it is
		// optional, and "approvals: disabled" would be untrue. An unreadable
		// store is reported above, never as "no authenticator enrolled".
		enrolled, _ := authStore.Enrolled()
		fmt.Fprintln(stdout, operatorApprovalStatus(enrolled, anyPlaneRegistered()))
	}
	// Which authenticators back those approvals, so "which device can approve"
	// has an answer (#383). Absent when no credential is readable.
	if credentials, err := operatorCredentials(); err == nil && len(credentials) > 0 {
		fmt.Fprintf(stdout, "operator authenticators: %s\n", describeAuthenticators(credentials))
	}

	claudeState := claudeSettingsState()
	fmt.Fprintf(stdout, "claude settings: %s\n", safetext.SingleLine(claudeSettingsLine()))
	if planeStateIsProblem(claudeState) {
		problems++
	}
	for _, plane := range []string{"opencode", "codex", "antigravity"} {
		state := planeStatusState(plane)
		fmt.Fprintf(stdout, "%s settings: %s\n", plane, safetext.SingleLine(state))
		if planeStateIsProblem(state) {
			problems++
		}
	}
	if path, err := planeConfigPath("codex"); err == nil {
		if doc, err := genconfig.ReadJSONObject(path); err == nil && genconfig.CodexHooksRegistered(doc) {
			if planeFloorDrift("codex") > 0 {
				problems++
				fmt.Fprintln(stdout, "codex native floor: WARNING rules/guardrail.rules missing, unreadable or changed; run `guardrail plane enable codex`.")
			} else {
				fmt.Fprintln(stdout, "codex native floor: matches generated rules")
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		if doc, err := genconfig.ReadJSONObject(filepath.Join(home, ".claude", "settings.json")); err == nil {
			{
				if n := unmarkedGuardrailGroups(doc); n > 0 {
					plural := "entry"
					if n > 1 {
						plural = "entries"
					}
					problems++
					fmt.Fprintf(stdout, "  WARNING: %d unmarked guardrail-like hook %s in settings.json — legacy pre-marker entries. `guardrail plane enable claude` absorbs them; re-running the installer also will.\n", n, plural)
				}
			}
		}
		agPath := filepath.Join(home, ".gemini", "config", "hooks.json")
		if raw, err := os.ReadFile(agPath); err == nil {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				problems++
				fmt.Fprintf(stdout, "  WARNING: Antigravity has no declarative floor (ADR-0008); hooks.json is unparseable so Antigravity runs completely unguarded. Run `guardrail plane enable antigravity`.\n")
			} else {
				if guardrail, ok := doc["guardrail"].(map[string]any); ok {
					if enabled, ok := guardrail["enabled"].(bool); ok && !enabled {
						problems++
						fmt.Fprintf(stdout, "  WARNING: Antigravity has no declarative floor (ADR-0008); guardrail is disabled in hooks.json so Antigravity runs completely unguarded. Run `guardrail plane enable antigravity`.\n")
					}
				}
				if n := genconfig.CountUnmarkedAntigravityGroups(doc); n > 0 {
					plural := "entry"
					if n > 1 {
						plural = "entries"
					}
					problems++
					fmt.Fprintf(stdout, "  WARNING: %d unmarked guardrail-like hook %s in hooks.json — legacy pre-marker entries. `guardrail plane enable antigravity` absorbs them; re-running the installer also will.\n", n, plural)
				}
				for _, problem := range antigravityHookSpawnProblems(doc, antigravityHookSpawner) {
					problems++
					fmt.Fprintf(stdout, "  WARNING: %s\n", safetext.SingleLine(problem))
				}
			}
		} else if errors.Is(err, fs.ErrNotExist) && planeInstalled("antigravity") {
			problems++
			fmt.Fprintf(stdout, "  WARNING: Antigravity has no declarative floor (ADR-0008); without hooks.json, Antigravity runs completely unguarded. Run `guardrail plane enable antigravity`.\n")
		}
	}
	problems += printOwnershipDrift(stdout)
	problems += printOpencodeCodeMode(stdout)
	problems += printEngineHealth(stdout)
	problems += printSpawnProbe(stdout)
	printOptInTiming(stdout)
	// Posture, not policy: guardrail cannot narrow the operator's credential,
	// only notice that it is wider than the work needs (#236). Warns, never
	// fails, and reports nothing at all when it learned nothing -- silence
	// here means "not known", never "fine".
	problems += printCredentialPosture(stdout)
	// Last, so what the operator still owes is what stays on screen. An updater
	// older than `next` never prints the block, but it always runs this doctor,
	// so this is the one place the first update onto a release with `next` can
	// show it. A current updater marks the doctor it runs and prints the block
	// itself, after selftest, so it is not shown twice (#374).
	if os.Getenv(updateRunEnv) == "" && os.Getenv(nextDeferredEnv) != "1" {
		if steps, err := nextSteps(); err == nil {
			printNextSteps(stdout, steps)
		}
	}
	return 0, problems
}

// operatorApprovalStatus reports the credential-store state. ADR-0021 step
// (d) lifted the Windows gate: the platform no longer forces the disabled
// string; enrollment is the truth on every OS.
func approvalModeLine(op *policy.OperatorConfig, err error) string {
	switch {
	case err != nil:
		return "approval mode: passkey (operator config unreadable, so the stronger mode applies until it parses)"
	case approvalModeOf(op, nil) == policy.ApprovalPasskey:
		return "approval mode: passkey (operator actions need a WebAuthn approval; approval = \"passkey\")"
	default:
		return "approval mode: prompt (operator actions are approved in the agent host's ask or at a terminal [y/N]; set approval = \"passkey\" in the operator config for WebAuthn)"
	}
}

func operatorApprovalStatus(enrolled, armed bool) string {
	if enrolled {
		return "operator approvals: WebAuthn"
	}
	if armed {
		// Registered planes with no passkey: the first-install bootstrap
		// (ADR-0030) armed them; nothing loosens until enrollment.
		return "operator approvals: disabled (no authenticator enrolled; planes armed by bootstrap; run guardrail operator enroll)"
	}
	return "operator approvals: disabled (no authenticator enrolled; run guardrail operator enroll)"
}

// anyPlaneRegistered reports whether any supported plane carries Guardrail's
// integration, whichever path registered it.
func anyPlaneRegistered() bool {
	for _, plane := range supportedPlanes {
		if planeIntegrationRegistered(plane) {
			return true
		}
	}
	return false
}

// claudeRegisteredPrefix and claudeCannotSpawnMarker label the two states the
// composed doctor line has to tell apart. Shared so it can do so without
// matching prose.
const (
	claudeRegisteredPrefix  = "guardrail hook registered"
	claudeCannotSpawnMarker = "CANNOT SPAWN"
)

// claudeSettingsLine is doctor's claude line, composed from the two different
// questions doctor can answer about a hook.
//
// claudeSettingsState says whether it is registered, and — because that is a
// hard fault the lifecycle must act on — whether the command can spawn at all.
// claudeMediationCaveat says whether it has ever been seen to run, which is a
// soft caveat a fresh enrolment legitimately trips.
//
// A command that cannot spawn has necessarily never fired, so the two would
// otherwise print the cause and then its consequence. Naming the cause once is
// the more useful line.
func claudeSettingsLine() string {
	state := claudeSettingsState()
	if !strings.HasPrefix(state, claudeRegisteredPrefix) {
		// Nothing is registered, so "never observed firing" would be noise on
		// top of a more basic finding the operator has to fix first.
		return state
	}
	if strings.Contains(state, claudeCannotSpawnMarker) {
		return state
	}
	return state + claudeMediationCaveat()
}

func claudeSettingsState() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "unknown (no home dir)"
	}
	p := filepath.Join(home, ".claude", "settings.json")
	doc, err := genconfig.ReadJSONObject(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "no settings.json"
		}
		if _, statErr := os.Stat(p); statErr != nil {
			return fmt.Sprintf("unreadable: %v", statErr)
		}
	}
	if err == nil {
		if hooksHaveOwnedGroup(doc) {
			if hazard := guardrailHookSpawnHazard(doc); hazard != "" {
				return "guardrail hook registered but " + claudeCannotSpawnMarker + " — " + hazard +
					". Nothing is being enforced; re-run `guardrail plane enable claude` to rewrite the command"
			}
			return "guardrail hook registered"
		}
		return "present, hook NOT registered"
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "guardrail hook claude") {
		return "guardrail hook registered (unparsed match)"
	}
	return "present, hook NOT registered"
}

// guardrailHookSpawnHazard returns why one of our registered hook commands
// cannot be spawned by a shell, or "" when all of them can.
//
// Registration and execution are different claims, and doctor could only see
// the first. An unquoted Windows path registers perfectly and dies in a POSIX
// shell on the first backslash, so the floor looked installed and enforced
// nothing (#149). A green that cannot distinguish the two is worse than no
// check, because it is the thing an operator trusts.
func guardrailHookSpawnHazard(doc map[string]any) string {
	hooks, ok := doc["hooks"].(map[string]any)
	if !ok {
		return ""
	}
	for _, ev := range hooks {
		groups, ok := ev.([]any)
		if !ok {
			continue
		}
		for _, g := range groups {
			group, ok := g.(map[string]any)
			if !ok {
				continue
			}
			id, _ := group["id"].(string)
			if !strings.HasPrefix(id, "guardrail-") && !hasGuardrailHookCommand(group) {
				continue
			}
			handlers, ok := group["hooks"].([]any)
			if !ok {
				continue
			}
			for _, h := range handlers {
				handler, ok := h.(map[string]any)
				if !ok {
					continue
				}
				command, _ := handler["command"].(string)
				if hazard := genconfig.UnquotedShellHazard(command); hazard != "" {
					return hazard
				}
			}
		}
	}
	return ""
}

// claudeMediationCaveat qualifies a registered hook with what the audit log
// says about it actually running, or "" once it demonstrably has.
//
// Registration and execution are different claims and doctor only ever checked
// the first. On Windows the registered command could not spawn, so the claude
// line read a bare green for four days while nothing was enforced (#149). A
// green that cannot tell those apart is the most expensive kind, because it is
// the one an operator trusts.
//
// This is deliberately appended at doctor's print site rather than inside
// claudeSettingsState, and the distinction matters. That string is also the
// lifecycle's ownership test — planeIntegrationRegistered compares it for
// exact equality — and it reaches the model in the SessionStart line, which is
// meant to fall silent in steady state. A missing record is not drift and not
// something an agent can act on: a freshly enrolled plane has none yet and is
// not broken. So this is an operator-facing caveat only, and it disappears on
// its own the first time a real session is mediated.
func claudeMediationCaveat() string {
	cutoff := time.Time{}
	if binary, err := os.Executable(); err == nil {
		if info, err := os.Stat(binary); err == nil {
			cutoff = info.ModTime()
		}
	}
	return claudeMediationCaveatFor(audit.DefaultPath(""), cutoff, time.Now())
}

// claudeMediationCaveatFor is claudeMediationCaveat over an explicit audit
// path and binary-mtime cutoff, so the window can be pinned in tests.
func claudeMediationCaveatFor(path string, cutoff, now time.Time) string {
	segments, err := audit.Segments(path)
	if err != nil {
		return " (mediation unverified: audit log unreadable)"
	}
	evidence, err := audit.ReadClaudeEvidence(segments, cutoff, now)
	if err != nil {
		return " (mediation unverified: audit scan incomplete)"
	}
	if evidence.Observed() {
		return ""
	}
	if evidence.WindowReset() {
		// Not a warning (#520). Joined with " — " rather than ";" so the
		// dotfiles console filter, which hides `registered($|;)`, still shows it.
		return fmt.Sprintf(" — evidence window reset by the recent update (%d earlier real-session records predate this binary):"+
			" start a Claude session, then re-run `guardrail selftest --evidence claude`", evidence.Stale)
	}
	return " but NEVER OBSERVED FIRING — no audit record from a real session since this binary was built." +
		" Registration is not enforcement; confirm with `guardrail selftest --evidence claude`"
}

func hooksHaveOwnedGroup(doc map[string]any) bool {
	hooks, ok := doc["hooks"].(map[string]any)
	if !ok {
		return false
	}
	for _, ev := range hooks {
		groups, ok := ev.([]any)
		if !ok {
			continue
		}
		for _, g := range groups {
			m, ok := g.(map[string]any)
			if !ok {
				continue
			}
			if id, _ := m["id"].(string); strings.HasPrefix(id, "guardrail-") {
				return true
			}
			// Claude Code's serializer strips undocumented fields (including
			// our `id` marker) when it rewrites settings.json during normal
			// sessions. The hook command is the durable ownership marker.
			if hasGuardrailHookCommand(m) {
				return true
			}
		}
	}
	return false
}

// hasGuardrailHookCommand reports whether a hook group's command list invokes
// the guardrail binary, regardless of whether the id marker survived Claude
// Code's settings serializer.
func hasGuardrailHookCommand(group map[string]any) bool {
	hooks, ok := group["hooks"].([]any)
	if !ok {
		return false
	}
	for _, h := range hooks {
		m, ok := h.(map[string]any)
		if !ok {
			continue
		}
		if cmd, _ := m["command"].(string); cmd != "" && strings.Contains(cmd, "guardrail") && strings.Contains(cmd, " hook claude") {
			return true
		}
	}
	return false
}

func unmarkedGuardrailGroups(doc map[string]any) int {
	// Doctor warns only on true duplicates — unmarked entries alongside
	// marked ones. Claude Code strips ids during normal sessions; those
	// id-stripped hooks are owned by command pattern, not drift.
	return genconfig.CountUnmarkedGuardrailDuplicates(doc)
}
