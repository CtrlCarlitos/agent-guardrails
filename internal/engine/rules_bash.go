package engine

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CtrlCarlitos/agent-guardrails/internal/pathutil"
	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
	"mvdan.cc/sh/v3/syntax"
)

func head(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	name := strings.ToLower(path.Base(strings.ReplaceAll(argv[0], `\`, "/")))
	if win32ResolvedPath(argv[0]) {
		// Win32 strips trailing dots and spaces while resolving a path, so a
		// binary spelled with either still runs. Stripping one `.exe` and
		// nothing else left the name as `rm.exe.`, no rule matched, and every
		// family keyed on a command name allowed (#178).
		name = strings.TrimRight(name, ". ")
	}
	return strings.TrimSuffix(name, ".exe")
}

// win32ResolvedPath reports whether argv[0] reaches Win32 path resolution
// rather than a PATH or cmdlet lookup by name.
//
// The distinction is the whole scope of the fix, and it is measured, not
// assumed. A *path* with a trailing dot or space executes on Windows:
// `C:\WINDOWS\System32\hostname.exe.` runs. A *bare name* does not —
// PATH lookup does not strip them, so `hostname.` is simply not found, and
// neither is the cmdlet `Remove-Item.`. Denying those would invent a verdict
// for a command that cannot run.
//
// Keyed on the shape of the path, not on runtime.GOOS, for the same reason
// HookCommand is: a Windows-shaped path only ever executes on Windows, so
// Win32 semantics are the right ones to apply to it wherever the Engine runs,
// and a POSIX path keeps POSIX semantics — `rm.` and `rm ` are legal, distinct
// filenames there. The final clause covers a POSIX-spelled path on a Windows
// host, which MSYS hands to Win32 all the same.
func win32ResolvedPath(p string) bool {
	if len(p) >= 2 && p[1] == ':' && isASCIILetterByte(p[0]) {
		return true
	}
	if strings.Contains(p, `\`) {
		return true
	}
	return runtime.GOOS == "windows" && strings.Contains(p, "/")
}

func isASCIILetterByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

type bashAnalysis struct {
	simples        []Simple
	orderedSimples []Simple
	finds          map[int]*findEvaluation
	err            error
}

type findEvaluation struct {
	parsed    findActionParseResult
	callbacks []Simple
}

func analyzeBash(tc ToolCall) *bashAnalysis {
	simples, err := normalizeToolCall(tc)
	analysis := &bashAnalysis{simples: simples, err: err}
	if err != nil {
		return analysis
	}
	for index, simple := range simples {
		analysis.orderedSimples = append(analysis.orderedSimples, simple)
		if head(simple.Argv) != "find" {
			continue
		}
		parsed := parseFindActions(simple.Argv)
		parsed.applySourceProvenance(simple)
		callbacks := adaptFindCallbacks(&parsed, simple, tc)
		if analysis.finds == nil {
			analysis.finds = make(map[int]*findEvaluation)
		}
		analysis.finds[index] = &findEvaluation{parsed: parsed, callbacks: callbacks}
		analysis.orderedSimples = append(analysis.orderedSimples, callbacks...)
	}
	return analysis
}

// parseErrorDetail names the parser's finding (#616): an agent told only
// "could not parse" cannot tell what to change. The parser's message carries
// the position and the offending construct; keep it to one line inside the
// model-facing budget.
func parseErrorDetail(err error) string {
	detail := strings.TrimSpace(err.Error())
	if i := strings.IndexByte(detail, '\n'); i >= 0 {
		detail = detail[:i]
	}
	if r := []rune(detail); len(r) > 120 {
		detail = string(r[:120]) + "…"
	}
	return detail
}

func checkBash(tc ToolCall, pol *policy.Policy) *policy.Verdict {
	if !tc.IsBash() {
		return nil
	}
	return checkBashAnalysis(tc, pol, analyzeBash(tc))
}

func checkBashAnalysis(tc ToolCall, pol *policy.Policy, analysis *bashAnalysis) *policy.Verdict {
	if analysis.err != nil {
		return &policy.Verdict{Decision: policy.Ask, RuleID: "tokenize-failed",
			Reason: "could not parse shell command (" + parseErrorDetail(analysis.err) + "); failing closed to ask"}
	}
	var worst *policy.Verdict
	initializedGitDir := ""
	take := func(v *policy.Verdict) {
		if v == nil {
			return
		}
		if pol.Waived[v.RuleID] && v.RuleID != "P3.unresolved" && !policy.RequiresFreshApproval(v.RuleID) {
			return
		}
		if takesPrecedence(v, worst) {
			worst = v
		}
	}
	take(checkDownloadPipeShell(analysis.orderedSimples))
	findFSExemptions := literalWriteFindExemptions(tc.Command, analysis.simples, analysis.finds, tc)
	evaluateSimple := func(s Simple, findFSExemption bool) *policy.Verdict {
		var simpleWorst *policy.Verdict
		takeSimple := func(v *policy.Verdict) {
			if v == nil || pol.Waived[v.RuleID] && v.RuleID != "P3.unresolved" && !policy.RequiresFreshApproval(v.RuleID) {
				return
			}
			if takesPrecedence(v, simpleWorst) {
				simpleWorst = v
			}
		}
		if !(tc.PowerShellCommand() && isStandalonePSEnvVarRead(s)) && unresolvedPolicyPosition(s) {
			takeSimple(&policy.Verdict{Decision: policy.Ask, RuleID: "P3.unresolved",
				Reason: unresolvedReason(s)})
		}
		if len(s.Argv) == 0 {
			takeSimple(checkAskTier(s, tc, pol)) // redirect targets only
			take(simpleWorst)
			return simpleWorst
		}
		takeSimple(checkRmRf(s, tc, pol))
		takeSimple(checkPowerControl(s))
		takeSimple(checkNetStackControl(s))
		takeSimple(checkPowerShell(s, tc, pol))
		takeSimple(checkCmdDelete(s, tc, pol))
		takeSimple(checkCmdDiskDestroyer(s))
		takeSimple(checkDiskDestroyers(s))
		takeSimple(checkDestinationWrites(s, tc, pol))
		takeSimple(checkSelfControlInvocation(s, tc.Command))
		takeSimple(checkGuardrailUpdate(s, tc.Command))
		takeSimple(checkGit(s))
		takeSimple(checkGitSafety(s, tc))
		takeSimple(checkDocker(s, tc.Command))
		takeSimple(checkGhAPIProtection(s))
		takeSimple(checkGhPorcelain(s))
		takeSimple(checkGoToolchain(s))
		takeSimple(checkRgPreprocessor(s))
		takeSimple(checkCredentialedCLI(s))
		takeSimple(checkCredentialPrintForShell(s, tc.PowerShellCommand()))
		if head(s.Argv) != "find" {
			takeSimple(checkAskTierWithFindFSExemption(s, tc, pol, findFSExemption))
		}
		takeSimple(checkEgress(s, pol))
		takeSimple(checkPackageInstall(s))
		take(simpleWorst)
		return simpleWorst
	}
	for index, s := range analysis.simples {
		if !s.cwdUnknown {
			s.gitInitExpected = initializedGitDir != "" && initializedGitDir == filepath.Clean(s.Cwd)
		}
		initializedGitDir = ""
		if directory, ok := gitInitCurrentDirectory(s); ok {
			initializedGitDir = directory
		}
		evaluateSimple(s, findFSExemptions[index])
		find := analysis.finds[index]
		if find == nil {
			continue
		}
		for callbackIndex, callback := range find.callbacks {
			callback.gitInitExpected = s.gitInitExpected
			find.callbacks[callbackIndex] = callback
			// NF-9 owns normalized rm callback semantics; the adapted Simple still supplies shared path and pipeline evidence.
			if callback.Argv[0] == "rm" {
				continue
			}
			callbackVerdict := evaluateSimple(callback, false)
			if callbackVerdict == nil && (callback.Argv[0] != head(callback.Argv) || callback.resolvedArgs[0] || callback.wordUnresolved(0) || !knownInertOperandGrammar(callback.Argv[0])) {
				take(ask("P1.find-delete", "find callback requires unsupported execution semantics"))
			}
		}
		take(checkFindActions(find.parsed, s, tc, pol, findFSExemptions[index]))
	}
	return worst
}

// NightMentionReason marks a P5.self-config verdict raised because opaque
// interpreter input mentioned the night control; the adapters key their
// guidance on it. SelfControlMentionReason is the same signal for the
// lifecycle subcommands (ADR-0030).
const (
	NightMentionReason       = "interpreter input mentions guardrail night control; Guardrail cannot tell a mention from an invocation"
	SelfControlMentionReason = "interpreter input mentions a guardrail lifecycle command; Guardrail cannot tell a mention from an invocation"
)

// selfControlSubcommands are the guardrail subcommands a mediated session
// may never invoke: each changes the guarded plane's own posture. `night`
// was the original (ADR-0012); ADR-0030 added the lifecycle set when the
// first-install bootstrap stopped requiring a terminal for `setup` and
// `plane enable`, so a session cannot re-arm, disarm or re-enrol itself.
// Read-only forms (`night status`, `plane status`) stay allowed.
//
// ADR-0033 added `egress` (the canonical egress command is intercepted by the
// hook before evaluation, so only other spellings reach this rule) and `hook`
// (a session running the hook itself could forge its host's payload and mint
// an approval ticket without an ask).
//
// `approvals` (#416): `grant` and `approve` authorize things for the session
// that asked, and until #416 only the CLI's missing terminal check stopped a
// session running them. `list` and `revoke` stay allowed; see
// harmlessApprovalsQuery.
var selfControlSubcommands = []string{"night", "setup", "plane", "operator", "recover", "web-research", "egress", "hook", "approvals", "delivery", "session-messages"}

// harmlessApprovalsQuery reports the `approvals` forms a session may run:
// reading the public grant list, and revoking a grant, which only removes
// authority. The private exact-action queue is reserved for the operator.
func harmlessApprovalsQuery(argv []string) bool {
	return len(argv) >= 3 && strings.EqualFold(argv[1], "approvals") &&
		(strings.EqualFold(argv[2], "list") && !privateApprovalQueue(argv) || strings.EqualFold(argv[2], "revoke"))
}

func privateApprovalQueue(argv []string) bool {
	return len(argv) == 4 && strings.EqualFold(argv[1], "approvals") &&
		strings.EqualFold(argv[2], "list") && strings.EqualFold(argv[3], "--records")
}

// isTerminalWrapper names the programs that run a command on a fresh pseudo
// terminal or console (ADR-0033). With a prompt-mode `[y/N]` a TTY is part of
// the approval, so their command text naming guardrail and a self-control
// subcommand is treated like interpreter input: denied as a mention.
func isTerminalWrapper(executable string) bool {
	switch executable {
	case "script", "expect", "unbuffer", "winpty", "tmux", "screen", "socat", "dtach", "abduco", "empty", "faketty", "mintty", "wt", "conhost":
		return true
	}
	return false
}

func checkSelfControlInvocation(s Simple, command string) *policy.Verdict {
	var subcommand string
	if len(s.Argv) >= 2 && (head(s.Argv) == "guardrail" || s.wordUnresolved(0) && mentionsExecutable(s.Argv[0], "guardrail")) {
		for _, candidate := range selfControlSubcommands {
			if strings.EqualFold(s.Argv[1], candidate) {
				subcommand = candidate
			}
		}
	}
	if subcommand != "" && (readOnlyStatusQuery(s.Argv) || harmlessApprovalsQuery(s.Argv) || harmlessDeliveryInvocation(s.Argv) || harmlessHelpInvocation(s)) {
		// The exact status query changes nothing; only the mutating forms
		// are operator actions. Any extra word keeps the deny — status is
		// not a prefix.
		subcommand = ""
	}
	var opaque string
	if len(s.Argv) >= 1 && (isOpaqueExecutor(head(s.Argv)) || isTerminalWrapper(head(s.Argv))) {
		for _, candidate := range selfControlSubcommands {
			if mentionsCommand([]string{command}, "guardrail", candidate) {
				opaque = candidate
				break
			}
		}
	}
	if subcommand == "night" {
		return &policy.Verdict{
			Decision: policy.Deny,
			RuleID:   "P5.self-config",
			Reason:   "the guarded plane cannot change its own night-mode posture",
		}
	}
	if subcommand != "" {
		reason := "the guarded plane cannot change its own guardrail posture (" + subcommand + ")"
		if subcommand == "approvals" && privateApprovalQueue(s.Argv) {
			reason = "the exact-action queue contains private command and patch text; the operator can view it in their interactive local terminal"
		}
		return &policy.Verdict{
			Decision: policy.Deny,
			RuleID:   "P5.self-config",
			Reason:   reason,
		}
	}
	if opaque != "" {
		// Interpreter input is opaque (ADR-0012): a usage string and an
		// os.system call look the same. Same rule, but the reason says what was
		// seen so the guidance can point at the editor tool for the former.
		reason := SelfControlMentionReason
		if opaque == "night" {
			reason = NightMentionReason
		}
		return &policy.Verdict{
			Decision: policy.Deny,
			RuleID:   "P5.self-config",
			Reason:   reason,
		}
	}
	return nil
}

// readOnlyStatusQuery matches exactly `<guardrail> night status` or
// `<guardrail> plane status` and nothing longer: the head is already known
// to be guardrail when this is consulted.
func readOnlyStatusQuery(argv []string) bool {
	return len(argv) == 3 && (strings.EqualFold(argv[1], "night") || strings.EqualFold(argv[1], "plane") || strings.EqualFold(argv[1], "web-research")) && strings.EqualFold(argv[2], "status")
}

// harmlessHelpInvocation matches `<guardrail> <subcommand...> (--help|-h)` when
// no flags or `--` precede the help flag, so read-only help cannot piggyback
// on a mutating invocation (#732).
func harmlessHelpInvocation(s Simple) bool {
	if s.Unresolved || len(s.Argv) < 3 {
		return false
	}
	last := s.Argv[len(s.Argv)-1]
	if last != "--help" && last != "-h" {
		return false
	}
	for _, arg := range s.Argv[1 : len(s.Argv)-1] {
		if strings.HasPrefix(arg, "-") {
			return false
		}
	}
	return true
}

func mentionsExecutable(value, executable string) bool {
	for _, candidate := range visiblePathCandidates(value) {
		if head([]string{candidate}) == executable {
			return true
		}
		for _, token := range strings.FieldsFunc(candidate, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(`._-/\`, r)
		}) {
			if head([]string{token}) == executable {
				return true
			}
		}
	}
	return false
}

func mentionsCommand(values []string, executable, subcommand string) bool {
	foundExecutable := false
	foundSubcommand := false
	for _, value := range values {
		for _, candidate := range visiblePathCandidates(value) {
			tokens := append([]string{candidate}, strings.FieldsFunc(candidate, func(r rune) bool {
				return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(`._-/\`, r)
			})...)
			for _, token := range tokens {
				foundExecutable = foundExecutable || head([]string{token}) == executable
				foundSubcommand = foundSubcommand || strings.EqualFold(token, subcommand)
			}
		}
	}
	return foundExecutable && foundSubcommand
}

func literalWriteFindExemptions(command string, simples []Simple, finds map[int]*findEvaluation, tc ToolCall) []bool {
	exemptions := make([]bool, len(simples))
	file, err := syntax.NewParser().Parse(strings.NewReader(command), "")
	if err != nil {
		return exemptions
	}
	chain, ok := literalCommandList(file.Stmts)
	if !ok || len(chain) < 2 {
		return exemptions
	}

	for findIndex, stmt := range chain {
		if findIndex >= len(simples) {
			break
		}
		findArgv, ok := literalDirectCall(stmt)
		if !ok || len(findArgv) == 0 || findArgv[0] != "find" || len(stmt.Redirs) != 0 || !sameStrings(findArgv, simples[findIndex].Argv) {
			continue
		}
		find := finds[findIndex]
		if find == nil {
			continue
		}
		parsed := find.parsed
		if !parsed.exactScopedDeletion || hasRawDotDot(parsed.scopedDeletionRoot) {
			continue
		}
		root := parsed.scopedDeletionRoot
		cwd := simpleCwd(simples[findIndex], tc)
		if cwd == "" || pathHasSymlinkBelowTempRoot(root, cwd) {
			// A symlinked deletion boundary can swap identity between check
			// and execution; environmental symlinked ancestors (darwin /var)
			// are fine, symlinks inside operator-controllable territory are not.
			continue
		}

		exempt := findIndex > 0
		for priorIndex, prior := range chain[:findIndex] {
			targets, ok := literalNonLinkWriteTargets(prior)
			if !ok || !literalStatementMatchesSimple(prior, simples[priorIndex]) {
				exempt = false
				break
			}
			for _, target := range targets {
				if !literalPathConfinedTo(target, root, cwd) {
					exempt = false
					break
				}
			}
			if !exempt {
				break
			}
		}
		exemptions[findIndex] = exempt
	}
	return exemptions
}

func literalCommandList(stmts []*syntax.Stmt) ([]*syntax.Stmt, bool) {
	var list []*syntax.Stmt
	for index, stmt := range stmts {
		if index < len(stmts)-1 && !stmt.Semicolon.IsValid() {
			return nil, false
		}
		chain, ok := literalAndChain(stmt, true)
		if !ok {
			return nil, false
		}
		list = append(list, chain...)
	}
	return list, true
}

func literalAndChain(stmt *syntax.Stmt, allowTerminatingSemicolon bool) ([]*syntax.Stmt, bool) {
	if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || stmt.Semicolon.IsValid() && !allowTerminatingSemicolon {
		return nil, false
	}
	binary, ok := stmt.Cmd.(*syntax.BinaryCmd)
	if !ok {
		return []*syntax.Stmt{stmt}, true
	}
	if binary.Op != syntax.AndStmt || len(stmt.Redirs) != 0 {
		return nil, false
	}
	left, ok := literalAndChain(binary.X, false)
	if !ok {
		return nil, false
	}
	right, ok := literalAndChain(binary.Y, false)
	if !ok {
		return nil, false
	}
	return append(left, right...), true
}

func literalDirectCall(stmt *syntax.Stmt) ([]string, bool) {
	if stmt.Cmd == nil {
		return []string{}, true
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) != 0 {
		return nil, false
	}
	argv := make([]string, 0, len(call.Args))
	for _, word := range call.Args {
		value, literal := literalNF14Word(word)
		if !literal {
			return nil, false
		}
		argv = append(argv, value)
	}
	return argv, true
}

func literalNF14Word(word *syntax.Word) (string, bool) {
	value, literal := staticWord(word, false)
	if !literal {
		return "", false
	}
	for _, part := range word.Parts {
		if unquoted, ok := part.(*syntax.Lit); ok && strings.ContainsAny(unquoted.Value, "*?[") {
			return "", false
		}
	}
	return value, true
}

func literalNonLinkWriteTargets(stmt *syntax.Stmt) ([]string, bool) {
	argv, direct := literalDirectCall(stmt)
	if !direct {
		return nil, false
	}
	if len(argv) == 0 {
		return literalOutputRedirectTargets(stmt)
	}

	switch argv[0] {
	case "mkdir":
		if len(stmt.Redirs) != 0 {
			return nil, false
		}
		return literalOperands(argv, "-p", "")
	case "touch":
		if len(stmt.Redirs) != 0 {
			return nil, false
		}
		return literalOperands(argv, "", "")
	case "tee":
		if !literalHarmlessTeeInput(stmt.Redirs) {
			return nil, false
		}
		return literalOperands(argv, "-a", "--append")
	case ":", "true", "echo", "printf":
		if argv[0] == "printf" && len(argv) > 1 && strings.HasPrefix(argv[1], "-v") {
			return nil, false
		}
		return literalOutputRedirectTargets(stmt)
	default:
		return nil, false
	}
}

func literalOperands(argv []string, shortOption, longOption string) ([]string, bool) {
	var operands []string
	optionSeen := false
	terminated := false
	for _, arg := range argv[1:] {
		if !terminated && arg == "--" {
			terminated = true
			continue
		}
		if !terminated && (arg == shortOption && shortOption != "" || arg == longOption && longOption != "") {
			if optionSeen {
				return nil, false
			}
			optionSeen = true
			continue
		}
		if !terminated && strings.HasPrefix(arg, "-") {
			return nil, false
		}
		operands = append(operands, arg)
	}
	return operands, len(operands) > 0
}

func literalOutputRedirectTargets(stmt *syntax.Stmt) ([]string, bool) {
	if len(stmt.Redirs) == 0 {
		return nil, false
	}
	targets := make([]string, 0, len(stmt.Redirs))
	for _, redirect := range stmt.Redirs {
		if redirect.N != nil || redirect.Op != syntax.RdrOut && redirect.Op != syntax.AppOut {
			return nil, false
		}
		target, literal := literalNF14Word(redirect.Word)
		if !literal {
			return nil, false
		}
		targets = append(targets, target)
	}
	return targets, true
}

func literalHarmlessTeeInput(redirs []*syntax.Redirect) bool {
	for _, redirect := range redirs {
		if redirect.N != nil || redirect.Op != syntax.RdrIn {
			return false
		}
		target, literal := literalNF14Word(redirect.Word)
		if !literal || posixClean(target) != posixClean("/dev/null") {
			return false
		}
	}
	return true
}

func literalStatementMatchesSimple(stmt *syntax.Stmt, simple Simple) bool {
	argv, ok := literalDirectCall(stmt)
	if !ok || !sameStrings(argv, simple.Argv) {
		return false
	}
	var output, input []string
	for _, redirect := range stmt.Redirs {
		target, literal := literalNF14Word(redirect.Word)
		if !literal {
			return false
		}
		switch redirect.Op {
		case syntax.RdrOut, syntax.AppOut:
			output = append(output, target)
		case syntax.RdrIn:
			input = append(input, target)
		}
	}
	return sameStrings(output, simple.Redirects) && sameStrings(input, simple.ReadRedirects)
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func literalPathConfinedTo(target, root, cwd string) bool {
	// Symlinked components below the enclosing temp root make the write's
	// identity non-literal (it can swap between check and execution) and are
	// vetoed; environmental symlinked ancestors above the temp root (darwin
	// /var -> /private/var) are platform spelling, not adversarial, and both
	// containment checks below still carry the escape security.
	if hasRawDotDot(target) || pathHasSymlinkBelowTempRoot(target, cwd) {
		return false
	}
	targetAbs, err := filepath.Abs(resolvePath(target, cwd))
	if err != nil {
		return false
	}
	rootAbs, err := filepath.Abs(resolvePath(root, cwd))
	if err != nil || !pathWithinOrEqual(targetAbs, rootAbs) {
		return false
	}
	physicalTarget, targetOK := resolveExistingPath(targetAbs, "")
	physicalRoot, rootOK := resolveExistingPath(rootAbs, "")
	return targetOK && rootOK && pathWithinOrEqual(physicalTarget, physicalRoot)
}

func pathWithinOrEqual(target, root string) bool {
	return pathutil.CanonicalWithin(pathutil.NormalizeLexical(target), pathutil.NormalizeLexical(root))
}

func samePlatformPath(left, right string) bool {
	return pathutil.NormalizeLexical(left) == pathutil.NormalizeLexical(right)
}

type pathRelation struct {
	relative     string
	equal        bool
	within       bool
	sameSpelling bool
}

func pathRelationBetween(target, root string) pathRelation {
	target, root = filepath.Clean(target), filepath.Clean(root)
	caseOnlySpelling := func(candidate string) bool {
		if !strings.EqualFold(candidate, root) {
			return false
		}
		targetParts := strings.FieldsFunc(candidate[len(filepath.VolumeName(candidate)):], pathSeparator)
		rootParts := strings.FieldsFunc(root[len(filepath.VolumeName(root)):], pathSeparator)
		if len(targetParts) != len(rootParts) {
			return false
		}
		current := filepath.VolumeName(candidate) + string(filepath.Separator)
		for index, component := range targetParts {
			current = filepath.Join(current, component)
			if component == rootParts[index] {
				continue
			}
			info, err := os.Lstat(current)
			if err != nil || info.Mode()&os.ModeSymlink != 0 {
				return false
			}
		}
		return true
	}
	rootInfo, rootErr := os.Stat(root)
	if rootErr == nil {
		current := target
		var suffix []string
		for {
			if currentInfo, err := os.Stat(current); err == nil && os.SameFile(currentInfo, rootInfo) {
				sameSpelling := current == root || caseOnlySpelling(current)
				if len(suffix) == 0 {
					return pathRelation{relative: ".", equal: true, sameSpelling: sameSpelling}
				}
				return pathRelation{relative: filepath.Join(suffix...), within: true, sameSpelling: sameSpelling}
			}
			parent := filepath.Dir(current)
			if parent == current {
				break
			}
			suffix = append([]string{filepath.Base(current)}, suffix...)
			current = parent
		}
	}
	if samePlatformPath(target, root) {
		return pathRelation{relative: ".", equal: true, sameSpelling: true}
	}
	relative, err := filepath.Rel(root, target)
	if err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return pathRelation{relative: relative, within: true, sameSpelling: true}
	}
	return pathRelation{}
}

func hasRawDotDot(candidate string) bool {
	for _, component := range strings.FieldsFunc(candidate, pathSeparator) {
		if component == ".." {
			return true
		}
	}
	return false
}

// pathHasSymlinkBelowTempRoot reports whether any path component BELOW the
// enclosing system temp root is a symlink. Environmental symlinked ancestors
// (darwin /var -> /private/var) sit at or above the temp root and are
// ignored; symlinks inside the temp root are operator territory and veto.
func pathHasSymlinkBelowTempRoot(candidate, cwd string) bool {
	if candidate == "~" || strings.HasPrefix(candidate, "~/") {
		return true
	}
	absolute, err := filepath.Abs(resolvePath(candidate, cwd))
	if err != nil {
		return true
	}
	cleaned := filepath.Clean(absolute)
	normCleaned := pathutil.NormalizeLexical(cleaned)
	volume := filepath.VolumeName(cleaned)
	start := volume + string(filepath.Separator)
	normStart := pathutil.NormalizeLexical(start)
	for _, root := range systemTempRoots() {
		for _, spelling := range []string{root, canonicalExistingPath(root)} {
			spelling = filepath.Clean(spelling)
			normSpelling := pathutil.NormalizeLexical(spelling)
			if spelling != volume+string(filepath.Separator) &&
				normCleaned != normSpelling &&
				pathutil.CanonicalWithin(normCleaned, normSpelling) &&
				len(normSpelling) > len(normStart) {
				start = spelling
				normStart = normSpelling
			}
		}
	}
	if normCleaned == normStart {
		return false
	}
	startParts := strings.FieldsFunc(start[len(filepath.VolumeName(start)):], pathSeparator)
	cleanedParts := strings.FieldsFunc(cleaned[len(volume):], pathSeparator)
	if len(cleanedParts) < len(startParts) {
		return false
	}
	for _, component := range cleanedParts[len(startParts):] {
		current := filepath.Join(start, component)
		if info, err := os.Lstat(current); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			return true
		}
		start = current
	}
	return false
}

func pathHasExistingSymlink(candidate, cwd string) bool {
	if candidate == "~" || strings.HasPrefix(candidate, "~/") {
		return true
	}
	absolute, err := filepath.Abs(resolvePath(candidate, cwd))
	if err != nil {
		return true
	}
	volume := filepath.VolumeName(absolute)
	current := volume + string(filepath.Separator)
	for _, component := range strings.FieldsFunc(absolute[len(volume):], pathSeparator) {
		if component == "." {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return false
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func pathSeparator(r rune) bool {
	return r == '/' || runtime.GOOS == "windows" && r == '\\'
}

func unresolvedPolicyPosition(s Simple) bool {
	if !s.Unresolved {
		return false
	}
	unresolved := make(map[int]bool)
	for index := range s.Argv {
		if s.wordUnresolved(index) {
			unresolved[index] = true
		}
	}
	if unresolved[0] {
		if s.shellState.powerShell && isStandalonePSEnvVarRead(s) {
			return false
		}
		return true
	}
	for index := range s.Redirects {
		if s.outputRedirectUnresolved(index) {
			return true
		}
	}
	for index := range s.ReadRedirects {
		if s.inputRedirectUnresolved(index) {
			return true
		}
	}
	// Only after argv[0] and every redirect have been judged: a redirect is a
	// write to a target the Engine cannot see, and forgiving an `$env:` prefix
	// among the operands must never forgive that. Placed earlier, this skipped
	// the two loops above and allowed `Get-Content $env:X\a > $unknown`.
	if psEnvReadIsResolved(s) {
		// A PowerShell read whose only unknown is an `$env:NAME` prefix. The
		// literal tail still reaches the path families, which is what keeps a
		// secret tail denied; writes are excluded and keep the ask.
		return false
	}
	if printsOnlyToSession(s) {
		return false
	}

	parsed := parseOperandRolesWithSources(s.Argv)
	knownGrammar := knownInertOperandGrammar(head(s.Argv))
	seen := make(map[int]bool)
	for _, operand := range parsed.operands {
		if operand.sourceArg < 0 || !unresolved[operand.sourceArg] {
			continue
		}
		seen[operand.sourceArg] = true
		if operand.role != operandNonPath || !knownGrammar {
			return true
		}
	}
	for index := range unresolved {
		if index > 0 && (!knownGrammar || !seen[index]) {
			return true
		}
	}
	if len(unresolved) == 0 && s.Unresolved {
		return !cwdIndependentBuiltin(s)
	}
	return false
}

// isStandalonePSEnvVarRead reports a bare PowerShell `$env:NAME` expression
// with no other arguments or redirects (#746). Secret-named variables are still
// gated by P4.credential-print.
func isStandalonePSEnvVarRead(s Simple) bool {
	if !s.plainCall || len(s.Argv) != 1 || len(s.Redirects) != 0 || len(s.ReadRedirects) != 0 {
		return false
	}
	tok := s.Argv[0]
	if len(tok) <= 5 || !strings.EqualFold(tok[:5], "$env:") {
		return false
	}
	name := tok[5:]
	if !(name[0] >= 'a' && name[0] <= 'z' || name[0] >= 'A' && name[0] <= 'Z' || name[0] == '_') {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// printsOnlyToSession reports a literal `echo`, or `printf` with a literal
// format, written as a plain call and not in a pipeline (#488). Its operands
// are only printed to the session, so an unresolved one, typically the text
// of a `$(...)` whose command the Engine judges on its own, is not
// policy-bearing.
//
// Every other condition keeps the ask, and each is load-bearing:
//   - plainCall: no assignment (`PATH=. echo` may run another echo), no
//     redirect or heredoc (a write, or a substitution in its body), no alias,
//     function or eval standing in for the name, no rewrite through
//     `command`, `env` or `chroot`.
//   - a known working directory and git environment: only operand unknowns
//     are forgiven, never an unknown that came from the shell state.
//   - not in a pipeline: there the operands are content, since the Engine
//     models what an echo feeds `sh` or `xargs`.
//   - a literal name: `$E` and `/bin/echo` keep the ask.
//   - printf's format literal and not an option: `-v` assigns a variable.
func printsOnlyToSession(s Simple) bool {
	if !s.plainCall || s.cwdUnknown || s.gitEnvironmentUnknown || len(s.Argv) == 0 || len(s.pipelines) > 0 || s.resolvedArgs[0] || s.wordUnresolved(0) {
		return false
	}
	switch s.Argv[0] {
	case "echo":
		return true
	case "printf":
		return len(s.Argv) > 1 && !s.wordUnresolved(1) && !strings.HasPrefix(s.Argv[1], "-")
	}
	return false
}

// cwdIndependentBuiltin reports whether a simple that is unresolved only
// because the working directory is uncertain (#355) is one of the builtins
// that never read a cwd-relative path, so the uncertainty cannot change what
// it does. Everything else keeps the blanket ask.
//
// Deliberately narrow, and every condition is load-bearing:
//   - cwdOnlyUnresolved: the flag came from the cwd and from nothing else, on
//     a plain call with no assignments, no redirects, and no function or eval
//     body standing in for it. Any later rewrite drops the marker.
//   - a literal argv[0] spelled exactly as the builtin: not a path, not a
//     value the analysis resolved, so `/bin/echo`, `./echo` and `$c` still ask.
//   - printf takes no option: `-v` assigns a shell variable.
//   - no redirect of any kind, and no git-environment doubt.
func cwdIndependentBuiltin(s Simple) bool {
	if !s.cwdOnlyUnresolved || s.gitEnvironmentUnknown || len(s.Argv) == 0 ||
		len(s.Redirects) > 0 || len(s.ReadRedirects) > 0 || s.resolvedArgs[0] {
		return false
	}
	switch s.Argv[0] {
	case ":", "true", "false", "echo", "pwd":
		return true
	case "printf":
		for _, arg := range s.Argv[1:] {
			if strings.HasPrefix(arg, "-") {
				return false
			}
		}
		return true
	}
	return false
}

// unresolvedReason says what is actually unknown. An uncertain working
// directory is not an unresolved value, and telling an agent it is sends it
// looking for a variable that is not there (#355).
func unresolvedReason(s Simple) string {
	fragSuffix := ""
	if frag := simpleFragment(s); frag != "" {
		fragSuffix = " (in `" + frag + "`)"
	}
	if s.cwdUnknown && !s.gitEnvironmentUnknown && !s.anyWordUnresolved() && !redirectsUnresolved(s) {
		return "the working directory is uncertain here" + fragSuffix + ": an earlier `cd` may fail (for example into a directory this same command creates), and a following `;` runs either way, so this command's relative paths cannot be resolved. Join the steps with `&&` so a failed `cd` stops the chain, use `git -C <dir>` or absolute paths instead of `cd`, or split the work into separate tool calls"
	}
	if s.gitEnvironmentUnknown && !s.anyWordUnresolved() && !redirectsUnresolved(s) {
		return "the Git repository environment could not be established after a nested shell or opaque expansion" + fragSuffix + ". A literal Git command outside that wrapper can be evaluated against the session repository"
	}
	reason := "command contains an unresolved value in a policy-bearing position"
	if word := firstUnresolvedWord(s); word != "" {
		// #491: name the value and how to write the command so it resolves.
		// Without it an agent cannot tell what to change and keeps asking.
		reason += ": `" + capReasonWord(word) + "`" + fragSuffix + ". Guardrail cannot see what it expands to, so the operator is asked. " +
			"To run without asking, write it out: a literal absolute path instead of a variable, and no `$(...)` result " +
			"as a path, redirect target or command name. If the value truly cannot be known in advance, asking is right"
	}
	return reason
}

func simpleFragment(s Simple) string {
	var raw string
	if s.origin != nil {
		var b strings.Builder
		if err := syntax.NewPrinter().Print(&b, s.origin); err == nil {
			raw = strings.TrimSpace(b.String())
		}
	}
	if raw == "" && len(s.Argv) > 0 {
		raw = strings.Join(s.Argv, " ")
	}
	if raw == "" {
		return ""
	}
	return capReasonWord(raw)
}

// firstUnresolvedWord is the value an unresolved ask is about, as written:
// the command name, then a redirect target, then an operand.
func firstUnresolvedWord(s Simple) string {
	if len(s.Argv) > 0 && s.wordUnresolved(0) {
		return s.Argv[0]
	}
	for index, target := range s.Redirects {
		if s.outputRedirectUnresolved(index) {
			return target
		}
	}
	for index, target := range s.ReadRedirects {
		if s.inputRedirectUnresolved(index) {
			return target
		}
	}
	for index := 1; index < len(s.Argv); index++ {
		if s.wordUnresolved(index) {
			return s.Argv[index]
		}
	}
	return ""
}

// capReasonWord keeps a named value short: it sits in a model-facing reason
// and in the audit record.
func capReasonWord(word string) string {
	const limit = 80
	if utf8.RuneCountInString(word) <= limit {
		return word
	}
	return string([]rune(word)[:limit]) + "…"
}

func (s Simple) anyWordUnresolved() bool {
	for index := range s.Argv {
		if s.wordUnresolved(index) {
			return true
		}
	}
	return false
}

func knownInertOperandGrammar(command string) bool {
	if pathOperandCommands[command] {
		return true
	}
	switch command {
	case ":", "true", "false", "echo", "printf", "pwd", "test", "[":
		return true
	default:
		return false
	}
}

func checkDestinationWrites(s Simple, tc ToolCall, pol *policy.Policy) *policy.Verdict {
	cwd := simpleCwd(s, tc)
	command := head(s.Argv)
	switch command {
	case "mv", "cp", "ln", "tee", "install", "unlink", "sed":
	case "rsync":
		deletes, err := rsyncDeletionMode(s.Argv)
		if err != nil {
			return ask("P3.unresolved", "rsync option parsing could not establish deletion scope")
		}
		if !deletes {
			return nil
		}
	default:
		return nil
	}
	if spec, ok := mutatingDestinationCommands[command]; ok && parseDestinationArgs(s.Argv, spec).ambiguous {
		return ask("P3.unresolved", command+" option parsing could not establish destination scope")
	}
	if command == "mv" {
		for _, source := range moveSourceTargets(s.Argv) {
			candidate := pathCandidate{posix: true, path: source, cwd: cwd, cwdUnknown: s.cwdUnknown}
			authorized, lexical := authorizedPath(candidate, tc.RepoRoot, pol.Slots.SafeRoots, tc.PermittedRoots, true)
			if authorized {
				continue
			}
			hostSource, mapped := hostPathForCandidate(candidate, tc.RepoRoot)
			if !mapped {
				return ask("P1.out-of-repo-write", "moves a source outside the repo and configured safe roots: "+source)
			}
			if lexical || candidate.cwdUnknown && !filepath.IsAbs(hostSource) {
				return ask("P1.out-of-repo-write", "moves a source that resolves outside the repo and configured safe roots: "+source)
			}
			resolved := resolvePath(hostSource, cwd)
			if _, err := os.Lstat(resolved); !os.IsNotExist(err) {
				return ask("P1.out-of-repo-write", "moves a source outside the repo and configured safe roots: "+source)
			}
		}
	}
	for _, target := range writeTargets(s) {
		if command == "rsync" && rsyncRemoteTarget(target) {
			return ask("P1.out-of-repo-write", "writes to a remote destination outside configured safe roots: "+target)
		}
		candidate := pathCandidate{posix: true, path: target, cwd: cwd, cwdUnknown: s.cwdUnknown}
		if authorized, _ := authorizedPath(candidate, tc.RepoRoot, pol.Slots.SafeRoots, tc.PermittedRoots, true); !authorized {
			return ask("P1.out-of-repo-write", "writes to a path outside the repo and configured safe roots: "+target)
		}
	}
	return nil
}

type authorizedRoot struct {
	lexical  string
	physical string
	strict   bool
}

func authorizedPath(candidate pathCandidate, repoRoot string, safeRoots, strictRoots []string, allowTemp bool) (authorized, lexical bool) {
	if candidate.path == "~" || strings.HasPrefix(candidate.path, "~/") || candidate.cwdUnknown && !filepath.IsAbs(candidate.path) {
		return false, false
	}
	// candidate.path is POSIX when it came from a Bash command; the roots it is
	// about to be compared against are host paths.  Translate once, here,
	// before any filepath call -- an absolute POSIX path this host cannot
	// address is inside none of those roots, and must not be joined against cwd
	// into one (#255).
	//
	// The translation reconciles two dialects, so it only has work to do when
	// there are two.  A repoRoot that is itself POSIX-absolute and unaddressable
	// on this host means the whole comparison is being made in POSIX
	// coordinates; folding only one side of it would be the same mistranslation
	// in the other direction.  On Linux and macOS the host dialect is POSIX and
	// this is the identity by construction.
	candidatePath, mapped := hostPathForCandidate(candidate, repoRoot)
	if !mapped {
		return false, false
	}
	target, err := filepath.Abs(resolvePath(candidatePath, candidate.cwd))
	if err != nil {
		return false, false
	}
	physicalTarget, ok := resolveExistingPath(target, "")
	if !ok {
		return false, false
	}
	var roots []authorizedRoot
	addRoot := func(root string, rejectSymlink, strict bool) {
		if root == "" {
			return
		}
		if candidate.cwdUnknown && !filepath.IsAbs(root) {
			return
		}
		root, err = filepath.Abs(resolvePath(root, candidate.cwd))
		if err != nil || filepath.Clean(root) == string(filepath.Separator) {
			return
		}
		physical, ok := resolveExistingPath(root, "")
		physicalVolumeRoot := filepath.VolumeName(physical) + string(filepath.Separator)
		if !ok || pathRelationBetween(physical, physicalVolumeRoot).equal || rejectSymlink && !pathRelationBetween(physical, root).sameSpelling {
			return
		}
		roots = append(roots, authorizedRoot{lexical: root, physical: physical, strict: strict})
	}
	addRoot(repoRoot, false, false)
	for _, root := range safeRoots {
		addRoot(root, true, false)
	}
	if allowTemp {
		addRoot(os.TempDir(), false, false)
	}
	for _, root := range strictRoots {
		addRoot(root, false, true)
	}
	for _, root := range roots {
		if !root.strict {
			continue
		}
		lexicalRelation := pathRelationBetween(target, root.lexical)
		physicalRelation := pathRelationBetween(physicalTarget, root.physical)
		if lexicalRelation.equal || physicalRelation.equal {
			return false, lexicalRelation.sameSpelling
		}
	}
	withinRoot := func(root authorizedRoot) bool {
		lexicalRelation := pathRelationBetween(target, root.lexical)
		if lexicalRelation.sameSpelling && (lexicalRelation.equal || lexicalRelation.within) {
			lexical = true
			physicalRelation := pathRelationBetween(physicalTarget, root.physical)
			if physicalRelation.sameSpelling && (physicalRelation.equal || physicalRelation.within) {
				return true
			}
		}
		return false
	}
	for _, root := range roots {
		if !root.strict && withinRoot(root) {
			return true, true
		}
	}
	for _, root := range roots {
		if root.strict && withinRoot(root) {
			return true, true
		}
	}
	return false, lexical
}

func hostPathForCandidate(candidate pathCandidate, repoRoot string) (string, bool) {
	if candidate.posix && !unmappablePosixAbsolute(repoRoot) {
		return hostPathForPosix(candidate.path)
	}
	return candidate.path, true
}

func systemTempRoots() []string {
	candidates := []string{os.TempDir()}
	if runtime.GOOS != "windows" {
		candidates = append(candidates, "/tmp", "/var/tmp")
	}
	seen := make(map[string]bool, len(candidates))
	roots := make([]string, 0, len(candidates))
	for _, root := range candidates {
		root = filepath.Clean(root)
		volumeRoot := filepath.VolumeName(root) + string(filepath.Separator)
		if !filepath.IsAbs(root) || root == volumeRoot || seen[root] {
			continue
		}
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		seen[root] = true
		roots = append(roots, root)
		// Darwin: /tmp is a symlink to /private/tmp, so paths resolved for
		// policy no longer string-match the literal root. Carry the resolved
		// form too; containment then matches either spelling.
		if resolved, err := filepath.EvalSymlinks(root); err == nil && resolved != root && !seen[resolved] {
			seen[resolved] = true
			roots = append(roots, resolved)
		}
	}
	return roots
}

func rsyncRemoteTarget(target string) bool {
	if strings.HasPrefix(target, "rsync://") {
		return true
	}
	hostPath := target
	if at := strings.LastIndexByte(hostPath, '@'); at >= 0 {
		hostPath = hostPath[at+1:]
	}
	if strings.HasPrefix(hostPath, "[") {
		return strings.Contains(hostPath, "]:")
	}
	colon := strings.IndexByte(hostPath, ':')
	return colon > 0 && !strings.Contains(hostPath[:colon], "/")
}

func rsyncDeletionMode(argv []string) (bool, error) {
	spec := mutatingDestinationCommands["rsync"]
	deletionOptions := map[string]bool{
		"del": true, "delete": true, "delete-before": true, "delete-during": true,
		"delete-delay": true, "delete-after": true, "delete-excluded": true,
		"delete-missing-args": true,
	}
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			return false, nil
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		if strings.HasPrefix(arg, "--") {
			name, _, attached := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
			resolved, kind, ok := resolveDestinationLongOption(name, spec)
			if !ok {
				return false, unknownOpt("rsync", arg)
			}
			if deletionOptions[resolved] {
				if attached {
					return false, unknownOpt("rsync", arg)
				}
				return true, nil
			}
			if kind == destinationValue || kind == destinationWritePath {
				if !attached {
					if i+1 >= len(argv) {
						return false, needsValue("rsync", arg)
					}
					i++
				}
				continue
			}
			if kind == destinationFlag && attached {
				return false, unknownOpt("rsync", arg)
			}
			continue
		}
		short := strings.TrimPrefix(arg, "-")
		for j := 0; j < len(short); j++ {
			option := short[j]
			if strings.ContainsRune(spec.shortValues, rune(option)) {
				if j+1 == len(short) {
					if i+1 >= len(argv) {
						return false, needsValue("rsync", "-"+string(option))
					}
					i++
				}
				break
			}
			if !strings.ContainsRune(spec.shortFlags, rune(option)) {
				return false, unknownOpt("rsync", "-"+string(option))
			}
		}
	}
	return false, nil
}

func hasAnyFlag(argv []string, short string, long ...string) bool {
	for _, a := range argv[1:] {
		if strings.HasPrefix(a, "--") {
			for _, l := range long {
				if a == l || strings.HasPrefix(a, l+"=") {
					return true
				}
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.ContainsAny(a[1:], short) {
				return true
			}
		}
	}
	return false
}

func nonFlagArgs(argv []string) []string {
	var out []string
	for _, a := range argv[1:] {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

func isWorkingTreeDeletion(candidate pathCandidate, repoRoot, sessionCWD string) bool {
	if candidate.cwdUnknown && !filepath.IsAbs(candidate.path) {
		return false
	}
	candidatePath, mapped := hostPathForCandidate(candidate, repoRoot)
	if !mapped {
		return false
	}
	cwd := candidate.cwd
	if cwd == "" && !filepath.IsAbs(candidatePath) {
		return false
	}
	target, err := filepath.Abs(resolvePath(candidatePath, cwd))
	if err != nil {
		return false
	}
	physicalTarget, hasPhysical := resolveExistingPath(target, "")

	checkMatch := func(reference string) bool {
		if reference == "" {
			return false
		}
		refAbs, err := filepath.Abs(reference)
		if err != nil {
			return false
		}
		if pathRelationBetween(target, refAbs).equal {
			return true
		}
		if pathRelationBetween(refAbs, target).within {
			return true
		}
		if hasPhysical {
			if physRef, ok := resolveExistingPath(refAbs, ""); ok {
				if pathRelationBetween(physicalTarget, physRef).equal {
					return true
				}
				if pathRelationBetween(physRef, physicalTarget).within {
					return true
				}
			}
		}
		return false
	}

	if sessionCWD != "" && checkMatch(sessionCWD) {
		return true
	}
	if repoRoot != "" && checkMatch(repoRoot) {
		return true
	}
	return false
}

func checkRmRf(s Simple, tc ToolCall, pol *policy.Policy) *policy.Verdict {
	if head(s.Argv) != "rm" {
		return nil
	}
	if !hasAnyFlag(s.Argv, "rfR", "--recursive", "--force") {
		// need at least one of recursive OR force to be dangerous
		return nil
	}
	recursive := hasAnyFlag(s.Argv, "rR", "--recursive")
	force := hasAnyFlag(s.Argv, "f", "--force")
	if !recursive && !force {
		return nil
	}
	for i := 1; i < len(s.Argv); i++ {
		raw := s.Argv[i]
		if strings.HasPrefix(raw, "-") {
			continue
		}
		if s.wordUnresolved(i) {
			// P3 owns unresolved operands, with one exception. A tracked variable
			// followed by a literal glob (`T=/etc; rm -rf $T/x*`) is left
			// unresolved on purpose (NF5b), but the answer to "can this target be
			// outside the repository" is the same as for the literal spelling, and
			// that one is a denial. Ask about it as the literal is asked (#377).
			resolved, ok := s.globTailResolved[i]
			if !ok {
				continue
			}
			raw = resolved
		}
		candidate := pathCandidate{posix: true, path: raw, cwd: simpleCwd(s, tc), cwdUnknown: s.cwdUnknown}
		if candidate.cwdUnknown && !filepath.IsAbs(raw) {
			continue // P3 owns runtime-relative targets whose cwd is unknowable.
		}
		if !s.Unresolved && !s.findCallback && isWorkingTreeDeletion(candidate, tc.RepoRoot, tc.CWD) {
			return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.rm-rf",
				Reason: "recursive/forced rm of working directory or repository root: " + raw}
		}
		if authorized, _ := authorizedPath(candidate, tc.RepoRoot, pol.Slots.SafeRoots, strictWriteRoots(tc, candidate), false); !authorized {
			return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.rm-rf",
				Reason: "recursive/forced rm of a path outside the repo and configured safe roots: " + raw}
		}
		if !s.Unresolved && !s.findCallback && containsGitWorktree(candidate, tc.RepoRoot) {
			return ask("P2.git-worktree-remove", "recursive/forced rm targets a git repository or worktree: "+raw)
		}
	}
	return nil
}

func checkGit(s Simple) *policy.Verdict {
	if head(s.Argv) != "git" || len(s.Argv) < 2 {
		return nil
	}
	sub := gitSubcommand(s.Argv)
	switch sub {
	case "push":
		args := parseGitPushArgs(s.Argv)
		if args.force || args.forceWithLease {
			return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.git-push-force",
				Reason: "git push --force overwrites remote history"}
		}
	case "clean":
		if gitCleanDryRun(s.Argv) {
			return nil
		}
		if hasAnyFlag(s.Argv, "fxd", "--force") {
			return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.git-clean",
				Reason: "git clean -f/-x/-d deletes untracked files irrecoverably"}
		}
	}
	return nil
}

func gitCleanDryRun(argv []string) bool {
	for i := gitSubcommandIndex(argv) + 1; i > 0 && i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--":
			return false
		case arg == "--dry-run":
			return true
		case arg == "--exclude":
			i++
			continue
		case strings.HasPrefix(arg, "--") || !strings.HasPrefix(arg, "-"):
			continue
		}
		for j := 1; j < len(arg); j++ {
			switch arg[j] {
			case 'n':
				return true
			case 'e':
				if j+1 == len(arg) {
					i++
				}
				j = len(arg)
			}
		}
	}
	return false
}

// gitValueFlags are git global options that consume a following token.
// Missing one shifts subcommand parsing and silently disables every git rule
// — exactly the class the v0.4.1 hotfix closed for -C/-c and the 2026-09-04
// review reopened through --git-dir. Keep this list complete.
var gitValueFlags = map[string]bool{
	"-C": true, "-c": true, "--namespace": true,
	"--git-dir": true, "--work-tree": true, "--exec-path": true,
	"--attr-source": true, "--super-prefix": true, "--config-env": true,
}

// gitValuelessGlobals are global options that take no following token.
var gitValuelessGlobals = map[string]bool{
	"-p": true, "-P": true, "--no-pager": true, "--paginate": true, "--bare": true,
	"--literal-pathspecs": true, "--no-replace-objects": true,
	"--help": true, "--version": true, "--no-optional-locks": true,
}

// gitSubcommand returns the git subcommand (e.g. "push", "config"), correctly
// skipping global options that take a separate value token before it.
func gitSubcommand(argv []string) string {
	i := gitSubcommandIndex(argv)
	if i < 0 {
		return ""
	}
	return argv[i]
}

func gitSubcommandIndex(argv []string) int {
	for i := 1; i < len(argv); {
		a := argv[i]
		if !strings.HasPrefix(a, "-") {
			return i
		}
		if gitValueFlags[a] {
			i += 2
			continue
		}
		i++
	}
	return -1
}

// gitSubcommandArg returns the token immediately after the git subcommand
// ("clear" in "git stash clear"), or "" when absent. Sub-subcommands must be
// read relative to the subcommand, not at the fixed position s.Argv[2]:
// global options like "-C <path>"/"-c k=v" before the subcommand shift every
// later token, which bypassed the reflog/remote/stash rules exactly the way
// the subcommand misparse did.
func gitSubcommandArg(argv []string) string {
	i := gitSubcommandIndex(argv)
	if i >= 0 && i+1 < len(argv) {
		return argv[i+1]
	}
	return ""
}

// gitSubcommandUnknownFlag returns the first --flag preceding the subcommand
// that this code does not recognise. A new git global option must fail closed
// rather than silently shift the subcommand.
func gitSubcommandUnknownFlag(argv []string) string {
	for i := 1; i < len(argv); {
		a := argv[i]
		if !strings.HasPrefix(a, "-") {
			return ""
		}
		base := a
		if eq := strings.Index(a, "="); eq >= 0 {
			base = a[:eq]
		}
		if gitValueFlags[base] {
			if strings.Contains(a, "=") {
				i++
			} else {
				i += 2
			}
			continue
		}
		if gitValuelessGlobals[base] {
			i++
			continue
		}
		if !strings.HasPrefix(a, "--") {
			i++
			continue
		}
		return a
	}
	return ""
}

type dockerOptionSpec struct {
	flags  map[string]bool
	values map[string]bool
}

func dockerOptionNames(names ...string) map[string]bool {
	out := make(map[string]bool, len(names))
	for _, name := range names {
		out[name] = true
	}
	return out
}

var dockerGlobalOptionSpecs = map[string]dockerOptionSpec{
	"docker": {
		flags: dockerOptionNames("-D", "--debug", "--help", "--tls", "--tlsverify", "-v", "--version"),
		values: dockerOptionNames(
			"--config", "-c", "--context", "-H", "--host", "-l", "--log-level",
			"--tlscacert", "--tlscert", "--tlskey",
		),
	},
	"podman": {
		flags: dockerOptionNames("--help", "--remote", "--syslog", "--transient-store", "-v", "--version"),
		values: dockerOptionNames(
			"--cgroup-manager", "-c", "--connection", "--conmon", "--events-backend",
			"--hooks-dir", "--identity", "--log-level", "--module", "--network-cmd-path",
			"--out", "--root", "--runroot", "--runtime", "--runtime-flag", "--ssh",
			"--storage-driver", "--storage-opt", "--tmpdir", "--url",
		),
	},
	"nerdctl": {
		flags: dockerOptionNames(
			"--bridge-nftables", "--debug", "--debug-full", "--experimental", "--help",
			"--insecure-registry", "-v", "--version",
		),
		values: dockerOptionNames(
			"-a", "--address", "--cgroup-manager", "--cni-netconfpath", "--data-root",
			"--host-gateway-ip", "--hosts-dir", "--log-level", "-n", "--namespace", "--snapshotter",
		),
	},
}

var dockerComposeOptionSpec = dockerOptionSpec{
	flags: dockerOptionNames(
		"--all-resources", "--compatibility", "--dry-run", "--help", "--no-ansi",
		"--skip-hostname-check", "--tls", "--tlsverify", "--verbose", "-v", "--version",
	),
	values: dockerOptionNames(
		"--ansi", "--env-file", "-f", "--file", "-H", "--host", "--log-level",
		"--parallel", "--profile", "--progress", "--project-directory", "-p", "--project-name",
		"--tlscacert", "--tlscert", "--tlskey",
	),
}

var dockerGroupOptionSpec = dockerOptionSpec{
	flags: dockerOptionNames("--help"),
}

var dockerRunOptionSpec = dockerOptionSpec{
	flags: dockerOptionNames(
		"-d", "--detach", "--disable-content-trust", "--help", "--init", "-i", "--interactive",
		"--oom-kill-disable", "-P", "--privileged", "--publish-all", "--read-only", "--rm",
		"--sig-proxy", "-t", "--tty", "--use-api-socket",
	),
	values: dockerOptionNames(
		"--add-host", "--annotation", "-a", "--attach", "--blkio-weight", "--blkio-weight-device",
		"--cap-add", "--cap-drop", "--cgroup-parent", "--cgroupns", "--cidfile", "-c", "--cpu-period",
		"--cpu-quota", "--cpu-rt-period", "--cpu-rt-runtime", "--cpu-shares", "--cpus", "--cpuset-cpus",
		"--cpuset-mems", "--device", "--device-cgroup-rule", "--device-read-bps", "--device-read-iops",
		"--detach-keys", "--device-write-bps", "--device-write-iops", "--dns", "--dns-option", "--dns-search", "--domainname",
		"--entrypoint", "-e", "--env", "--env-file", "--expose", "--gpus", "--group-add", "--health-cmd",
		"--health-interval", "--health-retries", "--health-start-interval", "--health-start-period", "--health-timeout",
		"-h", "--hostname", "--ip", "--ip6", "--ipc", "--isolation", "--kernel-memory", "-l", "--label",
		"--label-file", "--link", "--link-local-ip", "--log-driver", "--log-opt", "--mac-address", "-m", "--memory",
		"--memory-reservation", "--memory-swap", "--memory-swappiness", "--mount", "--name", "--network",
		"--network-alias", "--oom-score-adj", "--pid", "--pids-limit", "--platform", "-p", "--publish", "--pull",
		"--restart", "--runtime", "--security-opt", "--shm-size", "--stop-signal", "--stop-timeout", "--storage-opt",
		"--sysctl", "--tmpfs", "--ulimit", "-u", "--user", "--uts", "-v", "--volume", "--volume-driver",
		"--volumes-from", "-w", "--workdir",
	),
}

var dockerExecOptionSpec = dockerOptionSpec{
	flags: dockerOptionNames("-d", "--detach", "--help", "-i", "--interactive", "--privileged", "-t", "--tty"),
	values: dockerOptionNames(
		"--detach-keys", "-e", "--env", "--env-file", "--preserve-fd", "--preserve-fds",
		"-u", "--user", "-w", "--workdir",
	),
}

var dockerSubcommandGroups = map[string]bool{
	"builder": true, "container": true, "image": true,
	"network": true, "system": true, "volume": true,
}

func skipDockerOptions(scope string, argv []string, start int, spec dockerOptionSpec) (int, error) {
	return parseDockerOptions(scope, argv, start, spec, nil)
}

func parseDockerOptions(scope string, argv []string, start int, spec dockerOptionSpec, values map[string]string) (int, error) {
	for start < len(argv) {
		arg := argv[start]
		if arg == "--" {
			return start + 1, nil
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			return start, nil
		}
		if strings.HasPrefix(arg, "--") {
			base := arg
			value := ""
			attached := false
			if eq := strings.IndexByte(arg, '='); eq >= 0 {
				base, value, attached = arg[:eq], arg[eq+1:], true
			}
			switch {
			case spec.values[base]:
				if attached {
					if values != nil {
						values[base] = value
					}
					start++
				} else {
					if start+1 >= len(argv) {
						return start, needsValue(scope, arg)
					}
					if values != nil {
						values[base] = argv[start+1]
					}
					start += 2
				}
			case spec.flags[base]:
				if attached {
					if _, err := strconv.ParseBool(value); err != nil {
						return start, unknownOpt(scope, arg)
					}
				}
				start++
			default:
				return start, unknownOpt(scope, arg)
			}
			continue
		}

		consumed := false
		for i := 1; i < len(arg); i++ {
			option := "-" + arg[i:i+1]
			switch {
			case spec.values[option]:
				if i+1 < len(arg) {
					if values != nil {
						values[option] = arg[i+1:]
					}
					start++
				} else {
					if start+1 >= len(argv) {
						return start, needsValue(scope, option)
					}
					if values != nil {
						values[option] = argv[start+1]
					}
					start += 2
				}
				consumed = true
			case spec.flags[option]:
				if i+1 < len(arg) && arg[i+1] == '=' {
					if _, err := strconv.ParseBool(arg[i+2:]); err != nil {
						return start, unknownOpt(scope, arg)
					}
					start++
					consumed = true
				}
			default:
				return start, unknownOpt(scope, arg)
			}
			if consumed {
				break
			}
		}
		if !consumed {
			start++
		}
	}
	return start, nil
}

func dockerSubcommandIndex(argv []string) (int, error) {
	spec, ok := dockerGlobalOptionSpecs[head(argv)]
	if !ok {
		return -1, nil
	}
	i, err := skipDockerOptions(head(argv)+" global", argv, 1, spec)
	if err != nil || i >= len(argv) {
		return -1, err
	}
	return i, nil
}

func parseDockerSubcommandChain(argv []string) ([]string, error) {
	if len(argv) < 2 {
		return nil, nil
	}
	if head(argv) == "docker-compose" {
		i, err := skipDockerOptions("docker-compose", argv, 1, dockerComposeOptionSpec)
		if err != nil || i >= len(argv) {
			return nil, err
		}
		return []string{argv[i]}, nil
	}

	i, err := dockerSubcommandIndex(argv)
	if err != nil {
		return nil, err
	}
	if i < 0 {
		return nil, nil
	}
	chain := []string{argv[i]}
	if chain[0] == "run" || chain[0] == "exec" {
		spec := dockerRunOptionSpec
		if chain[0] == "exec" {
			spec = dockerExecOptionSpec
		}
		_, err := skipDockerOptions(head(argv)+" "+chain[0], argv, i+1, spec)
		return chain, err
	}
	if chain[0] != "compose" && !dockerSubcommandGroups[chain[0]] {
		return chain, nil
	}
	spec := dockerGroupOptionSpec
	if chain[0] == "compose" {
		spec = dockerComposeOptionSpec
	}
	i, err = skipDockerOptions(head(argv)+" "+chain[0], argv, i+1, spec)
	if err != nil {
		return nil, err
	}
	if i < len(argv) {
		chain = append(chain, argv[i])
	}
	return chain, nil
}

// dockerSubcommandChain preserves the simple interface used by matching and
// returns no chain when strict option parsing cannot establish one safely.
func dockerSubcommandChain(argv []string) []string {
	chain, _ := parseDockerSubcommandChain(argv)
	return chain
}

func chainHasPrefix(chain []string, want ...string) bool {
	if len(chain) < len(want) {
		return false
	}
	for i := range want {
		if chain[i] != want[i] {
			return false
		}
	}
	return true
}

func checkDocker(s Simple, rawCmd string) *policy.Verdict {
	command := head(s.Argv)
	switch command {
	case "docker", "docker-compose", "podman", "nerdctl":
	default:
		return nil
	}
	chain, err := parseDockerSubcommandChain(s.Argv)
	if err != nil {
		return &policy.Verdict{Decision: policy.Ask, RuleID: "P3.unresolved",
			Reason: "docker option parsing could not establish the command boundary"}
	}
	if command == "docker-compose" {
		chain = append([]string{"compose"}, chain...)
	}
	if chainHasPrefix(chain, "compose", "down") {
		return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.docker-down",
			Reason: "docker compose down tears down a whole stack"}
	}
	if (len(chain) >= 2 && dockerSubcommandGroups[chain[0]] && chain[1] == "prune") ||
		chainHasPrefix(chain, "prune") {
		return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.docker-prune",
			Reason: "docker prune removes resources with unverifiable scope"}
	}
	destructive := chainHasPrefix(chain, "rm") || chainHasPrefix(chain, "kill") ||
		chainHasPrefix(chain, "volume", "rm") || chainHasPrefix(chain, "network", "rm")
	if destructive && commandHasSubstitution(rawCmd) {
		return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.docker-substituted",
			Reason: "docker rm/kill with a command-substituted target list"}
	}
	return nil
}

func commandHasSubstitution(cmd string) bool {
	return strings.Contains(cmd, "$(") || strings.Contains(cmd, "`")
}

func checkDiskDestroyers(s Simple) *policy.Verdict {
	command := head(s.Argv)
	switch {
	case command == "dd":
		for _, a := range s.Argv[1:] {
			if strings.HasPrefix(a, "of=/dev/") {
				return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.dd",
					Reason: "dd writing to a raw device: " + a}
			}
		}
	case command == "mkfs" || strings.HasPrefix(command, "mkfs.") || command == "mke2fs" || command == "wipefs":
		return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.mkfs",
			Reason: "filesystem-destroying command: " + command}
	case psDiskDestroyers[command]:
		// The PowerShell spelling of the same act. It belongs to this family
		// rather than a Windows one: the cmdlet destroys a filesystem or a
		// partition table, and takes no path operand another rule would see.
		return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.mkfs",
			Reason: "filesystem-destroying command: " + command}
	case command == "shred" || command == "srm":
		return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.shred",
			Reason: "irreversible secure-delete command: " + command}
	}
	return nil
}

func checkAskTier(s Simple, tc ToolCall, pol *policy.Policy) *policy.Verdict {
	return checkAskTierWithFindFSExemption(s, tc, pol, false)
}

func checkAskTierWithFindFSExemption(s Simple, tc ToolCall, pol *policy.Policy, findFSExemption bool) *policy.Verdict {
	switch head(s.Argv) {
	case "sudo", "su", "doas", "pkexec", "run0", "systemd-run", "flatpak-spawn", "toolbox", "distrobox-host-exec", "parallel":
		return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.privesc",
			Reason: "privilege escalation removes every other guardrail's ground truth"}
	case "chmod":
		if hasAnyFlag(s.Argv, "R", "--recursive") {
			return ask("P1.chmod", "recursive chmod")
		}
		for _, a := range nonFlagArgs(s.Argv) {
			if a == "777" || a == "0777" {
				return ask("P1.chmod", "chmod 777 widens permissions dangerously")
			}
		}
	case "chown":
		if hasAnyFlag(s.Argv, "R", "--recursive") {
			return ask("P1.chown", "recursive chown")
		}
	case "find":
		return checkFindActions(parseFindActions(s.Argv), s, tc, pol, findFSExemption)
	case "truncate":
		return ask("P1.truncate", "truncate destroys file contents with no diff")
	case "rmdir", "rd":
		// `rd` is cmd's spelling of rmdir. Measured: without /s it fails on a
		// non-empty directory, so it is the same non-recursive act and gets
		// the same ask. The recursive form is handled by checkCmdDelete.
		return ask("P1.rmdir", "rmdir deletes directories without exact safe path semantics")
	case "kill":
		if hasAnyFlag(s.Argv, "9") {
			return ask("P1.kill", "kill -9 can corrupt the target process's state")
		}
	case "killall", "pkill":
		return ask("P1.kill", "killall/pkill can terminate unrelated work")
	}
	for _, r := range s.Redirects {
		candidate := pathCandidate{posix: true, path: r, cwd: simpleCwd(s, tc), cwdUnknown: s.cwdUnknown}
		if candidate.cwdUnknown && !posixIsAbs(r) {
			continue // Preserve P3 without resolving against the guardrail process cwd.
		}
		// Recognize the four POSIX standard devices using POSIX lexical
		// semantics before any host-path conversion.  filepath.Abs on Windows
		// would produce a Win32-shaped string that can never equal /dev/null.
		if posixStandardDevice(r) {
			continue
		}
		if authorized, _ := authorizedPath(candidate, tc.RepoRoot, pol.Slots.SafeRoots, strictWriteRoots(tc, candidate), false); !authorized {
			return ask("P1.redirect", "output redirection onto a path outside the repo/safe roots: "+r)
		}
	}
	return nil
}

func checkFindActions(parsed findActionParseResult, s Simple, tc ToolCall, pol *policy.Policy, findFSExemption bool) *policy.Verdict {
	if parsed.exactScopedDeletionManaged {
		if !parsed.exactScopedDeletion {
			return ask("P1.find-delete", "find action is not an exact scoped deletion")
		}
		if s.fsUncertain && !findFSExemption {
			return ask("P1.find-delete", "find deletion scope may have changed before execution")
		}
		root := parsed.scopedDeletionRoot
		cwd := simpleCwd(s, tc)
		candidate := pathCandidate{posix: true, path: root, cwd: cwd, cwdUnknown: s.cwdUnknown}
		if findRootOverlapsRepository(candidate, tc.RepoRoot) {
			return ask("P1.find-delete", "find deletion starts inside the repository: "+root)
		}
		if authorized, _ := authorizedPath(candidate, "", nil, systemTempRoots(), false); !authorized {
			return ask("P1.find-delete", "find deletion starts outside configured safe roots: "+root)
		}
		if !s.Unresolved && !s.findCallback && containsGitWorktree(candidate, tc.RepoRoot) {
			return ask("P2.git-worktree-remove", "find deletion targets a git repository or worktree: "+root)
		}
	}
	if parsed.uncertaintyReason != "" {
		return ask("P1.find-delete", parsed.uncertaintyReason)
	}
	for _, output := range parsed.outputs {
		candidate := pathCandidate{posix: true, path: output.value, cwd: simpleCwd(s, tc), cwdUnknown: s.cwdUnknown}
		if authorized, _ := authorizedPath(candidate, tc.RepoRoot, pol.Slots.SafeRoots, tc.PermittedRoots, true); !authorized {
			return ask("P1.out-of-repo-write", "writes to a path outside the repo and configured safe roots: "+output.value)
		}
	}
	return nil
}

func findRootOverlapsRepository(root pathCandidate, repoRoot string) bool {
	if repoRoot == "" || root.cwdUnknown && !filepath.IsAbs(root.path) {
		return false
	}
	for _, candidate := range pathCandidateForms(root) {
		for _, repo := range pathCandidateForms(pathCandidate{path: repoRoot}) {
			candidate, repo = strings.ToLower(filepath.Clean(candidate)), strings.ToLower(filepath.Clean(repo))
			if filepath.IsAbs(candidate) && filepath.Dir(candidate) == candidate || filepath.IsAbs(repo) && filepath.Dir(repo) == repo || withinSafe(candidate, repo, nil) || withinSafe(repo, candidate, nil) {
				return true
			}
		}
	}
	return false
}

func knownFindRmOption(arg string) bool {
	return len(arg) > 1 && (arg[1] != '-' && strings.Trim(arg[1:], "dfirvIR") == "" || arg == "--directory" || arg == "--force" || arg == "--interactive" || arg == "--one-file-system" || arg == "--no-preserve-root" || arg == "--preserve-root" || arg == "--preserve-root=all" || arg == "--recursive" || arg == "--verbose" || arg == "--interactive=always" || arg == "--interactive=never" || arg == "--interactive=once")
}

func knownFindTests(argv []string) bool {
	for len(argv) > 0 {
		predicate, known := describeFindPredicate(argv[0])
		if known && predicate.arity == 0 && argv[0] != "-follow" {
			argv = argv[1:]
			continue
		}
		if !known || predicate.arity != 1 || len(argv) < 2 || (argv[0] == "-type" || argv[0] == "-xtype") && (strings.Trim(argv[1], "bcdflpsD,") != "" || len(argv[1]) != 2*strings.Count(argv[1], ",")+1) || (argv[0] == "-maxdepth" || argv[0] == "-mindepth") && !allDigits(argv[1]) {
			return false
		}
		argv = argv[2:]
	}
	return true
}

func ask(id, reason string) *policy.Verdict {
	return &policy.Verdict{Decision: policy.Ask, RuleID: id, Reason: reason}
}

func resolvePath(p, cwd string) string {
	if strings.HasPrefix(p, "~") {
		return p // treat "~" as outside any safe root; do not expand
	}
	normalizedP := p
	if hp, ok := hostProbePath(p); ok && filepath.IsAbs(hp) {
		normalizedP = hp
	}
	if filepath.IsAbs(normalizedP) || cwd == "" {
		return normalizedP
	}
	normalizedCwd := cwd
	if hp, ok := hostProbePath(cwd); ok && filepath.IsAbs(hp) {
		normalizedCwd = hp
	}
	if os.IsPathSeparator(normalizedCwd[len(normalizedCwd)-1]) {
		return normalizedCwd + normalizedP
	}
	return normalizedCwd + string(filepath.Separator) + normalizedP
}

func simpleCwd(s Simple, tc ToolCall) string {
	if s.cwdUnknown {
		return ""
	}
	if s.Cwd != "" {
		return s.Cwd
	}
	return tc.CWD
}

func withinSafe(target, repoRoot string, safeRoots []string) bool {
	if target == "~" || strings.HasPrefix(target, "~/") {
		return false
	}
	normTarget := pathutil.NormalizeLexical(target)
	if normTarget == "/" {
		return false
	}
	roots := append([]string{repoRoot}, safeRoots...)
	for _, r := range roots {
		if r == "" {
			continue
		}
		if pathutil.CanonicalWithin(normTarget, pathutil.NormalizeLexical(r)) {
			return true
		}
	}
	return false
}

// Check only reads PR readiness. Finish independently checks standing operator
// authorization. Changing that authorization is an operator action. Status
// has no trailing argv.
// Help spellings — and a bare `guardrail delivery`, which only prints usage —
// are read-only discovery (#616); any trailing word after them still denies.
func harmlessDeliveryInvocation(argv []string) bool {
	if len(argv) < 2 || !strings.EqualFold(argv[1], "delivery") {
		return false
	}
	if len(argv) == 2 {
		return true
	}
	if len(argv) == 3 && (strings.EqualFold(argv[2], "status") ||
		strings.EqualFold(argv[2], "--help") || strings.EqualFold(argv[2], "-h") || strings.EqualFold(argv[2], "help")) {
		return true
	}
	return argv[2] == "check" || argv[2] == "finish"
}
