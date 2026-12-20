package engine

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/CtrlCarlitos/agent-guardrails/internal/policy"
)

// PowerShell reaches the Engine through the same command capability as bash:
// the Claude contract maps the PowerShell tool onto the Bash analyser, and a
// bash tool on a Windows host can spawn `powershell -Command` regardless.
//
// The families that read path operands — P4's secret tier, P5's containment —
// already cover cmdlets, because they key on the operand and not on the
// command name; `Get-Content …\.ssh\id_ed25519` denied before any of this
// existed. The families that key on a command name do not. So a cmdlet is
// projected onto the POSIX command it stands for and handed to the rule that
// already owns that command, rather than given a rule of its own: one
// decision for `rm -rf` and `Remove-Item -Recurse -Force`, one waiver, one
// place for the containment logic to live.

// psParams describes a cmdlet's parameters by full lowercase name, because
// PowerShell binds any unambiguous prefix of one: `-rec` and `-R` are both
// `-Recurse`.
type psParams struct {
	switches []string // present or absent; consume no following token
	values   []string // consume the following token as their argument
	paths    []string // the subset of values whose argument is a path operand
}

var removeItemParams = psParams{
	switches: []string{"recurse", "force", "whatif", "confirm", "usetransaction"},
	values:   []string{"path", "literalpath", "filter", "include", "exclude", "credential", "stream"},
	paths:    []string{"path", "literalpath"},
}

// webRequestParams covers Invoke-WebRequest and Invoke-RestMethod, which share
// a parameter set. Only `-Uri` names a destination; everything else that takes
// a value is listed so its argument is consumed rather than read as one.
var webRequestParams = psParams{
	switches: []string{
		"usebasicparsing", "usedefaultcredentials", "disablekeepalive", "passthru",
		"resume", "skipcertificatecheck", "skiphttperrorcheck", "nonproxy",
		"allowunencryptedauthentication", "preserveauthorizationonredirect",
		"skipheadervalidation", "allowinsecureredirect", "nopagination",
	},
	values: []string{
		"uri", "outfile", "infile", "method", "headers", "body", "contenttype",
		"proxy", "proxycredential", "credential", "useragent", "timeoutsec",
		"maximumredirection", "maximumretrycount", "retryintervalsec",
		"sessionvariable", "websession", "transferencoding", "certificate",
		"certificatethumbprint", "form", "authentication", "token",
		"statuscodevariable", "responseheadersvariable", "operationtimeoutseconds",
	},
}

var executionPolicyParams = psParams{
	switches: []string{"force", "whatif", "confirm"},
	values:   []string{"executionpolicy", "scope"},
}

// psBinding is one cmdlet invocation with its parameters resolved.
type psBinding struct {
	present  map[string]bool // every full name some argument bound to
	operands []string        // positional operands plus the arguments of path parameters
	values   map[string]string
}

func (b psBinding) has(name string) bool { return b.present[name] }

// bindPS resolves argv against a parameter table. An argument that matches
// several full names is recorded against all of them and consumes nothing:
// PowerShell would reject such a command as ambiguous, and leaving the next
// token in the operand list is the reading that denies rather than allows.
func bindPS(argv []string, spec psParams) psBinding {
	binding := psBinding{present: map[string]bool{}, values: map[string]string{}}
	pathParam := map[string]bool{}
	for _, name := range spec.paths {
		pathParam[name] = true
	}
	for index := 1; index < len(argv); index++ {
		arg := argv[index]
		name, inline, hasInline := psParameter(arg)
		if name == "" {
			binding.operands = append(binding.operands, arg)
			continue
		}
		switches := psMatches(name, spec.switches)
		values := psMatches(name, spec.values)
		for _, matched := range append(append([]string(nil), switches...), values...) {
			binding.present[matched] = true
		}
		if len(values) != 1 || len(switches) > 0 {
			// Unknown, switch, or ambiguous: nothing follows that belongs to it.
			// A known switch's `$true`/`$false` (`-Confirm:$false`) is its
			// state, not a path (#495). The switch still counts as present,
			// so `-Recurse:$false` keeps the conservative, recursive reading.
			if hasInline && !(len(switches) > 0 && len(values) == 0 && psBooleanArgument(inline)) {
				binding.operands = append(binding.operands, inline)
			}
			continue
		}
		argument := inline
		if !hasInline {
			if index+1 >= len(argv) {
				continue
			}
			index++
			argument = argv[index]
		}
		binding.values[values[0]] = argument
		if pathParam[values[0]] {
			binding.operands = append(binding.operands, argument)
		}
	}
	return binding
}

// psParameter splits `-Name`, `-Name:Value` and `--Name` into a lowercase name
// and an inline argument. A bare `-` or a negative number is not a parameter.
func psParameter(arg string) (name, inline string, hasInline bool) {
	trimmed := psTrimDash(psTrimDash(arg))
	if trimmed == arg || trimmed == "" {
		return "", "", false
	}
	if head, rest, found := strings.Cut(trimmed, ":"); found {
		return strings.ToLower(head), rest, true
	}
	return strings.ToLower(trimmed), "", false
}

func psBooleanArgument(value string) bool {
	switch strings.ToLower(value) {
	case "$true", "$false":
		return true
	}
	return false
}

func psMatches(name string, full []string) []string {
	var matched []string
	for _, candidate := range full {
		if strings.HasPrefix(candidate, name) {
			matched = append(matched, candidate)
		}
	}
	return matched
}

// removeItemAliases are PowerShell's shipped aliases for Remove-Item. `rm` is
// absent on purpose: the bash family already owns that name and reads its
// flags correctly. `rmdir` is present but gated below, because POSIX has a
// command by that name with narrower semantics.
var removeItemAliases = map[string]bool{
	"remove-item": true, "ri": true, "rd": true, "del": true, "erase": true, "rmdir": true,
}

// psDiskDestroyers destroy a filesystem or a partition table the way mkfs
// does. checkDiskDestroyers consumes this: the family lives in one place.
var psDiskDestroyers = map[string]bool{
	"format-volume": true, "clear-disk": true, "remove-partition": true,
	"initialize-disk": true, "clear-partition": true,
}

// psWebRequestHosts reads the destinations of an Invoke-WebRequest family
// call: `-Uri`, and the first positional operand, which is what `-Uri` binds
// to when it is not named.
func psWebRequestHosts(argv []string) ([]string, bool, error) {
	binding := bindPS(argv, webRequestParams)
	targets := append([]string(nil), binding.operands...)
	if named, ok := binding.values["uri"]; ok {
		targets = append(targets, named)
	}
	if len(targets) == 0 {
		return nil, true, fmt.Errorf("missing host")
	}
	var hosts []string
	for _, target := range targets {
		host, err := hostFromURLCandidate(target)
		if err != nil {
			return nil, true, err
		}
		hosts = append(hosts, host)
	}
	return hosts, true, nil
}

// psDynamicEval evaluates PowerShell source at runtime. Reading that source
// with a POSIX shell parser would be a guess, so the analyser does not make
// one: it declares the command unreadable and asks. ADR-0012's boundary —
// model the minimum, fail closed at everything unmodelled.
var psDynamicEval = map[string]bool{"invoke-expression": true, "iex": true}

func checkPowerShell(s Simple, tc ToolCall, pol *policy.Policy) *policy.Verdict {
	command := head(s.Argv)
	switch {
	case psDynamicEval[command]:
		return ask("P6.dynamic-eval",
			command+" evaluates source at runtime, so the command that runs is not the command shown")
	case (command == "powershell" || command == "pwsh") && psEncodedCommand(s.Argv):
		// #404: base64 code is as opaque as Invoke-Expression, and a way to
		// reach the binary without naming it.
		return ask("P6.dynamic-eval",
			command+" -EncodedCommand runs base64-encoded code, so the command that runs is not the command shown. "+
				"Write it out with -Command so it can be evaluated")
	case command == "set-executionpolicy":
		return checkPSExecutionPolicy(s)
	case removeItemAliases[command]:
		return checkPSRemoveItem(s, tc, pol)
	}
	return nil
}

// psEncodedCommand reports a powershell/pwsh host invocation carrying
// -EncodedCommand. The host binds any prefix of the name and resolves the
// ambiguous `-e` and `-ec` to it; `-ex` is -ExecutionPolicy. Scanning stops at
// -Command or -File: what follows is the command's own arguments.
func psEncodedCommand(argv []string) bool {
	for _, arg := range argv[1:] {
		if !psDash(arg) {
			continue
		}
		name, _, _ := strings.Cut(strings.ToLower(strings.TrimLeft(arg, psDashes)), ":")
		switch {
		case name == "e" || name == "ec" || len(name) >= 2 && strings.HasPrefix("encodedcommand", name):
			return true
		case name == "c" || name == "f" || strings.HasPrefix("command", name) && len(name) >= 2 || strings.HasPrefix("file", name) && len(name) >= 2:
			return false
		}
	}
	return false
}

func checkPSRemoveItem(s Simple, tc ToolCall, pol *policy.Policy) *policy.Verdict {
	binding := bindPS(s.Argv, removeItemParams)
	if head(s.Argv) == "rmdir" && !psCmdletShaped(s.Argv, removeItemParams) {
		return nil // POSIX rmdir removes one empty directory; P1.rmdir owns it.
	}
	if binding.has("whatif") {
		return nil // PowerShell's dry run removes nothing.
	}
	if !binding.has("recurse") && !binding.has("force") {
		return nil // Matches rm: one of the two is what makes it dangerous.
	}
	if binding.has("filter") || binding.has("exclude") || binding.has("include") || binding.has("stream") {
		for _, op := range binding.operands {
			candidate := pathCandidate{posix: false, path: op, cwd: simpleCwd(s, tc), cwdUnknown: s.cwdUnknown}
			if authorized, _ := authorizedPath(candidate, tc.RepoRoot, pol.Slots.SafeRoots, strictWriteRoots(tc, candidate), false); !authorized {
				return &policy.Verdict{Decision: policy.Deny, RuleID: "P1.rm-rf",
					Reason: "recursive/forced rm of a path outside the repo and configured safe roots: " + op}
			}
			if !s.Unresolved && containsGitWorktree(candidate, tc.RepoRoot) {
				return ask("P2.git-worktree-remove", "recursive/forced delete targets a git repository or worktree: "+op)
			}
		}
		return nil
	}
	argv := []string{"rm", psRmFlags(binding)}
	argv = append(argv, binding.operands...)
	return checkRmRf(commandDerivedFromAt(s, argv, -1), tc, pol)
}

func psRmFlags(binding psBinding) string {
	flags := "-"
	if binding.has("recurse") {
		flags += "r"
	}
	if binding.has("force") {
		flags += "f"
	}
	return flags
}

// psCmdletShaped reports whether argv carries a parameter spelled the way a
// cmdlet parameter is spelled rather than the way a POSIX flag is. Three
// characters is the threshold: `-rec`, `-force` and `-lit` are cmdlet
// parameters; `-p`, `-r` and `-f` are flags that a POSIX command of the same
// name may define for itself.
func psCmdletShaped(argv []string, spec psParams) bool {
	for _, arg := range argv[1:] {
		name, _, _ := psParameter(arg)
		if len(name) < 3 {
			continue
		}
		if len(psMatches(name, spec.switches)) > 0 || len(psMatches(name, spec.values)) > 0 {
			return true
		}
	}
	return false
}

// psWideningPolicies turn script-signing enforcement off for a scope. The
// narrowing values (Restricted, AllSigned, RemoteSigned) are not the risk.
var psWideningPolicies = map[string]bool{"bypass": true, "unrestricted": true}

func checkPSExecutionPolicy(s Simple) *policy.Verdict {
	binding := bindPS(s.Argv, executionPolicyParams)
	candidates := append([]string(nil), binding.operands...)
	if named, ok := binding.values["executionpolicy"]; ok {
		candidates = append(candidates, named)
	}
	for _, candidate := range candidates {
		if psWideningPolicies[strings.ToLower(candidate)] {
			return ask("P1.execution-policy",
				"Set-ExecutionPolicy "+candidate+" turns off script-signing enforcement for this host")
		}
	}
	return nil
}

// psPathCmdlets take files as operands. A bare word such as `.env` is a path
// to these exactly as it is to `cat`; the generic operand reader only sees a
// path in a word with a separator, so `Get-Content .env` read a secret that
// `Get-Content .\.env` was denied.
//
// The list holds only names PowerShell owns, plus `type`, which prints a file
// on Windows and names a command on POSIX. `cp`, `mv` and `cat` are PowerShell
// aliases too, but they are POSIX commands with readers of their own.
var psPathCmdlets = map[string]bool{
	"get-content": true, "gc": true, "type": true,
	"select-string": true, "sls": true,
	"copy-item": true, "cpi": true, "copy": true,
	"move-item": true, "mi": true, "move": true,
	"rename-item": true, "rni": true, "ren": true,
	"format-hex": true, "fhx": true,
	"import-csv": true, "ipcsv": true,
}

// parsePSPathOperands reads every word of a file cmdlet that is not a
// parameter name as a path.
//
// That includes words that are not paths: the text Select-String searches
// for, and the value of `-Encoding`. Telling them apart needs to know which
// word PowerShell binds where, and the Engine cannot: the tokenizer has
// already dropped the quotes, and PowerShell binds a quoted `'-Pattern'` as an
// argument where an unquoted one is a parameter. Every exemption tried here
// let some spelling name the secret in the exempt position. A word only
// matters to the secret tier when it names a secret, so the cost is a deny on
// `Select-String .env notes.txt`, which searches for that text.
func parsePSPathOperands(argv []string) []parsedOperand {
	var out []parsedOperand
	for _, arg := range argv[1:] {
		word := arg
		if psDash(arg) {
			// `-Name:value` carries a value; a bare `-Name` names nothing.
			_, inline, found := strings.Cut(arg, ":")
			if !found {
				continue
			}
			word = inline
		}
		// A path parameter takes an array: `Get-Content notes.txt,.env`.
		for _, element := range strings.Split(word, ",") {
			if element != "" {
				out = append(out, parsedOperand{value: element, role: operandPath})
			}
		}
	}
	return out
}

// psDashes are the characters PowerShell accepts as a parameter's dash: the
// hyphen, en dash, em dash and horizontal bar.
const psDashes = "-–—―"

func psDash(arg string) bool {
	first, _ := utf8.DecodeRuneInString(arg)
	return arg != "" && strings.ContainsRune(psDashes, first)
}

// psTrimDash removes one leading parameter dash, if there is one.
func psTrimDash(arg string) string {
	if !psDash(arg) {
		return arg
	}
	_, size := utf8.DecodeRuneInString(arg)
	return arg[size:]
}

// psReadOnlyCmdlets read a path and change nothing. The list holds only names
// PowerShell owns: `cat`, `ls`, `dir` and `type` are aliases too, but they are
// real POSIX commands as well, and nothing here should change what a POSIX
// host does.
var psReadOnlyCmdlets = map[string]bool{
	"get-content": true, "gc": true,
	"select-string": true, "sls": true,
	"get-childitem": true, "gci": true,
	"get-item": true, "gi": true,
	"test-path": true, "resolve-path": true,
}

// psEnvOnlyUnresolved reports whether the only thing the Engine cannot read in
// a word is a leading `$env:NAME`.
//
// The bash tokenizer splits PowerShell's environment reference at the wrong
// place — `$env` is an unset variable to it and `:NAME\tail` is literal text —
// so the whole word is marked unresolved even though every character after the
// variable name is known. Anything else unknown in the tail (`$other`, a
// subexpression, a backtick) disqualifies the word: this forgives the prefix,
// not the path.
func psEnvOnlyUnresolved(word string) bool {
	rest, ok := cutPSEnvPrefix(word)
	if !ok {
		return false
	}
	return !strings.ContainsAny(rest, "$`")
}

// cutPSEnvPrefix strips a leading `$env:NAME` or `${env:NAME}` and returns the
// remainder. PowerShell is case-insensitive about both the `env` scope and the
// variable name.
func cutPSEnvPrefix(word string) (rest string, ok bool) {
	lower := strings.ToLower(word)
	switch {
	case strings.HasPrefix(lower, "${env:"):
		end := strings.IndexByte(word, '}')
		if end < 0 || !validEnvName(word[len("${env:"):end]) {
			return "", false
		}
		return word[end+1:], true
	case strings.HasPrefix(lower, "$env:"):
		rest = word[len("$env:"):]
		name := rest
		for i := 0; i < len(rest); i++ {
			if !isASCIILetterOrDigit(rest[i]) && rest[i] != '_' {
				name = rest[:i]
				rest = rest[i:]
				break
			}
			if i == len(rest)-1 {
				rest = ""
			}
		}
		if !validEnvName(name) {
			return "", false
		}
		return rest, true
	}
	return "", false
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if isASCIILetterOrDigit(name[i]) || name[i] == '_' {
			continue
		}
		return false
	}
	return !(name[0] >= '0' && name[0] <= '9')
}

func isASCIILetterOrDigit(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// psEnvReadIsResolved reports whether this command is a PowerShell read whose
// only unreadable part is an `$env:NAME` prefix.
//
// The Engine does not learn what the variable holds — ADR-0012 rules out
// simulating an environment, and this does not try. It declines to raise
// P3.unresolved for the prefix alone, leaving the literal tail to the path
// families. That is safe for a read because the secret tier matches the tail,
// which is why `$env:USERPROFILE\.ssh\id_ed25519` still denies. It is not safe
// for a write, where containment needs the very root the variable withholds,
// so writes are absent from psReadOnlyCmdlets and keep their ask.
func psEnvReadIsResolved(s Simple) bool {
	if !psReadOnlyCmdlets[head(s.Argv)] {
		return false
	}
	found := false
	for index := range s.Argv {
		if !s.wordUnresolved(index) {
			continue
		}
		if index == 0 || !psEnvOnlyUnresolved(s.Argv[index]) {
			return false
		}
		found = true
	}
	return found
}
