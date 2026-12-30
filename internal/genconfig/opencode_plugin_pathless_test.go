package genconfig

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CtrlCarlitos/agent-guardrails/internal/testenv"
)

// #763: three times an edit reached the engine without its path and was
// denied (capability-input-missing), and the identical retry went through.
// The plugin reads the path synchronously, at the top of the hook, so the
// event arrived that way. Leave the evidence a sighting needs in the
// plugin's failure log: the argument key names, the shape of the input, and
// whether the host delivered the same event object before. Never a value.
func TestOpencodePluginV2LogsAPathlessPathTool(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is required to exercise the embedded OpenCode plugin")
	}
	dir := t.TempDir()
	state := t.TempDir()
	engine := writeOpencodeEngine(t, dir, "guardrail")
	capture := filepath.Join(dir, "envelopes.jsonl")
	pluginPath := filepath.Join(dir, "guardrail.mjs")
	if err := os.WriteFile(pluginPath, OpencodePluginFor(engine), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := `
import { pathToFileURL } from "node:url";
const loaded = await import(pathToFileURL(process.argv[1]).href);
let hooks = {};
const ctx = {
  location: { directory: "/repo" },
  tool: { hook: async (name, cb) => { hooks[name] = cb; } },
  event: { subscribe: async function* () {} },
};
await loaded.default.setup(ctx);
async function fire(ev) {
  try { await hooks["execute.before"](ev); return "allowed"; }
  catch (e) { return "threw"; }
}
// A read with its path: nothing to report.
console.log("READ=" + await fire({ tool: "read", input: { path: "/repo/a.txt" }, sessionID: "ses_1", id: "call_1" }));
// An edit whose input has no path: the engine denies it, and the plugin
// records what it saw.
const ev = { tool: "edit", input: { oldString: "SECRETOLDVALUE", newString: "SECRETNEWVALUE" }, sessionID: "ses_1", id: "call_2" };
console.log("EDIT=" + await fire(ev));
// The same event object delivered again, as a reused object would be.
ev.id = "call_3";
console.log("EDIT_AGAIN=" + await fire(ev));
// An edit whose input is empty.
console.log("EDIT_EMPTY=" + await fire({ tool: "edit", input: {}, sessionID: "ses_1", id: "call_4" }));
`
	var output strings.Builder
	cmd := exec.Command(node, "--input-type=module", "--eval", runner, pluginPath)
	cmd.Stdout = &output
	cmd.Stderr = &output
	cmd.Env = append(testenv.ChildProcessEnv(testenv.Roots{Home: t.TempDir(), Config: t.TempDir(), State: state}),
		"GO_WANT_OPENCODE_ENGINE_HELPER=1", "GUARDRAIL_TEST_RESPONSE=deny", "GUARDRAIL_TEST_CAPTURE="+capture)
	if err := cmd.Run(); err != nil {
		t.Fatalf("plugin runner failed: %v\n%s", err, output.String())
	}
	got := output.String()
	for _, want := range []string{"READ=threw", "EDIT=threw", "EDIT_AGAIN=threw", "EDIT_EMPTY=threw"} {
		if !strings.Contains(got, want) {
			t.Fatalf("hook output lacks %q (the engine denies every call here):\n%s", want, got)
		}
	}

	raw, err := os.ReadFile(filepath.Join(state, "guardrail", "plugin-failures.log"))
	if err != nil {
		t.Fatalf("the plugin wrote no failure log: %v\n%s", err, got)
	}
	var pathless []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.Contains(line, " pathless tool=edit ") {
			pathless = append(pathless, line)
		}
	}
	if len(pathless) != 3 {
		t.Fatalf("want one pathless line per pathless edit, got %d:\n%s", len(pathless), raw)
	}
	if !strings.Contains(pathless[0], "keys=[newString,oldString]") || !strings.Contains(pathless[0], "eventReused=false") {
		t.Errorf("first line must name the keys and a fresh event:\n%s", pathless[0])
	}
	if !strings.Contains(pathless[1], "eventReused=true") {
		t.Errorf("a redelivered event object must be reported as reused:\n%s", pathless[1])
	}
	if !strings.Contains(pathless[2], "keys=[]") {
		t.Errorf("an empty input must show no keys:\n%s", pathless[2])
	}
	if strings.Contains(string(raw), "SECRETOLDVALUE") || strings.Contains(string(raw), "SECRETNEWVALUE") {
		t.Fatalf("argument values reached the failure log:\n%s", raw)
	}
}
