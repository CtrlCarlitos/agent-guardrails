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
// whether an earlier call carried the same event or input object. Never a
// value. And diagnostics must never break mediation: the engine is reached
// for every call, whatever the input does when read. An input that cannot
// be serialized fails closed at the envelope, as it always has; the line is
// written first.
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
  catch (e) { return "threw: " + e.message; }
}
// A read with its path: nothing to report.
console.log("READ=" + await fire({ tool: "read", input: { path: "/repo/a.txt" }, sessionID: "ses_1", id: "call_1" }));
// An edit whose input has no path: the engine denies it, and the plugin
// records what it saw.
const ev = { tool: "edit", input: { oldString: "SECRETOLDVALUE", newString: "SECRETNEWVALUE" }, sessionID: "ses_1", id: "call_2" };
console.log("EDIT=" + await fire(ev));
// The same event object, and the same input object, delivered again.
ev.id = "call_3";
console.log("EDIT_AGAIN=" + await fire(ev));
// A new event object carrying the input object an earlier call carried.
console.log("SAME_INPUT=" + await fire({ tool: "edit", input: ev.input, sessionID: "ses_1", id: "call_4" }));
// An edit whose input is empty.
console.log("EDIT_EMPTY=" + await fire({ tool: "edit", input: {}, sessionID: "ses_1", id: "call_5" }));
// A lazily populated input whose path throws when read, as a host that has
// not filled it in yet might behave: the plugin must still reach the engine.
const lazy = new Proxy({ oldString: "x", newString: "y" }, { get(target, key) { if (key === "path") throw new Error("lazy path"); return target[key]; } });
console.log("EDIT_LAZY=" + await fire({ tool: "edit", input: lazy, sessionID: "ses_1", id: "call_6" }));
// An edit that arrives with its path on an event object, then the same
// object again with the path gone: the reuse the issue describes.
const reused = { tool: "edit", input: { oldString: "a", newString: "b", path: "/repo/a.txt" }, sessionID: "ses_1", id: "call_7" };
console.log("EDIT_PATHED=" + await fire(reused));
delete reused.input.path;
reused.id = "call_8";
console.log("EDIT_REUSED=" + await fire(reused));
// A revoked proxy as the input: nothing on it can be read, not even its
// shape. The plugin records that, and the call still fails closed.
const revocable = Proxy.revocable({ oldString: "x", newString: "y" }, {});
revocable.revoke();
console.log("EDIT_REVOKED=" + await fire({ tool: "edit", input: revocable.proxy, sessionID: "ses_1", id: "call_9" }));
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
	// Every call ends in the engine's own denial. A throw from anywhere else
	// in the plugin would show up here as a different message.
	for _, label := range []string{"READ", "EDIT", "EDIT_AGAIN", "SAME_INPUT", "EDIT_EMPTY", "EDIT_LAZY", "EDIT_PATHED", "EDIT_REUSED"} {
		if !strings.Contains(got, label+"=threw: guardrail:") {
			t.Errorf("%s did not end in the engine's denial:\n%s", label, got)
		}
	}
	// The revoked input cannot be serialized for the engine. It must still
	// fail closed, never allow.
	if !strings.Contains(got, "EDIT_REVOKED=threw: ") {
		t.Errorf("an input that cannot be read must still fail closed:\n%s", got)
	}
	envelopes := readCapture(t, capture)
	if len(envelopes) != 8 {
		t.Fatalf("the engine must be reached for all 8 calls; captured %d:\n%s", len(envelopes), got)
	}
	for _, id := range []string{"call_2", "call_3", "call_4", "call_5", "call_6", "call_8"} {
		if envelope := findEnvelope(t, envelopes, id); envelope["paths"] != nil {
			t.Errorf("%s reached the engine with paths %#v; the calls above carry none", id, envelope["paths"])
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
	if len(pathless) != 7 {
		t.Fatalf("want one pathless line per pathless edit (calls 2 to 9, minus the pathed 7), got %d:\n%s", len(pathless), raw)
	}
	for _, tc := range []struct {
		name, line, want string
	}{
		{"first", pathless[0], "keys=[newString,oldString] path=undefined eventReused=false inputReused=false"},
		{"same event and input again", pathless[1], "eventReused=true inputReused=true"},
		{"new event, same input", pathless[2], "eventReused=false inputReused=true"},
		{"empty input", pathless[3], "keys=[] path=undefined"},
		{"lazy input", pathless[4], "keys=[newString,oldString] path=<unreadable>"},
		{"pathed, then pathless on the same object", pathless[5], "eventReused=true inputReused=true"},
		// Written by the diagnostic, so the diagnostic finished. Not even
		// the shape could be read; "object" is what a revoked proxy still is.
		{"revoked input", pathless[6], "args=object keys=[<unreadable>] path=<unreadable>"},
	} {
		if !strings.Contains(tc.line, tc.want) {
			t.Errorf("%s: line lacks %q:\n%s", tc.name, tc.want, tc.line)
		}
	}
	if strings.Contains(string(raw), "SECRETOLDVALUE") || strings.Contains(string(raw), "SECRETNEWVALUE") {
		t.Fatalf("argument values reached the failure log:\n%s", raw)
	}
}
