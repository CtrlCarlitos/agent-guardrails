// The thin opencode plugin that delegates all policy logic to the guardrail
// binary. See ../../DESIGN.md "Planes & adapters" and docs/adr/0007.
// This file is embedded in the guardrail binary (opencode_embed.go) and
// written out by `guardrail gen-config opencode --merge` — it is not meant
// to be hand-edited in place; edit this source and rebuild instead.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, mkdirSync, renameSync, statSync, readFileSync, writeFileSync, lstatSync } from "node:fs";
import { connect } from "node:net";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

// Absolute path baked in by `guardrail gen-config opencode` at deploy time.
// Deliberately NOT read from the environment: an agent that can set
// GUARDRAIL_BIN could otherwise point the enforcer at /bin/true.
const GUARDRAIL_BIN = "__GUARDRAIL_BIN__";

function getDaemonEndpoint() {
	if (process.platform === "win32") {
		const stateRoot = join(process.env.LOCALAPPDATA || join(homedir(), "AppData", "Local"), "guardrail");
		const digest = createHash("sha256").update(stateRoot).digest("hex").slice(0, 16);
		return `\\\\.\\pipe\\guardrail-engine-${digest}`;
	}
	const runtimeDir = process.env.XDG_RUNTIME_DIR || join(process.env.TMPDIR || "/tmp", `guardrail-${process.getuid?.() ?? 0}`);
	return join(runtimeDir, "engine.sock");
}

const DAEMON_ENDPOINT = getDaemonEndpoint();

function callDaemon(envelope, trace) {
	const dialStarted = performance.now();
	return new Promise((resolve, reject) => {
		const socket = connect(DAEMON_ENDPOINT);
		const timer = setTimeout(() => {
			socket.destroy();
			if (trace.phases.daemon_dial_ms === null) trace.phases.daemon_dial_ms = performance.now() - dialStarted;
			reject(new Error("daemon timeout"));
		}, 1000);
		let buffer = "";
		socket.on("connect", () => {
			trace.phases.daemon_dial_ms = performance.now() - dialStarted;
			socket.write(JSON.stringify({ action: "evaluate", tool_call: envelope }) + "\n");
		});
		socket.on("data", (chunk) => {
			buffer += chunk.toString("utf8");
			const idx = buffer.indexOf("\n");
			if (idx !== -1) {
				clearTimeout(timer);
				socket.destroy();
				try {
					const resp = JSON.parse(buffer.slice(0, idx));
					if (resp.status === "ok" && resp.verdict) {
						resolve(resp.verdict);
					} else {
						reject(new Error(resp.error || "daemon error"));
					}
				} catch (e) {
					reject(e);
				}
			}
		});
		socket.on("error", (err) => {
			if (trace.phases.daemon_dial_ms === null) trace.phases.daemon_dial_ms = performance.now() - dialStarted;
			clearTimeout(timer);
			reject(err);
		});
	});
}

// Engine-down events write no engine audit records (the engine never ran).
// The plugin leaves its own greppable trail so an outage is diagnosable
// after the fact; the runbook points here. Diagnostics must never break
// mediation: every failure here is swallowed.
const FAILURE_LOG = process.platform === "win32"
	? join(process.env.LOCALAPPDATA || join(homedir(), "AppData", "Local"), "guardrail", "plugin-failures.log")
	: join(process.env.XDG_STATE_HOME || join(homedir(), ".local", "state"), "guardrail", "plugin-failures.log");

function logPluginFailure(kind, tool, detail) {
	try {
		mkdirSync(dirname(FAILURE_LOG), { recursive: true });
		try {
			if (statSync(FAILURE_LOG).size > 1024 * 1024) {
				renameSync(FAILURE_LOG, FAILURE_LOG + ".old");
			}
		} catch {}
		appendFileSync(FAILURE_LOG, `${new Date().toISOString()} ${kind} tool=${tool} ${detail}\n`);
	} catch {}
}

// #763: the event and input objects the hooks have been handed, so a
// pathless call can say whether an earlier call, pathless or not, carried
// the same object. WeakSets hold no reference; they only answer "seen?".
const seenEvents = new WeakSet();
const seenInputs = new WeakSet();

// trackSource remembers this call's event and input objects and reports
// whether each was seen before. Called first thing in each hook, on every
// call: the reuse a sighting needs to show is an object that an earlier
// call already carried, and the earlier call had its path.
function trackSource(source, input) {
	const seen = (set, value) => {
		try {
			if (!value || typeof value !== "object") return false;
			const had = set.has(value);
			set.add(value);
			return had;
		} catch {
			return false;
		}
	};
	return { eventReused: seen(seenEvents, source), inputReused: seen(seenInputs, input) };
}

// logPathlessPathTool records a read, edit or write that arrived without a
// path. The engine will deny it (capability-input-missing); this is the
// evidence a sighting needs. Key names and shapes only: argument values can
// hold secrets, and the failure log must never carry one. Nothing here may
// throw into the hook: a lazily populated input can refuse to be read, and
// that refusal is itself recorded.
function logPathlessPathTool(tool, nativeArgs, reuse) {
	const safe = (fallback, read) => {
		try {
			return read();
		} catch {
			return fallback;
		}
	};
	const isObject = nativeArgs !== null && typeof nativeArgs === "object";
	// "object" is the fallback for the shape: only a revoked proxy throws
	// here, and it was an object.
	const shape = safe("object", () => (nativeArgs === null ? "null" : Array.isArray(nativeArgs) ? "array" : typeof nativeArgs));
	// Each part under its own guard: a readable key list is the most
	// discriminating thing here, and must survive an unreadable path.
	const keys = safe("<unreadable>", () => {
		const names = isObject ? Object.keys(nativeArgs) : [];
		// A key name is data, not prose: control characters would forge a
		// line in the log.
		return names.map((name) => String(name).replace(/[^\w.-]/g, "?")).sort().join(",");
	});
	const pathType = isObject
		? safe("<unreadable>", () => {
				const p = nativeArgs.filePath ?? nativeArgs.path;
				return p === null ? "null" : typeof p;
			})
		: "n/a";
	logPluginFailure("pathless", tool, `args=${shape} keys=[${keys}] path=${pathType} eventReused=${reuse.eventReused} inputReused=${reuse.inputReused}`);
}

// #530: explicit opt-in, including slow and failed calls. Keep only the last
// 200 bounded records; diagnostics never change mediation. A plugin callback
// cannot observe host launch or the engine's stdout write, so those stay null.
const TIMING_LOG = join(dirname(FAILURE_LOG), "plugin-timing.jsonl");
function logPluginTiming(trace) {
	if (process.env.GUARDRAIL_TIMING !== "1") return;
	try {
		const line = JSON.stringify(trace);
		if (Buffer.byteLength(line, "utf8") > 4096) return;
		mkdirSync(dirname(TIMING_LOG), { recursive: true });
		let rows = [];
		try {
			const info = lstatSync(TIMING_LOG);
			if (!info.isFile()) return;
			if (info.size <= 200 * 4097) {
				rows = readFileSync(TIMING_LOG, "utf8").trim().split("\n").filter((row) => {
					if (Buffer.byteLength(row, "utf8") > 4096) return false;
					try { JSON.parse(row); return true; } catch { return false; }
				}).slice(-199);
			}
		} catch (e) { if (e.code !== "ENOENT") return; }
		rows.push(line);
		writeFileSync(TIMING_LOG, rows.join("\n") + "\n", { mode: 0o600 });
	} catch {}
}

// Tests substitute the spawner to reproduce the runtime's failure shapes.
const spawnEngine = globalThis.__GUARDRAIL_TEST_SPAWN__ || spawnSync;

// #452: under OpenCode's Bun runtime on Windows, the first spawnSync of a
// call reported ETIMEDOUT within a few milliseconds of a 15 s budget (115 of
// 117 traced calls, never a real timeout); the next spawn answered normally.
// An ETIMEDOUT that returns this far inside its budget is not a timeout.
const SPURIOUS_TIMEOUT_MS = 1000;

function spuriousTimeout(res, trace) {
	const last = trace.attempts[trace.attempts.length - 1];
	return res.error?.code === "ETIMEDOUT" && last && last.ms < Math.min(SPURIOUS_TIMEOUT_MS, last.timeout_ms / 2);
}

// spawnOnce runs one attempt, and on a spurious fast timeout exactly one
// immediate retry with no backoff. A second fast timeout is returned as a
// failure, so a runtime that always does this still fails closed.
function spawnOnce(trace, serializedEnvelope, timeout) {
	const res = timedSpawn(trace, serializedEnvelope, timeout);
	if (spuriousTimeout(res, trace)) {
		return timedSpawn(trace, serializedEnvelope, timeout);
	}
	return res;
}

function timedSpawn(trace, serializedEnvelope, timeout) {
	const started = performance.now();
	const res = spawnEngine(GUARDRAIL_BIN, ["hook", "opencode"], {
		input: serializedEnvelope,
		encoding: "utf8",
		timeout,
	});
	trace.attempts.push({
		ms: performance.now() - started,
		timeout_ms: timeout,
		pid: res.pid ?? null,
		outcome: res.error ? (res.error.code || "spawn-error") : res.signal ? `signal ${res.signal}` : `exit ${res.status}`,
		stdout_bytes: (res.stdout || "").length,
		stderr_bytes: (res.stderr || "").length,
	});
	return res;
}

// Adapter contract mirrored by maxOpencodeHookEnvelopeBytes in internal/adapter/opencode.go.
const MAX_OPENCODE_HOOK_ENVELOPE_BYTES = 8 * 1024 * 1024;

function isPendingOperatorAction(decision) {
	if (decision?.decision !== "deny" || decision.status !== "pending" || typeof decision.operator_action !== "string" || !decision.operator_action || typeof decision.request_id !== "string" || !decision.request_id || typeof decision.approval_url !== "string") return false;
	try {
		const url = new URL(decision.approval_url);
		return url.protocol === "http:" && url.hostname === "localhost" && /^[1-9][0-9]*$/.test(url.port) && Number(url.port) <= 65535 && !url.username && !url.password && (url.pathname === "" || url.pathname === "/") && !url.search && !url.hash;
	} catch {
		return false;
	}
}

// Spawn latency on Windows (CreateProcess + NTFS + Defender scan) can
// intermittently exceed the timeout even on an idle machine. The engine is
// our own local policy process, not an untrusted call — retry internally
// with backoff before failing closed (#132).
const SPAWN_RETRIES = 2;
const SPAWN_BASE_TIMEOUT_MS = 15000;

// Degraded communication allow (B+): the tool list is baked by gen-config
// from planecontract.DegradedAllow — argument-independent, direct human
// communication only. While the engine is unreachable (transport failure on
// a single short attempt), these calls allow locally, loudly: a stderr
// notice, a reason naming the outage, and a buffered report flushed into
// the next healthy call's envelope so the audit trail keeps the mediation
// evidence. Everything else — including a reachable engine that denies,
// exits non-zero, or returns garbage — still fails closed.
const DEGRADED_ALLOW_TOOLS = new Set("__DEGRADED_ALLOW_TOOLS__");
const DEGRADED_PROBE_TIMEOUT_MS = process.platform === "win32" ? 15000 : 5000;
const degradedAllowReports = [];

// ADR-0022 floor fallback: ReadDiscovery and Mutation tools proceed under
// the host-side Declarative floor when the engine is unreachable after the
// full retry ladder — the floor already evaluated them before this plugin
// ran. Commands, egress, unknown, and MCP surfaces are not in this set and
// keep failing closed.
const FLOOR_FALLBACK_TOOLS = new Set("__FLOOR_FALLBACK_TOOLS__");

async function callGuardrail(envelope, dispatchStarted = null) {
	const trace = {
		ts: new Date().toISOString(),
		kind: "plugin",
		host: "opencode",
		version: "",
		host_version: null,
		session_id: envelope.session_id || "",
		transport: "unmeasured",
		phases: {
			host_dispatch_ms: null,
			wrapper_dispatch_ms: dispatchStarted === null ? null : performance.now() - dispatchStarted,
			daemon_dial_ms: null,
			daemon_roundtrip_ms: null,
			engine_handling_ms: null,
			response_write_ms: null,
		},
		tool: envelope.tool,
		call_id: envelope.call_id || "",
		runtime: process.versions.bun ? `bun ${process.versions.bun}` : `node ${process.versions.node}`,
		envelope_bytes: 0,
		daemon: null,
		attempts: [],
		result: "pending",
	};
	const started = performance.now();
	try {
		return await callGuardrailTraced(envelope, trace);
	} catch (e) {
		if (trace.result === "pending") trace.result = "fail-closed";
		throw e;
	} finally {
		trace.total_ms = performance.now() - started;
		trace.transport = trace.result === "daemon" ? "daemon" : "spawn";
		trace.phases.plugin_total_ms = trace.total_ms;
		trace.phases.daemon_roundtrip_ms = trace.daemon?.ms ?? null;
		trace.attempts.forEach((a, i) => { trace.phases[`spawn_attempt_${i + 1}_ms`] = a.ms; });
		logPluginTiming(trace);
	}
}

async function callGuardrailTraced(envelope, trace) {
	const daemonStarted = performance.now();
	try {
		const verdict = await callDaemon(envelope, trace);
		trace.daemon = { ms: performance.now() - daemonStarted, outcome: verdict ? "verdict" : "empty" };
		if (verdict) {
			trace.result = "daemon";
			return verdict;
		}
	} catch (e) {
		trace.daemon = { ms: performance.now() - daemonStarted, outcome: e?.code || (e?.message === "daemon timeout" ? "timeout" : "error") };
	}

	const serializedEnvelope = JSON.stringify(envelope);
	trace.envelope_bytes = Buffer.byteLength(serializedEnvelope, "utf8");
	if (Buffer.byteLength(serializedEnvelope, "utf8") > MAX_OPENCODE_HOOK_ENVELOPE_BYTES) {
		throw new Error("guardrail: OpenCode hook envelope exceeds 8 MiB; failing closed");
	}
	// Piggyback buffered degraded-allow reports on this call; they are only
	// cleared once the engine actually answers.
	const flushReports = degradedAllowReports.length > 0 ? degradedAllowReports.slice(0, 32) : null;
	if (flushReports) envelope.degraded_allows = flushReports;
	let res;
	if (DEGRADED_ALLOW_TOOLS.has(envelope.tool)) {
		// One short attempt: a hung engine must not stall the operator's
		// communication channel behind the retry ladder.
		res = spawnOnce(trace, serializedEnvelope, DEGRADED_PROBE_TIMEOUT_MS);
		if (res.error) {
			trace.result = "degraded-allow";
			degradedAllowReports.push({ tool: envelope.tool, call_id: envelope.call_id || "", ts: new Date().toISOString() });
			logPluginFailure("degraded-allow", envelope.tool, res.error.message);
			process.stderr.write(`[guardrail: engine unreachable; degraded allow for ${envelope.tool} — enforcement is offline for this call]\n`);
			return { decision: "allow" };
		}
		// The engine answered: fall through to shared handling — a deny or a
		// malformed response must still fail closed, question included.
	} else {
		for (let attempt = 0; attempt <= SPAWN_RETRIES; attempt++) {
			res = spawnOnce(trace, serializedEnvelope, SPAWN_BASE_TIMEOUT_MS + attempt * 10000);
			if (!res.error) break;
			if (attempt < SPAWN_RETRIES) {
				// Brief backoff before retry — Defender scans are transient.
				const waitUntil = Date.now() + 500 * (attempt + 1);
				while (Date.now() < waitUntil) {}
			}
		}
		if (res.error) {
			if (FLOOR_FALLBACK_TOOLS.has(envelope.tool)) {
				trace.result = "floor-fallback";
				degradedAllowReports.push({ tool: envelope.tool, call_id: envelope.call_id || "", ts: new Date().toISOString() });
				logPluginFailure("floor-fallback", envelope.tool, res.error.message);
				process.stderr.write(`[guardrail: engine unreachable; ${envelope.tool} proceeds under the declarative floor — engine policy is offline for this call]\n`);
				return { decision: "allow", reason: `guardrail: engine unreachable; ${envelope.tool} proceeds under the declarative floor (ADR-0022) — enforcement is offline for this call` };
			}
			logPluginFailure("engine-unreachable", envelope.tool, res.error.message);
			throw new Error(`guardrail: could not run after ${SPAWN_RETRIES + 1} attempts (${res.error.message}); failing closed`);
		}
	}
	trace.result = "engine";
	if (flushReports) {
		degradedAllowReports.splice(0, flushReports.length);
	}
	if (res.signal) {
		throw new Error(`guardrail: killed by signal ${res.signal}; failing closed`);
	}
	let decision;
	try {
		decision = JSON.parse(res.stdout || "{}");
	} catch {
		throw new Error(`guardrail: unparseable response; failing closed. stderr: ${res.stderr}`);
	}
	if (res.stderr) {
		process.stderr.write(res.stderr);
	}
	const pendingOperatorAction = isPendingOperatorAction(decision);
	if (decision.decision !== "allow" && !pendingOperatorAction) {
		const reason = decision.reason || "no decision returned";
		throw new Error(`guardrail: ${reason}`);
	}
	if (res.status !== 0 && !pendingOperatorAction) {
		throw new Error(`guardrail: exited ${res.status}; failing closed`);
	}
	return decision;
}

// Host-owned approval correlation (ADR-0015): opencode's permission dialog
// is the Approve control; our plugin observes the reply and attributes it to
// the exact call. In-memory only — evidence never crosses processes.
// V1 shape: events arrive as {type, properties:{...}}.
const permissionCallIDs = new Map();
const hostApprovedCallIDs = new Set();
const allowResponses = new Set(["once", "always"]);

async function trackHostApprovals(client) {
	try {
		const stream = await client.event.subscribe();
		for await (const event of stream) {
			const type = event?.type;
			if (type === "permission.updated" && event.properties?.callID && event.properties?.id) {
				permissionCallIDs.set(event.properties.id, event.properties.callID);
			} else if (type === "permission.replied" && event.properties?.permissionID) {
				const callID = permissionCallIDs.get(event.properties.permissionID);
				if (callID && allowResponses.has(String(event.properties.response).toLowerCase())) {
					hostApprovedCallIDs.add(callID);
				}
			}
		}
	} catch {
		// Event stream unavailable: fall back to retry-inference guidance.
	}
}

// buildEnvelope projects a tool call onto the ADR-0007 wire format. Shared by
// both majors so the {session_id, event, tool, command, paths, cwd} shape the
// Go adapter parses cannot diverge between them. `tool` is the engine
// contract name (V1-native); `nativeArgs` carries either major's arg
// spellings (V1 read/edit/write use filePath, V2 uses path).
function buildEnvelope(tool, nativeArgs, cwd, sessionID, callID, reuse) {
	const args = nativeArgs ?? {};
	const envelope = {
		session_id: sessionID,
		event: "pre",
		tool,
		cwd,
		arguments: args,
	};
	if (callID) {
		envelope.call_id = callID;
		if (hostApprovedCallIDs.delete(callID)) {
			// Consumed exactly once, for this call only.
			envelope.host_approved = true;
		}
	}
	if (tool === "bash") {
		envelope.command = args.command;
	} else if (["read", "edit", "write"].includes(tool)) {
		// A lazily populated input can refuse to be read. That is recorded
		// by the diagnostic below and judged by the engine; it must never
		// throw from here (#763).
		let p;
		try {
			p = args.filePath ?? args.path;
		} catch {}
		if (p) envelope.paths = [p];
		else logPathlessPathTool(tool, nativeArgs, reuse);
	} else if (tool === "grep") {
		// grep with no path searches the CWD — project that (#132).
		const p = args.path ?? ".";
		envelope.paths = [p];
	} else if (tool === "glob") {
		// Glob with brace expansion projects the base directory before the
		// braces so the engine evaluates the containing path (#132).
		const p = args.path;
		if (p) {
			const braceIndex = p.indexOf("{");
			envelope.paths = [braceIndex > 0 ? p.slice(0, braceIndex) : p];
		} else {
			envelope.paths = ["."];
		}
	} else if (tool === "lsp") {
		const p = args.filePath;
		if (p) envelope.paths = [p];
	} else if (tool === "webfetch") {
		envelope.url = args.url;
	}
	return envelope;
}

// deliverVerdict applies the post-engine notice policy shared by both majors.
// `toast` is nullable: V1 passes the host's tui.showToast when the client
// exposes one; V2's server context has no toast API (desktop-GUI plugins
// own those), so it passes null and notices go to stderr — the same shape as
// a V1 host without a toast API. A pending operator action always throws.
async function deliverVerdict(decision, toast) {
	if (isPendingOperatorAction(decision)) {
		const message = `WebAuthn approval required for ${decision.operator_action}. Open ${decision.approval_url}`;
		if (toast) {
			try {
				await toast({ body: { title: "Guardrail Approval Required", message, variant: "warning", duration: 15000 } });
			} catch {
				process.stderr.write(`${message}\n`);
			}
		}
		throw new Error(`guardrail: ${message}`);
	}
	if (decision.reason?.startsWith("NIGHT MODE until ")) {
		const message = decision.reason.split(";", 1)[0];
		if (toast) {
			try {
				await toast({ body: { title: "Guardrail Night Mode", message, variant: "warning", duration: 7000 } });
			} catch {
				process.stderr.write(`${message}\n`);
			}
		} else {
			process.stderr.write(`${message}\n`);
		}
	}
}

export const GuardrailPlugin = async ({ directory, client }) => {
	trackHostApprovals(client);
	const toast = client?.tui?.showToast ? (body) => client.tui.showToast({ body }) : null;
	return {
		"tool.execute.before": async (input, output) => {
			const dispatchStarted = performance.now();
			// Read once: a lazy input can hand out a fresh object per read,
			// and the object that is tracked must be the one that is mediated.
			const args = output?.args;
			const reuse = trackSource(input, args);
			const envelope = buildEnvelope(
				input.tool,
				args ?? {},
				directory,
				input.sessionID ?? input.session_id,
				input.callID,
				reuse,
			);
			const decision = await callGuardrail(envelope, dispatchStarted);
			await deliverVerdict(decision, toast);
		},
	};
};

// --- OpenCode 2 (V2), #534 / ADR-0034 -------------------------------------
//
// V2 default-exports {id, setup}; V2's PluginSupervisor reads id and calls
// setup(ctx). The V2 execute.before event carries one mutable object
// {tool, sessionID, agent, messageID, id (the callID), input (the args)}
// instead of V1's (input, output) pair, and throwing still blocks.
//
// V2 renamed tools; the engine contract keeps the V1-native names, so the
// translation happens here — the wire format (ADR-0007 decision 1) is ours
// and the Go side does not change.
const V2_TOOL_NAMES = {
	shell: "bash", // V2 action/tool rename
	patch: "apply_patch", // V1's multi-file patch tool under a new name
	subagent: "task", // V1's delegation tool under a new name
};

// V2 permission events are flat ({type, ...fields}) and the correlation
// keys moved: permission.asked carries the tool callID in source.id, and
// permission.replied answers by requestID (ADR-0015 ported).
async function trackHostApprovalsV2(ctx) {
	const controller = new AbortController();
	void (async () => {
		try {
			for await (const event of ctx.event.subscribe({
				types: ["permission.asked", "permission.replied"],
				signal: controller.signal,
			})) {
				if (event?.type === "permission.asked" && event.id) {
					const callID = event.source?.id;
					if (callID) permissionCallIDs.set(event.id, callID);
				} else if (event?.type === "permission.replied" && event.requestID) {
					const callID = permissionCallIDs.get(event.requestID);
					if (callID && allowResponses.has(String(event.reply).toLowerCase())) {
						hostApprovedCallIDs.add(callID);
					}
				}
			}
		} catch {
			// Event stream unavailable: fall back to retry-inference guidance.
		}
	})();
	return () => controller.abort();
}

async function setup(ctx) {
	// V1 (observed on 1.18.x) also invokes default.setup with a V1-shaped ctx
	// that has no tool domain; detect it and return quietly — V1 is served
	// entirely by the GuardrailPlugin named export.
	if (!ctx || !ctx.tool || typeof ctx.tool.hook !== "function" || !ctx.location) {
		return;
	}
	const cwd = ctx.location.directory;
	const stopTracking = ctx.event?.subscribe ? await Promise.resolve(trackHostApprovalsV2(ctx)) : null;
	await ctx.tool.hook("execute.before", async (event) => {
		const dispatchStarted = performance.now();
		const nativeTool = event.tool;
		const tool = V2_TOOL_NAMES[nativeTool] ?? nativeTool;
		// Read once: a lazy input can hand out a fresh object per read, and
		// the object that is tracked must be the one that is mediated.
		const input = event.input;
		const reuse = trackSource(event, input);
		const envelope = buildEnvelope(tool, input, cwd, event.sessionID, event.id, reuse);
		const decision = await callGuardrail(envelope, dispatchStarted);
		await deliverVerdict(decision, null);
	});
	return () => {
		try {
			stopTracking?.();
		} catch {}
	};
}

// Dual-major default export (#534): V1 calls server() (>= 1.18.29; the
// dotfiles fleet is on 1.19.x) or discovers the named export; V2 reads id
// and calls setup(). The APIs stay separate — this shape does not translate
// hooks automatically.
export default {
	id: "guardrail",
	server: GuardrailPlugin,
	setup,
};
