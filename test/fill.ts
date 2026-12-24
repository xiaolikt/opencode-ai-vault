/**
 * vault_fill: Browse CLI stdin only, origin and field checks, no secret in
 * results, for both the local store and live Bitwarden.
 *
 * Runs against a throwaway store, with zenity replaced by test/fakebin/zenity
 * and a fake Browse CLI. Run with:
 *
 *   bun test/fill.ts
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = mkdtempSync(join(tmpdir(), "ocvault-fill-"));
const storeDir = join(root, "store");
const dialogDir = join(root, "dialogs");
const bwMockDir = join(root, "bw-mock");
process.env.AI_VAULT_DIR = storeDir;
process.env.FAKE_DIR = dialogDir;
process.env.FAKE_PW = "test passphrase";
process.env.DISPLAY = process.env.DISPLAY || ":98";
process.env.OMP_VAULT_BW_MOCK_DIR = bwMockDir;
process.env.OMP_VAULT_BW_DIR = join(root, "bw-state");
process.env.PATH = `${fileURLToPath(new URL("./fakebin", import.meta.url))}:${process.env.PATH}`;

const { default: plugin } = await import("../src/index.ts");
const { validTarget } = await import("../src/browse.ts");

const tools = new Map<string, any>();
const commands: any[] = [];
const ctx: any = {
	tool: {
		transform: async (cb: any) =>
			cb({
				namespace: () => undefined,
				add: (t: any) => {
					assert.ok(t.options?.namespace === "vault" || t.options?.namespace === "bw");
					tools.set(`${t.options.namespace}.${t.name}`, t);
				},
			}),
		hook: async () => ({ dispose: async () => {} }),
	},
	command: { transform: async (cb: any) => cb({ add: (c: any) => commands.push(c) }) },
	session: { prompt: async () => undefined },
};
const cleanup = await (plugin as any).setup(ctx);
const signal = new AbortController().signal;
const text = (res: any) => String(res?.content?.[0]?.text ?? "");
const call = async (name: string, input: any = {}) => {
	try {
		const res = await tools.get(name).execute(input, { signal, sessionID: "ses_fill" });
		return { ok: true, res };
	} catch (error) {
		return { ok: false, error: error instanceof Error ? error.message : String(error) };
	}
};
const queue = (file: string, lines: string[]) => writeFileSync(join(dialogDir, file), lines.map((l) => `${l}\n`).join(""));
const dialogLog = () => (existsSync(join(dialogDir, "zenity.log")) ? readFileSync(join(dialogDir, "zenity.log"), "utf8") : "");

const target = { tab: 123, ref: "e2", origin: "https://example.org" };
assert.equal(validTarget(target), true);
for (const origin of ["http://example.org", "https://example.org/", "https://user@example.org", "file:///", "null"]) {
	assert.equal(validTarget({ ...target, origin }), false);
}
assert.equal(validTarget({ ...target, ref: "f1a5" }), false);
assert.equal(validTarget({ ...target, origin: "http://127.0.0.1:1234" }), true);

// A throwaway HTTP page and a fake Browse CLI that evaluates the tool's own
// expression synchronously, like `browse execute --file -` does on the relay.
const called = join(root, "browse.called");
const pw = "demo-'\"`$-密码";
process.env.AI_VAULT_BROWSE_BIN = join(root, "browse");
writeFileSync(
	process.env.AI_VAULT_BROWSE_BIN,
	`#!/usr/bin/env node
require('node:fs').writeFileSync(${JSON.stringify(called)}, 'called');
const assert = require('node:assert/strict');
assert.deepEqual(process.argv.slice(2), ['execute', '--tab', '123', '--file', '-']);
assert.equal(process.env.VAULT_SECRET, undefined);
const source = require('node:fs').readFileSync(0, 'utf8');
const mode = process.env.TEST_MODE;
const expected = mode === 'bw' ? 'supersecret-value-123' : ${JSON.stringify(pw)};
const site = 'https://example.org';
const page = { url: () => mode === 'redirect' ? site + '.invalid/' : site + '/login' };
const browse = { eval({ref, expression, arg}) {
	assert.equal(ref, 'e2');
	assert.equal(arg.password, expected);
	if (mode === 'error') { console.error(source); process.exit(1); }
	const win = {};
	class Input {
		type = mode === 'text' ? 'text' : 'password';
		isConnected = true;
		matches() { return false; }
		checkVisibility() { return true; }
		dispatchEvent() {}
	}
	const input = new Input();
	const fn = require('node:vm').runInNewContext('(' + expression + ')', {
		window: win, top: mode === 'frame' ? {} : win, HTMLInputElement: Input, Event,
		location: { origin: mode === 'race' ? 'https://other.example.org' : site }
	});
	const result = fn(input, arg);
	assert.equal(input.value, ['ok','bw'].includes(mode) ? expected : undefined);
	return result;
}};
require('node:vm').runInNewContext('(async () => {' + source + '})()', { page, browse }).then(status => {
	console.log('tab: 123\\n\\n' + status);
	console.log(source);
});
`,
	{ mode: 0o700 },
);

// Set up the local store and two entries: one with a saved URI, one without.
assert.equal((await call("vault.init")).ok, true);
const exportFile = join(root, "export.json");
writeFileSync(
	exportFile,
	JSON.stringify({
		items: [
			{ type: 1, name: "FillLocal", login: { username: "me", password: pw, uris: [{ uri: "https://example.org/login" }] } },
			{ type: 1, name: "Unbound", login: { username: "me", password: pw } },
		],
	}),
);
assert.equal((await call("vault.import", { file: exportFile })).ok, true, "local import");

process.env.TEST_MODE = "ok";
const filled = await call("vault.fill", { name: "FillLocal", ...target });
assert.equal(filled.ok, true, filled.error);
assert.match(text(filled.res), /Password filled/);
assert.equal(JSON.stringify(filled.res).includes(pw), false, "the password is not in the result");
assert.match(dialogLog(), /example\\.org|ai-vault/, "the local unlock and fill are audited or visible to the host");
assert.equal(existsSync(called), true, "the Browse CLI was called");

// A saved URI that does not match the origin is refused before Browse runs.
rmSync(called, { force: true });
const mismatch = await call("vault.fill", { name: "FillLocal", ...target, origin: "https://example.org.invalid" });
assert.equal(mismatch.ok, false);
assert.match(mismatch.error, /saved URI/);
assert.equal(existsSync(called), false, "Browse must not be called on an origin mismatch");

// An entry with no saved URI asks once, every time.
queue("questions", ["n"]);
const unboundDenied = await call("vault.fill", { name: "Unbound", ...target });
assert.equal(unboundDenied.ok, false);
assert.match(unboundDenied.error, /not approved/);
assert.equal(existsSync(called), false);
queue("questions", ["y"]);
const unboundAllowed = await call("vault.fill", { name: "Unbound", ...target });
assert.equal(unboundAllowed.ok, true, unboundAllowed.error);
assert.equal(existsSync(called), true);

// Browse's own checks: redirect, iframe, non-password input, and error output
// that might echo the source/password are all reduced to a fixed message.
for (const [mode, message] of Object.entries({
	redirect: /origin mismatch/,
	race: /origin mismatch/,
	frame: /iframe/,
	text: /editable password field/,
	error: /Browse failed/,
})) {
	process.env.TEST_MODE = mode;
	const r = await call("vault.fill", { name: "FillLocal", ...target });
	assert.equal(r.ok, false, mode);
	assert.match(r.error, message, mode);
	assert.doesNotMatch(r.error, /demo-|browse\.eval/, mode);
}

// Live Bitwarden: master password, item approval, then the origin prompt
// because the mock's `get item` returns no saved URIs.
queue("passwords", ["testmaster"]);
queue("questions", ["y", "y"]);
process.env.TEST_MODE = "bw";
const bwFill = await call("vault.fill", { name: "TestService", source: "bitwarden", ...target });
assert.equal(bwFill.ok, true, bwFill.error);
assert.equal(JSON.stringify(bwFill.res).includes("supersecret-value-123"), false);
assert.equal(existsSync(called), true);

await cleanup();
rmSync(root, { recursive: true, force: true });
console.log("vault_fill browse smoke test passed");
