/**
 * End-to-end smoke test against a throwaway store, with zenity replaced by
 * test/fakebin/zenity so no real window opens.
 *
 *   AI_VAULT_DIR=/tmp/avtest PATH=$PWD/test/fakebin:$PATH DISPLAY=:98 \
 *   FAKE_PW='test passphrase' bun test/flow.ts
 */
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import assert from "node:assert/strict";
import { tmpdir } from "node:os";
import { join } from "node:path";
import plugin from "../src/index.ts";

const tools = new Map<string, any>();
let namespace = "";
const commands: any[] = [];
const ctx: any = {
	tool: {
		transform: async (cb: any) =>
			cb({
				namespace: (ns: any) => {
					namespace = ns.name;
				},
				add: (t: any) => {
					assert.ok(t.options?.namespace === namespace, `${t.name} is added to the namespace being built`);
					tools.set(`${namespace}.${t.name}`, t);
				},
			}),
	},
	command: { transform: async (cb: any) => cb({ add: (c: any) => commands.push(c) }) },
	session: { prompt: async (input: any) => console.log("PROMPT>", input.text) },
};

const cleanup = await (plugin as any).setup(ctx);
const VAULT_TOOLS = ["status", "list", "get", "add", "import", "init", "lock", "audit", "settings"];
const BW_TOOLS = ["list", "run", "create", "save", "edit", "delete"];
assert.deepEqual([...tools.keys()], [...VAULT_TOOLS.map((t) => `vault.${t}`), ...BW_TOOLS.map((t) => `bw.${t}`)]);
assert.deepEqual(commands.map((c) => c.name), ["bw", "vault"]);
console.log("plugin:", (plugin as any).id, "tools:", [...tools.keys()].join(","), "commands:", commands.map((c) => c.name).join(","));
// Where the fake zenity and the mock bw keep their state for this run.
const dialogDir = mkdtempSync(join(tmpdir(), "ocvault-dialogs-"));
process.env.FAKE_DIR = dialogDir;
process.env.OMP_VAULT_BW_MOCK_DIR = mkdtempSync(join(tmpdir(), "ocvault-bw-"));
const text = (res: any) => String(res?.content?.[0]?.text ?? "");
const signal = new AbortController().signal;
const call = async (name: string, input: any = {}) => {
	try {
		const res = await tools.get(name.includes(".") ? name : `vault.${name}`).execute(input, { signal, sessionID: "ses_test" });
		console.log(`[${name}] OK ->`, res.content[0].text.replace(/\n/g, " ").slice(0, 300));
		return res;
	} catch (error: any) {
		console.log(`[${name}] ERR ->`, error?.message);
	}
};

await call("status");
await call("init");
await call("list");
await call("add", { name: "demo", type: "login", username: "me", notes: "smoke test" });
await call("get", { name: "demo", reason: "smoke test" });
await call("audit", { limit: 5 });
await call("settings");
await call("settings", { key: "vault.confirm", value: "true" });
const oneSetting = await call("settings", { key: "vault.confirm" });
assert.equal(JSON.parse(oneSetting.content[0].text).value, "true");
await call("get", { name: "demo", reason: "confirm on" });
await call("settings", { key: "vault.confirm", value: "false" });
const disabled = await call("settings", { key: "vault.confirm" });
assert.equal(JSON.parse(disabled.content[0].text).value, "false");
await call("get", { name: "demo", reason: "confirm off" });

const exportFile = join(tmpdir(), "bitwarden-export.json");
writeFileSync(exportFile, JSON.stringify({ items: [
	{ type: 1, name: "imported-login", login: { username: "bw", password: "from-bitwarden", uris: [{ uri: "https://example.com" }] } },
] }));
await call("import", { file: exportFile });
await call("get", { name: "imported-login", reason: "confirm on" });
process.env.FAKE_DENY = "1";
await call("get", { name: "demo", reason: "deny probe" });
delete process.env.FAKE_DENY;
await call("lock");
await call("list");
await call("lock");
await commands[1].execute({ sessionID: "ses_test", prompt: { text: "settings vault.confirm" }, delivery: "queue" });
await commands[1].execute({ sessionID: "ses_test", prompt: { text: "help" }, delivery: "queue" });

// ---- Bitwarden, on the shared core, through the mock `bw` ----
// The local vault is locked again (above); Bitwarden unlocks on its own.
const bwDir = process.env.OMP_VAULT_BW_MOCK_DIR!;
const bwLog = () => (existsSync(join(bwDir, "bw.log")) ? readFileSync(join(bwDir, "bw.log"), "utf8") : "");
const bwCreates = () =>
	(existsSync(join(bwDir, "bw-created.jsonl"))
		? readFileSync(join(bwDir, "bw-created.jsonl"), "utf8").trim().split("\n").filter(Boolean)
		: []
	).map((line) => {
		// The mock records the command and the base64 item JSON it was given on stdin.
		const { args, b64 } = JSON.parse(line);
		return { args, item: JSON.parse(Buffer.from(b64, "base64").toString("utf8")) };
	});
const bwDeletes = () => bwLog().split("\n").filter((l) => l.startsWith("delete item "));
const queue = (file: string, lines: string[]) => writeFileSync(join(dialogDir, file), lines.map((l) => `${l}\n`).join(""));
const dialogs = () => (existsSync(join(dialogDir, "zenity.log")) ? readFileSync(join(dialogDir, "zenity.log"), "utf8") : "");

// list: unlocks Bitwarden (one master-password window), then lists metadata only.
queue("passwords", ["testmaster"]);
const listed = await call("bw.list", { search: "Test" });
assert.equal(listed.details.count, 1, text(listed));
assert.match(text(listed), /TestService \| user: alice/);
assert.doesNotMatch(text(listed), /supersecret-value-123/, "a listing carries no secret");

// run: a window naming the item, then the command's output, with the secret scrubbed.
queue("questions", ["y"]);
const ran = await call("bw.run", { item: "TestService", command: 'printf %s "$VAULT_SECRET"' });
assert.equal(ran.details.exit, 0, text(ran));
assert.equal(text(ran).includes("supersecret-value-123"), false, "the secret was scrubbed from the output");
const runWindow = dialogs().split("\n").find((line) => line.startsWith("--question") && line.includes("run a command")) ?? "";
// (a newline inside the window's text is written as ⏎, so a window is one line)
assert.match(runWindow, /TestService \(user: alice\)/);
assert.match(runWindow, /Field:  password/);
assert.match(runWindow, /\$VAULT_SECRET/);

// bitwarden.confirm off: bw.run is a direct use of a secret, so its Allow window follows that
// setting, as bw_run's does in pi. Turning it off needs the local vault's master password, in a window.
queue("passwords", ["test passphrase"]);
const confirmOff = await call("settings", { key: "bitwarden.confirm", value: "false" });
assert.equal(JSON.parse(text(confirmOff)).bitwarden.confirm, false, text(confirmOff));
const questionsBefore = dialogs().split("\n").filter((line) => line.startsWith("--question")).length;
const ranSilently = await call("bw.run", { item: "TestService", command: 'printf %s "$VAULT_SECRET"' });
assert.equal(ranSilently.details.exit, 0, text(ranSilently));
assert.equal(text(ranSilently).includes("supersecret-value-123"), false, "the secret was scrubbed from the output");
assert.equal(
	dialogs().split("\n").filter((line) => line.startsWith("--question")).length,
	questionsBefore,
	"bw.run opens no Allow window with bitwarden.confirm off",
);

// SSH keys: found by type and by fingerprint, usable as privateKey (LF, final newline), and a key
// block in any bw.run output is scrubbed, whether or not it is the injected value.
const sshItem = {
	id: "ffff6666-6666-4666-8666-666666666666",
	type: 5,
	name: "DeployKey",
	sshKey: { privateKey: "mock-first\r\nmock-last", publicKey: "ssh-ed25519 AAAAMOCK", keyFingerprint: "SHA256:exampleKey" },
};
const listFile = join(bwDir, "list.json");
try {
	writeFileSync(listFile, JSON.stringify([
		{ id: "aaaa1111-1111-4111-8111-111111111111", name: "TestService", login: { username: "alice", uris: [{ uri: "https://test.example.com" }, { uri: "https://secondary.example.com" }] } },
		sshItem,
	]));
	const byType = await call("bw.list", { search: "sshkey" });
	assert.equal(byType.details.count, 1, text(byType));
	assert.match(text(byType), /DeployKey \| user: - \| type: sshKey \| fingerprint: SHA256:exampleKey/);
	const byPrint = await call("bw.list", { search: "SHA256:exampleKey" });
	assert.equal(byPrint.details.count, 1, text(byPrint));
	assert.equal(text(byType).includes("mock-first"), false, "a listing carries no key");
	const byAnyUri = await call("bw.list", { search: "secondary.example.com" });
	assert.equal(byAnyUri.details.count, 1, "every URI is searched, not only the first");
	rmSync(join(bwDir, "bw.log"), { force: true });
	await call("bw.list", { sync: true });
	assert.match(bwLog(), /sync --nointeraction\r?\nlist items --nointeraction/, "sync=true syncs before listing");
	const key = await call("bw.run", { item: "DeployKey", field: "privateKey", command: 'printf %s "$VAULT_SECRET" | wc -c; printf %s "$VAULT_SECRET"' });
	assert.equal(key.details.exit, 0, text(key));
	assert.match(text(key), /\b21\b/, "the key arrived as LF with a final newline: 21 bytes");
	assert.equal(text(key).includes("mock-first"), false, "the key was scrubbed from the output");
	const header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----";
	const echoed = await call("bw.run", { item: "TestService", command: `printf '%s\n' '${header}' mock-key-body '-----END OPENSSH PRIVATE KEY-----'` });
	assert.match(text(echoed), /BW_SCRUBBED:SSH/, "a key block in a command's output is redacted on its own");
	assert.equal(JSON.stringify(echoed).includes("mock-key-body"), false);
	const badField = await call("bw.run", { item: "TestService", field: "publicKey", command: "true" });
	assert.equal(badField.isError, true, text(badField));
	assert.match(text(badField), /Invalid field/);
} finally {
	rmSync(listFile, { force: true });
}

// Back on (no password needed), so the rest runs as it did.
const confirmOn = await call("settings", { key: "bitwarden.confirm", value: "true" });
assert.equal(JSON.parse(text(confirmOn)).bitwarden.confirm, true, text(confirmOn));

// create: refused before any window when the model supplies a secret.
const dialogsBefore = dialogs().length;
const refused = await call("bw.create", { name: "Slipped", fields: { password: "model-supplied" } });
assert.equal(refused.isError, true);
assert.match(text(refused), /"password" is a secret field/);
assert.equal(dialogs().length, dialogsBefore, "a refused request opens no window");

// create: one window for the item, then one for its password; no secret in the result.
const createdBefore = bwCreates().length;
queue("questions", ["y"]);
queue("passwords", ["typed-in-window"]);
const created = await call("bw.create", {
	name: "DirectOne",
	username: "octo",
	uri: "https://direct.example.com",
	customFields: { Region: "eu-west-1" },
});
assert.equal(created.isError, undefined, text(created));
assert.match(text(created), /Created the Bitwarden login "DirectOne"/);
assert.equal(bwCreates().length, createdBefore + 1);
const made = bwCreates().at(-1).item;
assert.equal(made.login.password, "typed-in-window");
assert.equal(made.login.username, "octo");
assert.equal(made.fields[0].name, "Region");
assert.equal(text(created).includes("typed-in-window"), false);
assert.equal(bwLog().includes("typed-in-window"), false, "the secret is on no bw command line");
assert.equal(dialogs().includes("typed-in-window"), false);

// edit: what is named changes, in one window that lists it; a typed secret goes in a window of its own.
queue("questions", ["y"]);
writeFileSync(join(dialogDir, "passwords"), ["re-typed\n"].join(""));
const edited = await call("bw.edit", { item: "DirectOne", notes: "edited", username: "", secrets: ["password"] });
assert.equal(edited.isError, undefined, text(edited));
assert.match(text(edited), /Changed 3 fields on the Bitwarden item "DirectOne"/);
const sentEdit = bwLog().includes("edit item");
assert.equal(sentEdit, true, "the edit reached bw");
assert.equal(text(edited).includes("re-typed"), false);
assert.equal(dialogs().includes("re-typed"), false);
// the window listed the change, before → after, with the secret as dots
const editWindow = dialogs().split("\n").find((line) => line.startsWith("--question") && line.includes("edit item")) ?? "";
assert.match(editWindow, /username:  octo  →  \(empty\)/);
assert.match(editWindow, /password:  ••••  →  ••••/);
assert.doesNotMatch(editWindow, /re-typed|typed-in-window/);

// delete: to the trash by default, after a window that names the item.
const deletesBefore = bwDeletes().length;
queue("questions", ["y"]);
const gone = await call("bw.delete", { item: "DirectOne" });
assert.equal(gone.isError, undefined, text(gone));
assert.equal(gone.details.permanent, false);
assert.match(text(gone), /trash/);
assert.equal(bwDeletes().length, deletesBefore + 1);
assert.match(bwLog(), new RegExp(`delete item ${gone.details.id} --nointeraction`));

// a denied deletion is final and never reaches bw.
queue("questions", ["n"]);
const denied = await call("bw.delete", { item: "OtherService" });
assert.equal(denied.isError, true);
assert.match(text(denied), /do not retry/);
assert.equal(bwDeletes().length, deletesBefore + 1);

// /bw lock drops the session; the next call opens the master-password window again.
await commands[0].execute({ sessionID: "ses_test", prompt: { text: "lock" }, delivery: "queue" });
assert.match(bwLog(), /lock --nointeraction/);
queue("passwords", ["testmaster"]);
await call("bw.list", { search: "CorpCard" });

await cleanup();
console.log("OpenCode plugin registration and settings smoke test passed");
