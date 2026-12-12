/**
 * End-to-end smoke test against a throwaway store, with zenity replaced by
 * test/fakebin/zenity so no real window opens.
 *
 *   AI_VAULT_DIR=/tmp/avtest PATH=$PWD/test/fakebin:$PATH DISPLAY=:98 \
 *   FAKE_PW='test passphrase' bun test/flow.ts
 */
import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import plugin from "../src/index.ts";

const tools = new Map<string, any>();
const commands: any[] = [];
const ctx: any = {
	tool: {
		transform: async (cb: any) =>
			cb({ namespace() {}, add: (t: any) => tools.set(t.name, t) }),
	},
	command: { transform: async (cb: any) => cb({ add: (c: any) => commands.push(c) }) },
	session: { prompt: async (input: any) => console.log("PROMPT>", input.text) },
};

const cleanup = await (plugin as any).setup(ctx);
console.log("plugin:", (plugin as any).id, "tools:", [...tools.keys()].join(","), "commands:", commands.map((c) => c.name).join(","));
const signal = new AbortController().signal;
const call = async (name: string, input: any = {}) => {
	try {
		const res = await tools.get(name).execute(input, { signal, sessionID: "ses_test" });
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
await call("get", { name: "demo", reason: "confirm on" });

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
await commands[0].execute({ sessionID: "ses_test", prompt: { text: "help" }, delivery: "queue" });
await cleanup();
