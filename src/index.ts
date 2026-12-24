/**
 * opencode-ai-vault — the OpenCode plugin for ai-vault.
 *
 * The store itself is the `ai-vault` Rust CLI (one machine-wide directory,
 * ~/.ai-vault), so OpenCode, pi, omp and every other agent on the machine
 * share the same imported passwords. This plugin only registers tools and a
 * /vault command; it holds one session token per process and signs the
 * confirmations the CLI asks for with the store's host secret.
 *
 * The master password and every hidden field are typed into desktop windows
 * (zenity on Linux, the CLI's own dialog on Windows, osascript on macOS).
 * They never travel through the conversation. When no window can open, the
 * CLI reports `needs-ui` and the call fails with an explanation instead of
 * inventing an answer.
 */
import { existsSync } from "node:fs";
import { join } from "node:path";
import { Plugin } from "@opencode/plugin";
import { CliError, EXIT, VaultCli } from "./cli.js";
import { confirmWindow, forDialog, promptSecret, promptText } from "./prompt.js";
import { ITEM_TYPES, isSecretField, parseItemType } from "./import-map.js";
import { tr } from "./i18n.js";
import { settingsCli, type Settings } from "./settings.js";
import { auditEvent, approveItem, getItemById, scrubValues, type BwState } from "./bw-core.js";
import { browseLaunch, fillPassword, matchesOrigin, validTarget } from "./browse.js";
import { scrubDeep, scrubText, type ScrubValue } from "./scrub.js";
import {
	type BwCreateInput,
	type BwEditInput,
	bwUnlocked,
	lockBitwarden,
	newOpenCodeBwState,
	opencodeHost,
	toolBwCreate,
	toolBwDelete,
	toolBwEdit,
	toolBwList,
	toolBwRun,
	toolBwSave,
} from "./bitwarden.js";
import type { ItemType, VaultItem } from "./types.js";

const CLI_MISSING = tr(
	"ai-vault CLI not found. Install it once (npm i -g @xiaolikt/ai-vault, or point AI_VAULT_BIN at a compiled ai-vault binary).",
	"ai-vault CLI 没找到。先装一次（npm i -g @xiaolikt/ai-vault，或用 AI_VAULT_BIN 指向编译好的 ai-vault）。",
);
const NOT_INITIALIZED = tr(
	"the local store is not initialised — run /vault init",
	"本地库还没初始化 — 运行 /vault init",
);

interface UnlockResult {
	ok: boolean;
	token: string | null;
	expiresAt: number | null;
	items: number;
	mode: "never" | "time" | "every";
	auto?: boolean;
	hostSecret?: string;
}

interface StatusResult {
	ok: boolean;
	unlocked?: boolean;
	token?: string | null;
	items: number;
	mode: "never" | "time" | "every";
	auto?: boolean;
	confirm?: boolean;
	hours?: number;
	expiresAt?: number | null;
	grants?: Record<string, { expiresAt: number; leftMs: number }>;
}

interface ListResult {
	ok: boolean;
	count: number;
	items: { name: string; type?: string; username?: string | null; uris?: string[]; updatedAt?: string }[];
}

interface AuditResult {
	ok: boolean;
	entries: { ts: string; session: string; event: string; item?: string; reason?: string }[];
}

interface SaveResult {
	ok: boolean;
	count?: number;
	item?: string;
	created?: boolean;
	type?: string;
	names?: string[];
}

/** One binding (this process) and the CLI session token it holds. */
interface Scope {
	token?: string;
	epoch: number;
	cancel: AbortController;
	items: number;
	locking?: Promise<void>;
	pending: Set<Promise<unknown>>;
}

interface Auth {
	token?: string;
	password?: string;
	signal?: AbortSignal;
	current: () => boolean;
	mode: "never" | "time" | "every";
}

const cli: VaultCli = settingsCli();

/** The plugin has no host prompt of its own; zenity/osascript/the CLI do the asking. */
const dialogs = {
	hasUI: false,
	ui: {
		input: async () => undefined,
		confirm: async () => false,
	},
};

const tokenArgs = (auth: Auth): string[] => (auth.token ? ["--token", auth.token] : []);
const callOpts = (auth: Auth, signal?: AbortSignal) => ({
	signal: auth.signal ?? signal,
	password: auth.password,
	current: auth.current,
});

/** Args for a CLI call: this binding's token, or the machine-wide session. */
function adopt(result: StatusResult | UnlockResult, scope: Scope): Auth {
	const mode = result.mode ?? (result.auto ? "never" : "time");
	const token = !result.auto && mode !== "every" ? result.token ?? undefined : undefined;
	scope.items = result.items ?? 0;
	scope.token = token;
	return { token, mode, signal: scope.cancel.signal, current: () => !scope.cancel.signal.aborted };
}

/** End this binding's CLI session. The CLI deletes the token file. */
async function lockNow(scope: Scope): Promise<void> {
	const { token, locking } = scope;
	scope.token = undefined;
	scope.epoch++;
	scope.cancel.abort();
	scope.cancel = new AbortController();
	scope.items = 0;
	const revoke = token && cli.available ? cli.run(["lock", "--token", token]) : undefined;
	const pending = Promise.allSettled([locking, revoke, ...scope.pending]).then(() => {
		if (scope.locking === pending) scope.locking = undefined;
	});
	scope.locking = pending;
	await pending;
}

/**
 * Adopt an unlock that is already live, or ask for the master password and
 * mint one. In `every` mode the password is kept for exactly the next call.
 */
async function ensureUnlocked(scope: Scope, signal?: AbortSignal): Promise<Auth> {
	if (!cli.available) throw new Error(CLI_MISSING);
	const binding = scope.cancel.signal;
	const combined = signal ? AbortSignal.any([binding, signal]) : binding;
	const current = () => !combined.aborted;
	if (scope.locking) await scope.locking;
	if (!current()) throw new Error("ai-vault: cancelled");

	const askPassword = (label: string) =>
		promptSecret(
			dialogs,
			tr("ai-vault · unlock", "ai-vault · 解锁"),
			label,
			combined,
			(ask) => cli.withPromptLock(ask, { signal: combined, current }),
			{ reveal: true },
		);

	try {
		const status = await cli.adoptStatus<StatusResult>("opencode");
		return adopt(status, scope);
	} catch (error) {
		if (!(error instanceof CliError)) throw error;
		if (/not initialized/i.test(error.message)) throw new Error(NOT_INITIALIZED);
		if (!error.needsUi && !error.auth) throw new Error(`ai-vault: ${error.message}`);
	}
	if (!current()) throw new Error("ai-vault: cancelled");

	const password = await askPassword(tr("local store master password", "本地库主密码"));
	if (!password || !current()) throw new Error("ai-vault: unlock cancelled");
	const result = await cli.open<UnlockResult>("unlock", ["--requester", "opencode", "--password-stdin"], {
		stdin: `${password}\n`,
		signal: combined,
	});
	if (result.mode === "every") {
		return { password, mode: "every", signal: combined, current };
	}
	return adopt(result, scope);
}

async function jsonCall<T>(auth: Auth, args: string[], opts: { signal?: AbortSignal; stdin?: string } = {}): Promise<T> {
	return cli.json<T>([...args, ...tokenArgs(auth)], { ...callOpts(auth, opts.signal), stdin: opts.stdin });
}

function forgetRejectedToken(scope: Scope, auth: Auth): void {
	if (auth.current() && scope.token === auth.token) scope.token = undefined;
}

function failure(scope: Scope, auth: Auth, error: unknown): Error {
	if (error instanceof CliError && error.auth) {
		forgetRejectedToken(scope, auth);
		return new Error(tr("local vault is locked", "本地库已锁定"));
	}
	if (error instanceof CliError && error.denied) return new Error(error.message);
	if (error instanceof CliError && error.needsUi) {
		return new Error(
			tr(
				`ai-vault needs a '${error.needsUi}' window, and none could open: ${error.message}`,
				`ai-vault 需要「${error.needsUi}」窗口，但窗口没能打开：${error.message}`,
			),
		);
	}
	return error instanceof Error ? error : new Error(String(error));
}

// ---------------------------------------------------------------- tools

const empty = { type: "object", properties: {}, additionalProperties: false } as const;

async function toolList(scope: Scope, signal?: AbortSignal) {
	const auth = await ensureUnlocked(scope, signal);
	try {
		const result = await jsonCall<ListResult>(auth, ["list"], { signal });
		scope.items = result.count;
		const items = (result.items ?? []).map((item) => ({
			name: item.name,
			type: item.type,
			username: item.username ?? null,
			uris: item.uris ?? [],
			updatedAt: item.updatedAt,
		}));
		return {
			content: [{ type: "text" as const, text: JSON.stringify(items, null, 1) }],
			metadata: { count: result.count, mode: auth.mode },
		};
	} catch (error) {
		throw failure(scope, auth, error);
	}
}

async function toolStatus(signal?: AbortSignal) {
	if (!cli.available) throw new Error(CLI_MISSING);
	try {
		const status = await cli.json<StatusResult>(["status"], { signal });
		return {
			content: [{ type: "text" as const, text: JSON.stringify(status, null, 1) }],
			metadata: { unlocked: status.unlocked !== false, items: status.items },
		};
	} catch (error) {
		if (error instanceof CliError && error.auth) {
			return {
				content: [
					{
						type: "text" as const,
						text: JSON.stringify({ ok: true, unlocked: false, store: cli.dir, message: tr("locked", "已锁定") }),
					},
				],
				metadata: { unlocked: false },
			};
		}
		throw error;
	}
}

async function toolGet(scope: Scope, input: { name: string; reason?: string }, signal?: AbortSignal) {
	const auth = await ensureUnlocked(scope, signal);
	const name = input.name.trim();
	const base = ["get", name, ...(input.reason ? ["--reason", input.reason] : [])];
	try {
		try {
			const run = await cli.run([...base, "--json", ...tokenArgs(auth)], callOpts(auth, signal));
			return itemResult(run.stdout, name, auth);
		} catch (error) {
			if (!(error instanceof CliError) || error.needsUi !== "confirm") throw error;
			if (!auth.current()) throw new Error("cancelled: vault session changed");
			const allow = await confirmWindow(
				dialogs,
				tr("ai-vault · read a secret", "ai-vault · 读取密钥"),
				tr(
					`Read "${forDialog(name)}" from the local vault?` +
						(input.reason ? `\n\nReason: ${forDialog(input.reason, 200)}` : "") +
						"\n\nThe agent will see this value.",
					`从本地库读取「${forDialog(name)}」？` +
						(input.reason ? `\n\n原因: ${forDialog(input.reason, 200)}` : "") +
						"\n\n模型会看到这个值。",
				),
				auth.signal ?? signal,
			);
			if (!allow) throw new Error(`user denied reading "${name}" — do not retry`);
			if (!auth.token) {
				throw new Error(
					tr(
						"the unlock policy is 'every': the master password is the only approval, and it was not accepted",
						"解锁模式是 every：只有主密码能作为授权，而它没有被接受",
					),
				);
			}
			void cli.host.value;
			const approval = cli.host.approve(auth.token, name, true);
			if (!approval) throw new Error("ai-vault: could not sign the read confirmation (host secret missing)");
			const signer: Auth = { ...auth, signal: auth.signal ?? signal };
			const run = await cli.run([...base, "--json", ...tokenArgs(signer), "--answer-stdin", "--approval", approval], {
				...callOpts(signer, signal),
				stdin: "y\n",
			});
			return itemResult(run.stdout, name, signer);
		}
	} catch (error) {
		throw failure(scope, auth, error);
	}
}

function itemResult(stdout: string, name: string, auth: Auth) {
	let item: Record<string, unknown>;
	try {
		item = JSON.parse(stdout) as Record<string, unknown>;
	} catch {
		throw new Error(`ai-vault returned non-JSON output: ${stdout.slice(0, 200)}`);
	}
	const via = typeof item.via === "string" ? item.via : "session";
	return {
		content: [{ type: "text" as const, text: JSON.stringify(item, null, 1) }],
		metadata: { item: name, via, mode: auth.mode },
	};
}

/** One field of a local entry, by name. The value is never printed by a caller. */
function localSecretOf(item: VaultItem, field: string): string | undefined {
	const data = (item.data ?? {}) as Record<string, unknown>;
	const text = (value: unknown): string | undefined => (typeof value === "string" && value.length > 0 ? value : undefined);
	if (field === "password") {
		return text(item.password) ?? text(data.password) ?? text(data[ITEM_TYPES[item.type]?.primary ?? ""]);
	}
	if (field === "notes") return text(item.notes);
	if (field.startsWith("field:")) {
		const name = field.slice(6);
		return text(item.fields?.find((f) => f.name === name)?.value);
	}
	return text(data[field]);
}

interface BrowserSecretRead {
	auth: Auth;
	itemName: string;
	value: string;
	uris: string[];
}

/**
 * Read a local login's password for a browser fill, with the host
 * confirmation window and signed approval relay. The value stays in memory and
 * goes straight to the Browse CLI; it never enters a tool result or transcript.
 */
async function readLocalSecretForFill(
	scope: Scope,
	name: string,
	origin: string,
	tab: number,
	ref: string,
	signal?: AbortSignal,
): Promise<BrowserSecretRead> {
	const auth = await ensureUnlocked(scope, signal);
	const reason = `Browse origin=${origin} tab=${tab} ref=${ref}`;
	const base = ["get", name, "--reason", reason, ...tokenArgs(auth), "--json"];
	const cancelled = () => new Error(tr("cancelled: vault session changed", "已取消：密码库会话已更改"));
	const runRead = async (extra: string[] = [], stdin?: string): Promise<string> => {
		// AI_VAULT_NO_UI: the confirmation is this host's window, with the caller's
		// wording; the CLI's own window says the value enters the conversation.
		const run = await cli.run([...base, ...extra], {
			...callOpts(auth, signal),
			...(stdin !== undefined ? { stdin } : {}),
			env: { AI_VAULT_NO_UI: "1" },
		});
		if (!auth.current()) throw new CliError(EXIT.denied, undefined, "cancelled: vault session changed", "");
		return run.stdout;
	};
	let stdout: string;
	try {
		try {
			stdout = await runRead();
		} catch (error) {
			if (!(error instanceof CliError) || error.needsUi !== "confirm") throw error;
			const allowed = await confirmWindow(
				dialogs,
				tr("ai-vault · fill in browser", "ai-vault · 填入浏览器"),
				tr(
					`Entry: ${forDialog(name)}\nRequester: OpenCode\nReason: ${forDialog(reason, 160)}\nTab: ${tab}\nURL: ${forDialog(origin, 300)}\nField: ${forDialog(ref, 64)}\n\nAllowing lets this requester read it again for 5 minutes. The value is typed into the page, not shown in the conversation.`,
					`条目: ${forDialog(name)}\n请求方: OpenCode\n原因: ${forDialog(reason, 160)}\n标签页: ${tab}\n网址: ${forDialog(origin, 300)}\n字段: ${forDialog(ref, 64)}\n\n允许后 5 分钟内同一请求方可再次读取。值只会输入页面，不会进入对话。`,
				),
				auth.signal ?? signal,
			);
			if (!auth.current()) throw cancelled();
			// Relaying is the host's privilege: sign the answer under the host
			// secret so the CLI can tell it from the model's own shell.
			const approval = cli.host.approve(auth.token ?? "", name, allowed);
			if (!approval) throw new Error("cannot relay an approval: no host secret for this session — run /vault unlock again");
			stdout = await runRead(["--answer-stdin", "--approval", approval], allowed ? "y\n" : "n\n");
		}
		let item: VaultItem;
		try {
			item = JSON.parse(stdout) as VaultItem;
		} catch {
			throw new Error("ai-vault returned an unreadable entry");
		}
		const itemName = item.name ?? name;
		const value = localSecretOf(item, "password");
		if (!value) throw new Error(`Field "password" is empty or missing on item "${itemName}".`);
		return { auth, itemName, value, uris: item.uris ?? [] };
	} catch (error) {
		if (error instanceof Error) throw error;
		throw new Error(String(error));
	}
}

export interface FillInput {
	name: string;
	source?: string;
	tab: number;
	ref: string;
	origin: string;
}

/**
 * `vault_fill`: fill a local or Bitwarden password into an OpenCode Browse
 * MCP tab through the local `browse` CLI on the same relay. The password is
 * piped over stdin to the CLI, never through a tool result or the clipboard.
 */
async function toolFill(scope: Scope, bw: BwState, input: FillInput, signal?: AbortSignal) {
	const { tab, ref, origin, source = "local" } = input;
	const name = input.name.trim();
	if (!name || !validTarget({ tab, ref, origin }) || (source !== "local" && source !== "bitwarden")) {
		throw new Error("Expected a login, numeric tab, password ref and exact HTTPS origin (HTTP only on loopback).");
	}
	const launch = browseLaunch();
	if (!launch) throw new Error("Browse CLI not found. Install browse or set AI_VAULT_BROWSE_BIN to its absolute path.");
	const target = `origin=${origin} tab=${tab} ref=${ref}`;
	let password: string;
	let uris: string[];
	let current: () => void;
	let fillSignal = signal;
	if (source === "bitwarden") {
		const host = opencodeHost(signal);
		const approved = await approveItem(
			bw,
			host,
			"fill",
			tr("Bitwarden: fill in Browse", "Bitwarden：填入浏览器"),
			name,
			"password",
			`Browse: ${target}\nFill the password only; do not submit.`,
			signal,
		);
		if (!approved) throw new Error("User declined the browser fill — do not retry.");
		current = approved.assertCurrent;
		// Check the URIs from the very same read as the password, not cached list metadata.
		const { login } = await getItemById(approved.session, approved.item.id, signal);
		if (!login?.password) throw new Error("No password on this Bitwarden login.");
		uris = (login.uris ?? []).map((u) => u.uri ?? "");
		password = login.password;
	} else {
		const read = await readLocalSecretForFill(scope, name, origin, tab, ref, signal);
		fillSignal = read.auth.signal ?? signal;
		current = () => {
			if (!read.auth.current()) throw new Error("Vault session changed.");
		};
		uris = read.uris;
		password = read.value;
	}
	current();
	if (uris.length && !uris.some((uri) => matchesOrigin(uri, origin))) {
		throw new Error("The login origin does not match a saved URI. Password not sent to Browse.");
	}
	if (!uris.length) {
		const allowed = await confirmWindow(
			dialogs,
			tr("Confirm login origin", "确认登录网站"),
			tr(
				`No saved URI for ${forDialog(name)}. Fill its password once at ${origin} (tab ${tab}, ${ref})?`,
				`「${forDialog(name)}」没有保存网址。允许本次将密码填入 ${origin}（标签页 ${tab}，${ref}）吗？`,
			),
			fillSignal,
		);
		if (!allowed) throw new Error("Login origin not approved — do not retry.");
		current();
	}
	try {
		await fillPassword(launch, { tab, ref, origin }, password, fillSignal);
	} catch (error) {
		throw new Error(error instanceof Error ? error.message : String(error));
	}
	await auditEvent("fill", `success source=${source} item="${forDialog(name)}" ${target}`, opencodeHost(signal).sessionLabel);
	return {
		content: [{ type: "text" as const, text: tr("Password filled. No submit requested.", "密码已填入，未提交。") }],
		metadata: { ok: true, source, item: name },
	};
}

interface AddInput {
	name: string;
	type?: string;
	username?: string;
	uri?: string;
	notes?: string;
	fields?: Record<string, string>;
}

async function toolAdd(scope: Scope, input: AddInput, signal?: AbortSignal) {
	const kind = parseItemType(input.type) as ItemType | undefined;
	if (!kind) {
		throw new Error(
			`unknown type "${input.type}" — login, note, card, identity, sshkey, bankaccount, driverslicense, passport`,
		);
	}
	const fields: Record<string, string | undefined> = {};
	for (const [field, value] of Object.entries(input.fields ?? {})) {
		if (value !== undefined && value !== "" && isSecretField(kind, field)) {
			throw new Error(`"${field}" is a secret field: leave it empty so the user types it in a window`);
		}
		fields[field] = value === "" ? undefined : value;
	}
	const name = input.name.trim();
	if (!name) throw new Error("an entry name is required");

	const auth = await ensureUnlocked(scope, signal);
	const dialogSignal = auth.signal ?? signal;
	const args = ["add", "--name", name, "--type", kind, ...tokenArgs(auth)];
	if (input.username !== undefined) args.push("--username", input.username);
	if (input.uri?.trim()) args.push("--uri", input.uri.trim());
	if (input.notes?.trim()) args.push("--notes", input.notes.trim());

	const secrets = new Map<string, string>();
	const shown: string[] = [];
	for (const [field, value] of Object.entries(fields)) {
		if (value === undefined) {
			shown.push(`${field} ••••`);
		} else {
			args.push("--field", `${field}=${value}`);
			shown.push(`${field} ${isSecretField(kind, field) ? "••••" : forDialog(value, 120)}`);
		}
	}
	const flush = () => {
		for (let i = args.length - 1; i >= 0; i--) if (args[i] === "--secret") args.splice(i, 2);
		for (const [field, value] of secrets) args.push("--secret", `${field}=${value}`);
	};

	for (let attempt = 0; attempt < 8; attempt++) {
		flush();
		try {
			const run = await cli.run([...args, "--json"], callOpts(auth, signal));
			const saved = JSON.parse(run.stdout) as SaveResult;
			if (saved.created) scope.items += 1;
			return {
				content: [
					{
						type: "text" as const,
						text: tr(
							`saved "${saved.item ?? name}" as a ${saved.type ?? kind} (hidden fields entered in windows, not shown)`,
							`已保存「${saved.item ?? name}」（${saved.type ?? kind}；隐藏字段在窗口里输入，未显示）`,
						),
					},
				],
				metadata: { item: saved.item ?? name, created: saved.created === true, type: saved.type ?? kind },
			};
		} catch (error) {
			if (!(error instanceof CliError) || !error.needsUi) throw failure(scope, auth, error);
			if (error.needsUi === "confirm") {
				const meta = [
					...shown,
					input.username?.trim() ? `${tr("Username", "用户名")}: ${forDialog(input.username, 60)}` : "",
					input.uri?.trim() ? `URI: ${forDialog(input.uri, 120)}` : "",
					input.notes?.trim() ? `${tr("Notes", "备注")}: ${forDialog(input.notes, 120)}` : "",
				]
					.filter(Boolean)
					.join("\n");
				const ok = await confirmWindow(
					dialogs,
					tr("ai-vault · save to local store", "ai-vault · 保存到本地库"),
					tr(
						`Save the ${kind} entry "${forDialog(name)}".${meta ? `\n${meta}` : ""}\nA window opens next for each hidden field. Nothing enters the conversation.`,
						`保存 ${kind} 条目「${forDialog(name)}」。${meta ? `\n${meta}` : ""}\n接下来每个隐藏字段弹一个窗口，密码不会进入对话。`,
					),
					dialogSignal,
				);
				if (!ok) throw new Error(`user denied saving "${name}"`);
				args.push("--yes");
				continue;
			}
			if (error.needsUi === "text") {
				const entered = await promptText(dialogs, `ai-vault · ${name}`, tr("username (optional)", "用户名（可留空）"), dialogSignal);
				if (entered === undefined) throw new Error("cancelled");
				args.push("--username", entered);
				continue;
			}
			const field = error.field ?? ITEM_TYPES[kind].primary ?? "password";
			const secret = await promptSecret(dialogs, tr("ai-vault · password", "ai-vault · 密码"), `${name} · ${field}`, dialogSignal);
			if (!secret) throw new Error("cancelled: no password entered");
			secrets.set(field, secret);
		}
	}
	throw new Error("cancelled: the save dialog did not settle");
}

async function toolImport(scope: Scope, input: { file: string }, signal?: AbortSignal) {
	const auth = await ensureUnlocked(scope, signal);
	const file = input.file.trim();
	if (!file) throw new Error("a Bitwarden JSON export path is required");
	try {
		try {
			const run = await cli.run(["import", file, "--json", ...tokenArgs(auth)], callOpts(auth, signal));
			return importResult(run.stdout);
		} catch (error) {
			if (!(error instanceof CliError) || error.needsUi !== "confirm") throw error;
			const allow = await confirmWindow(
				dialogs,
				tr("ai-vault · import", "ai-vault · 导入"),
				tr(
					`Import "${forDialog(file, 200)}" into the machine-wide encrypted store?\nSame-name entries are updated. Nothing enters the conversation.`,
					`把「${forDialog(file, 200)}」导入全机共享的加密库？\n同名条目会被更新。密码不会进入对话。`,
				),
				auth.signal ?? signal,
			);
			if (!allow) throw new Error("user denied the import");
			const run = await cli.run(["import", file, "--yes", "--json", ...tokenArgs(auth)], callOpts(auth, signal));
			return importResult(run.stdout);
		}
	} catch (error) {
		throw failure(scope, auth, error);
	}
}

function importResult(stdout: string) {
	const saved = JSON.parse(stdout) as SaveResult;
	const count = saved.count ?? saved.names?.length ?? 0;
	return {
		content: [
			{
				type: "text" as const,
				text: tr(`imported ${count} entries`, `已导入 ${count} 条`),
			},
		],
		metadata: { count },
	};
}

async function toolInit(scope: Scope, signal?: AbortSignal) {
	if (!cli.available) throw new Error(CLI_MISSING);
	if (existsSync(join(cli.dir, "store.json"))) {
		throw new Error(tr("the store already exists — run /vault unlock instead", "库已存在 — 用 /vault unlock 解锁"));
	}
	const binding = signal ? AbortSignal.any([scope.cancel.signal, signal]) : scope.cancel.signal;
	const first = await promptSecret(
		dialogs,
		tr("ai-vault · set master password", "ai-vault · 创建主密码"),
		tr("at least 8 characters", "至少 8 位"),
		binding,
		undefined,
		{ reveal: true },
	);
	if (!first || first.length < 8) throw new Error(tr("cancelled, or the password is shorter than 8 characters", "已取消，或密码短于 8 位"));
	const again = await promptSecret(
		dialogs,
		tr("ai-vault · confirm master password", "ai-vault · 确认主密码"),
		tr("type it again", "再输入一次"),
		binding,
		undefined,
		{ reveal: true },
	);
	if (again !== first) throw new Error(tr("the two passwords do not match; cancelled", "两次主密码不一致，已取消"));
	const result = await cli.open<UnlockResult>("init", ["--requester", "opencode", "--password-stdin"], {
		stdin: `${first}\n`,
		signal: binding,
	});
	adopt(result, scope);
	return {
		content: [
			{
				type: "text" as const,
				text: tr(`ai-vault created: ${cli.dir}/store.json`, `ai-vault 已创建: ${cli.dir}/store.json`),
			},
		],
		metadata: { items: result.items ?? 0, mode: result.mode ?? "time" },
	};
}

async function toolLock(scope: Scope) {
	await lockNow(scope);
	return {
		content: [{ type: "text" as const, text: tr("local vault locked (this session's token and grants are gone)", "本地库已锁定（本会话的令牌与授权已清空）") }],
		metadata: { locked: true },
	};
}

async function toolAudit(scope: Scope, input: { limit?: number }, signal?: AbortSignal) {
	const auth = await ensureUnlocked(scope, signal);
	const count = Math.max(1, Math.min(200, input.limit ?? 30));
	try {
		// `audit` reads only the log: it takes neither a session token nor a password.
		const result = await cli.json<AuditResult>(["audit", String(count)], { signal: callOpts(auth, signal).signal });
		const lines = (result.entries ?? []).map(
			(entry) => `${entry.ts}  ${entry.event}${entry.item ? `  ${entry.item}` : ""}${entry.reason ? `  (${entry.reason})` : ""}  — ${entry.session}`,
		);
		return {
			content: [{ type: "text" as const, text: lines.join("\n") || tr("(no audit entries)", "（没有审计记录）") }],
			metadata: { count: result.entries?.length ?? 0 },
		};
	} catch (error) {
		throw failure(scope, auth, error);
	}
}

async function readSettings(scope: Scope, signal?: AbortSignal): Promise<Settings> {
	if (!cli.available) throw new Error(CLI_MISSING);
	try {
		return await cli.json<Settings>(["settings"], { signal });
	} catch (error) {
		if (!(error instanceof CliError) || (!error.auth && !error.needsUi)) throw error;
		const auth = await ensureUnlocked(scope, signal);
		return cli.json<Settings>(["settings", ...tokenArgs(auth)], { ...callOpts(auth, signal) });
	}
}

async function toolSettings(scope: Scope, input: { key?: string; value?: string }, signal?: AbortSignal) {
	const auth = await ensureUnlocked(scope, signal);
	if (!input.key) {
		const settings = await readSettings(scope, signal);
		return { content: [{ type: "text" as const, text: JSON.stringify(settings, null, 1) }], metadata: {} };
	}
	const key = input.key;
	const value = input.value as string | undefined;
	if (value === undefined) {
		const shown = await cli.json<{ ok: boolean; key: string; value: string }>(
			["settings", key, ...tokenArgs(auth)],
			callOpts(auth, signal),
		);
		return {
			content: [{ type: "text" as const, text: JSON.stringify(shown, null, 1) }],
			metadata: { key, value },
		};
	}
	const run = await cli.withPassword(
		["settings", key, value, ...tokenArgs(auth)],
		() =>
			promptSecret(
				dialogs,
				tr("ai-vault · master password", "ai-vault · 主密码"),
				tr(`change ${key}`, `修改 ${key}`),
				auth.signal ?? signal,
				undefined,
				{ reveal: true },
			),
		callOpts(auth, signal),
	);
	const settings = JSON.parse(run.stdout) as Settings;
	return { content: [{ type: "text" as const, text: JSON.stringify(settings, null, 1) }], metadata: { key, value } };
}

/**
 * One full local entry, secrets included, for a copy to Bitwarden the user
 * has just approved. A read the CLI wants confirmed is relayed with the
 * host's signature, as vault_export does in pi: the window named the entry.
 * `undefined` when there is no such entry.
 */
async function readLocalFull(scope: Scope, name: string, signal?: AbortSignal): Promise<VaultItem | undefined> {
	const auth = await ensureUnlocked(scope, signal);
	const base = ["get", name, ...tokenArgs(auth)];
	const opts = callOpts(auth, signal);
	try {
		const listed = await cli.json<{ items?: { name: string }[] }>(["list", ...tokenArgs(auth)], opts);
		if (!(listed.items ?? []).some((entry) => entry.name.toLowerCase() === name.toLowerCase())) return undefined;
	} catch (error) {
		throw failure(scope, auth, error);
	}
	try {
		return await cli.json<VaultItem>(base, opts);
	} catch (error) {
		if (!(error instanceof CliError) || error.needsUi !== "confirm") throw failure(scope, auth, error);
		if (!auth.current()) throw new Error("cancelled: vault session changed");
		const approval = cli.host.approve(auth.token ?? "", name, true);
		if (!approval) throw new Error("ai-vault: could not sign the read (host secret missing); run /vault unlock again");
		return await cli.json<VaultItem>([...base, "--answer-stdin", "--approval", approval], { ...opts, stdin: "y\n" });
	}
}

// ---------------------------------------------------------------- plugin

export default Plugin.define({
	id: "ai-vault",
	async setup(ctx) {
		const scope: Scope = { epoch: 0, items: 0, cancel: new AbortController(), pending: new Set() };
		// One Bitwarden session for this process, as one local-vault session.
		const bw = newOpenCodeBwState();

		await ctx.tool.transform((editor) => {
			editor.namespace({
				name: "vault",
				description: "Machine-wide encrypted secret store shared by every agent on this machine (ai-vault).",
			});
			editor.add({
				name: "status",
				description:
					"Show the machine-wide ai-vault store: whether it is unlocked, how many entries it holds, the unlock policy, and remaining read grants. Never returns secrets.",
				input: empty,
				options: { namespace: "vault", codemode: true },
				execute: async (_input, context) => toolStatus(context.signal),
			});
			editor.add({
				name: "list",
				description:
					"List entries in the machine-wide ai-vault store. Metadata only: name, type, username, URIs. This is not Bitwarden; use vault_get to read a secret (the user approves the read in a window).",
				input: empty,
				options: { namespace: "vault", codemode: true },
				execute: async (_input, context) => toolList(scope, context.signal),
			});
			editor.add({
				name: "get",
				description:
					"Read one secret from the machine-wide ai-vault store by exact name. The user approves the read in a desktop window; if they deny it, do not retry. The value is returned to you (the model), so prefer using it directly instead of printing it.",
				input: {
					type: "object",
					properties: {
						name: { type: "string", description: "Entry name, e.g. 'cloudcone-panel'" },
						reason: {
							type: "string",
							description: "Why this secret is needed (shown to the user in the confirm window)",
						},
					},
					required: ["name"],
					additionalProperties: false,
				},
				options: { namespace: "vault", codemode: true },
				execute: async (input, context) =>
					toolGet(scope, input as { name: string; reason?: string }, context.signal),
			});
			editor.add({
				name: "fill",
				description:
					"Fill a local or Bitwarden login password into an OpenCode Browse MCP tab through the local `browse` CLI, without submitting. " +
					"Use after taking a Browse snapshot: pass the login name (local vault entry name, or Bitwarden item ID with source=bitwarden), the numeric tab ID, the password input ref (e.g. e12) and the exact trusted origin (e.g. https://login.example.com). " +
					"Only visible top-level password inputs on HTTPS (or HTTP loopback) are filled. The origin must match a saved URI; an entry with no saved URI asks for one-time approval. " +
					"The password never enters the conversation, a tool result or the clipboard. Submit separately with Browse after success.",
				input: {
					type: "object",
					properties: {
						name: { type: "string", description: "Local login entry name, or Bitwarden item ID with source=bitwarden" },
						source: { type: "string", enum: ["local", "bitwarden"], description: "Where to read the login from (default: local ai-vault)" },
						tab: { type: "integer", minimum: 1, description: "Numeric tab ID from Browse MCP" },
						ref: { type: "string", pattern: "^[ea][0-9]+$", description: "Password input ref from the current Browse snapshot, e.g. e12" },
						origin: { type: "string", description: "Exact trusted login origin, e.g. https://login.example.com (no path or trailing slash)" },
					},
					required: ["name", "tab", "ref", "origin"],
					additionalProperties: false,
				},
				options: { namespace: "vault", codemode: true },
				execute: async (input, context) => toolFill(scope, bw, input as FillInput, context.signal),
			});
			editor.add({
				name: "add",
				description:
					"Create or update an entry in the machine-wide ai-vault store (login, note, card, identity, sshkey, bankaccount, driverslicense, passport). You supply the name, type and non-secret fields; every secret field is typed by the user in a desktop window. NEVER put a secret value in 'fields' or in the conversation.",
				input: {
					type: "object",
					properties: {
						name: { type: "string", description: "Entry name" },
						type: {
							type: "string",
							description: "login (default) | note | card | identity | sshkey | bankaccount | driverslicense | passport",
						},
						username: { type: "string", description: "Username (optional)" },
						uri: { type: "string", description: "Site URI (optional)" },
						notes: { type: "string", description: "Notes (optional, never put a secret here)" },
						fields: {
							type: "object",
							description:
								"The type's own non-secret fields (card: cardholderName, brand, expMonth, expYear; identity: firstName, lastName, email; …). Secret fields (password, code, number, privateKey, pin, ssn) must be left out so the user types them in a window.",
							additionalProperties: { type: "string" },
						},
					},
					required: ["name"],
					additionalProperties: false,
				},
				options: { namespace: "vault", codemode: true },
				execute: async (input, context) => toolAdd(scope, input as AddInput, context.signal),
			});
			editor.add({
				name: "import",
				description:
					"Import an unencrypted Bitwarden JSON export (an array or { items: [...] }) into the machine-wide ai-vault store. The user approves in a window; same-name entries are updated. Does not return secret values.",
				input: {
					type: "object",
					properties: {
						file: { type: "string", description: "Absolute path to the Bitwarden JSON export" },
					},
					required: ["file"],
					additionalProperties: false,
				},
				options: { namespace: "vault", codemode: true },
				execute: async (input, context) => toolImport(scope, input as { file: string }, context.signal),
			});
			editor.add({
				name: "init",
				description:
					"Create the machine-wide ai-vault store. Two desktop windows ask for the new master password. Only needed once per machine; fails when the store already exists.",
				input: empty,
				options: { namespace: "vault", codemode: true },
				execute: async (_input, context) => toolInit(scope, context.signal),
			});
			editor.add({
				name: "lock",
				description: "Lock the local vault for this process: drops its session token and any read grants.",
				input: empty,
				options: { namespace: "vault", codemode: true },
				execute: async () => toolLock(scope),
			});
			editor.add({
				name: "audit",
				description: "Show the most recent ai-vault audit lines (who asked for what). Never returns secrets.",
				input: {
					type: "object",
					properties: {
						limit: { type: "integer", minimum: 1, maximum: 200, description: "How many lines (default 30)" },
					},
					additionalProperties: false,
				},
				options: { namespace: "vault", codemode: true },
				execute: async (input, context) => toolAudit(scope, input as { limit?: number }, context.signal),
			});
			editor.add({
				name: "settings",
				description:
					"Show or change the machine-wide ai-vault settings (vault.unlock, vault.hours, vault.confirm, extension.*). Changing a value needs the master password, asked in a desktop window.",
				input: {
					type: "object",
					properties: {
						key: { type: "string", description: "Dotted key, e.g. vault.unlock" },
						value: { type: "string", description: "New value" },
					},
					additionalProperties: false,
				},
				options: { namespace: "vault", codemode: true },
				execute: async (input, context) =>
					toolSettings(scope, input as { key?: string; value?: string }, context.signal),
			});

			// --- Bitwarden, on the same core pi and omp use ---
			editor.namespace({
				name: "bw",
				description: "The Bitwarden vault through its `bw` CLI. Secrets are typed in desktop windows and never enter the conversation.",
			});
			editor.add({
				name: "list",
				description:
					"List Bitwarden items: name, username, type, URI and id. Metadata only: never passwords, TOTP, notes or field values. This is not the local ai-vault store (that is vault_list). Unlocks Bitwarden on first use (master-password window). " +
					"Search matches item name, username, any URI, SSH fingerprint, or type (sshKey for SSH keys). Reads the CLI's copy of the vault; retry with sync=true if an expected item is missing.",
				input: {
					type: "object",
					properties: {
						search: { type: "string", description: "Substring filter on name, username, any URI, SSH fingerprint, or type (e.g. sshKey)" },
						sync: { type: "boolean", description: "Sync with the server before listing. Retry with sync=true if an expected item is missing." },
					},
					additionalProperties: false,
				},
				options: { namespace: "bw", codemode: true },
				execute: async (input, context) => toolBwList(bw, input as { search?: string; sync?: boolean }, context.signal),
			});
			editor.add({
				name: "run",
				description:
					"Run one shell command with a Bitwarden secret in its environment as $VAULT_SECRET (or `env`). The output comes back with the secret scrubbed, so it never enters the conversation. " +
					"Confirmation follows bitwarden.confirm (on by default; items listed in bitwarden.allowIds are exempt): one Allow window per command. " +
					"field: password (default) | privateKey (SSH key, LF terminated) | totp (seed) | code (rotating TOTP code) | notes | field:<customFieldName>.",
				input: {
					type: "object",
					properties: {
						item: { type: "string", description: "Item name or id (see bw_list)" },
						field: { type: "string", description: "password | privateKey (SSH key) | totp | code | notes | field:<name> (default: password)" },
						env: { type: "string", description: "Environment variable name (default VAULT_SECRET)" },
						command: { type: "string", description: "The shell command to run" },
					},
					required: ["item", "command"],
					additionalProperties: false,
				},
				options: { namespace: "bw", codemode: true },
				execute: async (input, context) =>
					toolBwRun(bw, input as { item: string; field?: string; env?: string; command: string }, process.cwd(), context.signal),
			});
			editor.add({
				name: "create",
				description:
					"Create a new item directly in Bitwarden (nothing in the local store). You supply the name, type and non-secret fields; each secret is typed by the user in a desktop window. " +
					"A secret you filled in is refused. Confirmation follows bitwarden.confirmCreate (default on). A name already in the vault is refused (to change that item use bw_edit; bw_save copies a local entry).",
				input: {
					type: "object",
					properties: {
						name: { type: "string", description: "Name for the new Bitwarden item" },
						type: { type: "string", description: "login (default) | note | card | identity | sshkey | bankaccount | driverslicense | passport" },
						username: { type: "string", description: "Login: username (optional)" },
						uri: { type: "string", description: "Login: site or host URI (optional)" },
						notes: { type: "string", description: "Notes (optional, never put a secret here)" },
						fields: {
							type: "object",
							description:
								"The type's own NON-SECRET fields by Bitwarden's names (card: cardholderName, brand, expMonth, expYear; identity: firstName, lastName, email). Secret fields must be left out: the user types each one in a dialog.",
							additionalProperties: { type: "string" },
						},
						secrets: {
							type: "array",
							items: { type: "string" },
							description: "Further secret fields the user should type, by Bitwarden's name (a login's 'totp', a card's 'number'). The type's own secret is always asked for.",
						},
						customFields: {
							type: "object",
							description: "Custom fields, NAME → value, stored as plain text (e.g. { Region: 'eu-west-1' }). A value you can give is not a secret.",
							additionalProperties: { type: "string" },
						},
						customSecrets: {
							type: "array",
							items: { type: "string" },
							description: "Custom fields the user types in a window, stored hidden: NAME only, e.g. ['API_KEY'].",
						},
						folder: { type: "string", description: "Bitwarden folder, by its exact name. Folders are not created." },
					},
					required: ["name"],
					additionalProperties: false,
				},
				options: { namespace: "bw", codemode: true },
				execute: async (input, context) => toolBwCreate(bw, input as BwCreateInput, context.signal),
			});
			editor.add({
				name: "save",
				description:
					"Copy one entry from the local ai-vault store into Bitwarden: created, or the item it came from updated. Asks for confirmation; never returns secret values. " +
					"To change a Bitwarden item that is not in the local store yet, read it first (vault_get falls back to Bitwarden and imports it).",
				input: {
					type: "object",
					properties: {
						name: { type: "string", description: "Local entry name to copy into Bitwarden" },
						folder: { type: "string", description: "Bitwarden folder, by its exact name (optional). Folders are not created." },
					},
					required: ["name"],
					additionalProperties: false,
				},
				options: { namespace: "bw", codemode: true },
				execute: async (input, context) =>
					toolBwSave(bw, (name, signal) => readLocalFull(scope, name, signal), input as { name: string; folder?: string }, context.signal),
			});
			editor.add({
				name: "edit",
				description:
					"Change one Bitwarden item in place. You name what changes — fields, the name, notes, URIs, custom fields — and everything you leave out stays as it is, including what only Bitwarden keeps. " +
					"A secret to change is named in `secrets` and typed by the user in a window, after a window that lists every change (by default bitwarden.confirmEdit shows the changes first). A request that changes nothing is refused. For a new item use bw_create.",
				input: {
					type: "object",
					properties: {
						item: { type: "string", description: "The item to change: name or id (see bw_list); must match exactly one item" },
						name: { type: "string", description: "A new name for the item" },
						username: { type: "string", description: "Login: the new username. \"\" clears it" },
						uri: { type: "array", items: { type: "string" }, description: "Login: the item's URIs, replacing every one it has" },
						notes: { type: "string", description: "The new notes. \"\" clears them. Never put a secret here" },
						fields: {
							type: "object",
							description:
								"The type's own NON-SECRET fields to set, by Bitwarden's names. A field not named stays as it is; one named \"\" is cleared. Secret fields go in `secrets`, never here.",
							additionalProperties: { type: "string" },
						},
						secrets: {
							type: "array",
							items: { type: "string" },
							description: "Secret fields to set, by Bitwarden's name (password, totp, code, number, privateKey, pin, ssn…): the user types each one in a window.",
						},
						customFields: {
							type: "object",
							description: "Custom fields to set, NAME → value, stored as plain text. A field the item lacks is added; one it has is overwritten.",
							additionalProperties: { type: "string" },
						},
						customSecrets: {
							type: "array",
							items: { type: "string" },
							description: "Custom fields the user types in a window, stored hidden: NAME only",
						},
						removeCustomFields: { type: "array", items: { type: "string" }, description: "Names of custom fields to remove" },
						folder: { type: "string", description: "Bitwarden folder to move the item to, by its exact name. Folders are not created." },
					},
					required: ["item"],
					additionalProperties: false,
				},
				options: { namespace: "bw", codemode: true },
				execute: async (input, context) => toolBwEdit(bw, input as BwEditInput, context.signal),
			});
			editor.add({
				name: "delete",
				description:
					"Delete one Bitwarden item. Asks for confirmation on every call, naming the item that was really matched; a denial is final. " +
					"By default the item goes to Bitwarden's trash (restorable for 30 days); permanent: true deletes it for good. Never returns secret values.",
				input: {
					type: "object",
					properties: {
						item: { type: "string", description: "Item name or id (see bw_list); must match exactly one item" },
						permanent: { type: "boolean", description: "false (default): trash, restorable for 30 days. true: gone for good." },
					},
					required: ["item"],
					additionalProperties: false,
				},
				options: { namespace: "bw", codemode: true },
				execute: async (input, context) => toolBwDelete(bw, input as { item: string; permanent?: boolean }, context.signal),
			});
		});

		// Scrub active secrets from every tool result before the model sees it, as
		// the pi extension does: a value handed to a command by bw.run, or left in a
		// file or a shell variable it wrote, comes back masked if another tool (the
		// shell, a read) prints it. A whole OpenSSH key block is redacted on its own,
		// so the shell's output is scrubbed even before anything was injected.
		// vault_get is the one tool that returns a value by design; it is left alone.
		await ctx.tool.hook("execute.after", (event) => {
			// vault_get is the one tool that returns a value by design; it is left as it is.
			if (event.tool === "vault_get") return;
			if (scrubValues.size === 0 && event.tool !== "shell") return;
			const values: ScrubValue[] = [...scrubValues.values()];
			if (event.status === "error") {
				const error = scrubDeep(event.error, values);
				if (error.changed) event.error = error.value as typeof event.error;
				return;
			}
			let changed = false;
			let content = event.result.content;
			if (typeof content === "string") {
				const scrubbed = scrubText(content, values);
				if (scrubbed.changed) {
					content = scrubbed.text;
					changed = true;
				}
			} else if (Array.isArray(content)) {
				const blocks = content.map((block) => {
					if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
						const scrubbed = scrubText(block.text, values);
						if (scrubbed.changed) {
							changed = true;
							return { ...block, text: scrubbed.text };
						}
					}
					return block;
				});
				if (changed) content = blocks;
			}
			const output = event.result.output === undefined ? undefined : scrubDeep(event.result.output, values);
			const metadata = event.result.metadata === undefined ? undefined : scrubDeep(event.result.metadata, values);
			if (output?.changed) changed = true;
			if (metadata?.changed) changed = true;
			if (!changed) return;
			event.result = {
				...event.result,
				...(content !== undefined ? { content } : {}),
				...(output?.changed ? { output: output.value } : {}),
				...(metadata?.changed ? { metadata: metadata.value as typeof event.result.metadata } : {}),
			};
		});

		await ctx.command.transform((editor) => {
			editor.add({
				name: "bw",
				description: tr("Bitwarden: status | list | lock", "Bitwarden：status | list | lock"),
				execute: async ({ sessionID, prompt, delivery }) => {
					const sub = (prompt.text.trim().split(/\s+/)[0] || "status").toLowerCase();
					let text: string;
					if (sub === "lock") {
						await lockBitwarden(bw, undefined, { explicit: true });
						text = "Tell the user: Bitwarden is locked for this process (its session key and the sealed copy are dropped).";
					} else if (sub === "list") {
						text = "Call the bw_list tool and report the items' metadata to the user. Do not read any secret.";
					} else {
						const unlocked = await bwUnlocked(bw);
						text = unlocked
							? "Tell the user: Bitwarden is unlocked for this process (its session key is held in memory; /bw lock drops it)."
							: "Tell the user: Bitwarden is locked. The next bw_list or bw_run opens the master-password window.";
					}
					await ctx.session.prompt({ ...prompt, sessionID, text, delivery });
				},
			});
			editor.add({
				name: "vault",
				description: tr("Machine-wide secret store: status, list, get, add, import, init, lock, audit, settings", "全机密码库：status、list、get、add、import、init、lock、audit、settings"),
				execute: async ({ sessionID, prompt, delivery }) => {
					const words = parseWords(prompt.text);
					const sub = (words.shift() ?? "help").toLowerCase();
					const rest = words.join(" ");
					const text = instructionFor(sub, rest, words);
					await ctx.session.prompt({ ...prompt, sessionID, text, delivery });
				},
			});
		});

		return async () => {
			scope.cancel.abort();
			await lockNow(scope).catch(() => undefined);
			await lockBitwarden(bw).catch(() => undefined);
		};
	},
});

/** Split a command line into words; quotes keep a name such as "GitHub (2)" intact. */
function parseWords(args: string): string[] {
	const out: string[] = [];
	for (const match of args.trim().matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) out.push(match[1] ?? match[2] ?? match[3] ?? "");
	return out;
}

function instructionFor(sub: string, rest: string, words: string[]): string {
	switch (sub) {
		case "":
		case "help":
			return [
				"Show this ai-vault help to the user, then stop:",
				"",
				"/vault status — unlock state, entry count, policy, grants",
				"/vault list — entry metadata",
				"/vault get <name> — read one secret (approval window)",
				"/vault add [name] — add an entry (secrets typed in windows)",
				"/vault import <bitwarden.json> — import a Bitwarden export",
				"/vault init — create the store (once per machine)",
				"/vault lock — drop this session's token and grants",
				"/vault audit [n] — recent audit lines",
				"/vault settings [key value] — show/change settings",
			].join("\n");
		case "status":
			return "Call the vault_status tool and report its result to the user. Do not call vault_get.";
		case "list":
			return "Call the vault_list tool and report the entry metadata to the user.";
		case "get": {
			const name = rest.trim();
			return name
				? `Call vault_get with name "${name}" and report the result. If the user denies the window, stop and say so.`
				: "The /vault get command needs an entry name. Ask the user which entry to read.";
		}
		case "add": {
			const name = rest.trim();
			return name
				? `Call vault_add with name "${name}" and type login. Leave every secret field out: the user types them into the windows. Report only that the entry was saved.`
				: "Ask the user for the entry name and type, then call vault_add. Never ask for a secret in the chat: the windows collect it.";
		}
		case "import":
			return rest.trim()
				? `Call vault_import with file "${rest.trim()}".`
				: "The /vault import command needs the absolute path to a Bitwarden JSON export.";
		case "init":
			return "Call vault_init. Two windows will ask for the new master password.";
		case "lock":
			return "Call vault_lock and confirm to the user that the local vault is locked.";
		case "audit":
			return `Call vault_audit with limit ${Number.parseInt(words[0] ?? "30", 10) || 30}.`;
		case "settings": {
			const [key, ...value] = words;
			return key
				? value.length
					? `Call vault_settings with key "${key}" and value "${value.join(" ")}".`
					: `Call vault_settings with key "${key}".`
				: "Call vault_settings without arguments and report the machine-wide settings.";
		}
		case "unlock":
			return "Call vault_status. If it says locked, call vault_list, which opens the master-password window; then report the state.";
		default:
			return `Unknown /vault subcommand "${sub}". Show the user the /vault help list from the plugin README.`;
	}
}