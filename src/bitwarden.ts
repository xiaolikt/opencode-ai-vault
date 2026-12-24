/**
 * Bitwarden for OpenCode: the `bw_*` tools and the `/bw` command, on the shared core.
 *
 * The core (bw-core.ts) does the work — unlocking, resolving, asking,
 * creating, updating, deleting, the audit line — and asks for six things
 * through BwHost. OpenCode's answer to most is one desktop window, the same
 * way the local vault's own prompts open (prompt.ts). It has no session to
 * name in an audit line, so it says "opencode"; and no timer it cleans up
 * itself, so the idle lock is a plain Node timer.
 *
 * What OpenCode does not get from pi's Bitwarden side: the clipboard (no
 * tool here copies to it) and `bw_inject` (OpenCode's shell is not pi's
 * bash, so there is no env to inject into). `bw_run` is the way to hand a
 * process a secret without the model seeing it.
 */
import { confirmWindow, forDialog, promptSecret } from "./prompt.js";
import { isSecretField, ITEM_TYPES, parseItemType } from "./import-map.js";
import {
	auditEvent,
	type BitwardenDeleteResult,
	type BitwardenEditResult,
	type BitwardenSaveResult,
	type BwHost,
	type BwState,
	type LockOptions,
	approveItem,
	approvalFor,
	createBitwardenItem,
	deleteBitwardenItem,
	editBitwardenItem,
	ensureUnlocked,
	FIELD_RE,
	findBitwardenFolder,
	listItems,
	lock as lockBw,
	newBwState,
	planCustomFields,
	runWithSecret,
	saveLocalItemToBitwarden,
	secretsToAsk,
	secretOf,
} from "./bw-core.js";
import { tr } from "./i18n.js";
import type { VaultItem } from "./types.js";

// ---------------------------------------------------------------------------
// The host
// ---------------------------------------------------------------------------

/** The plugin has no host prompt of its own; zenity/osascript/the CLI do the asking. */
const dialogs = {
	hasUI: false,
	ui: {
		input: async () => undefined,
		confirm: async () => false,
	},
};

/** How long one `bw_run` command may take before it is stopped, with what it started. */
const BW_RUN_TIMEOUT_MS = 120_000;

/** The core's view of OpenCode: its windows, and no session of its own to name. */
export function opencodeHost(signal?: AbortSignal): BwHost {
	return {
		askMasterPassword: async (askSignal) => {
			const pw = await promptSecret(
				dialogs,
				tr("Bitwarden · master password", "Bitwarden · 主密码"),
				tr("unlock the Bitwarden vault", "解锁 Bitwarden 保险库"),
				askSignal ?? signal,
				undefined,
				{ reveal: true },
			);
			if (pw) return pw;
			if (askSignal?.aborted || signal?.aborted) throw new Error("Cancelled.");
			throw new Error("Master password prompt cancelled.");
		},
		confirm: (title, message, confirmSignal) => confirmWindow(dialogs, title, message, confirmSignal ?? signal),
		sessionLabel: "opencode",
		setInterval: (tick, ms) => setInterval(tick, ms),
	};
}

/** One Bitwarden binding for the whole OpenCode process: one session key, one item cache. */
export function newOpenCodeBwState(): BwState {
	return newBwState();
}

/**
 * Lock this process's Bitwarden session: its key is dropped, and nothing of
 * it is kept. `/bw lock` is the lock the user asked for, and the sealed key
 * goes with it. A plugin instance that is merely disposed drops its own copy,
 * which the next instance finds sealed again.
 */
export async function lockBitwarden(st: BwState, signal?: AbortSignal, opts?: LockOptions): Promise<void> {
	await lockBw(st, opts?.explicit ? "user" : "dispose", opencodeHost(signal), opts);
}

/** Bitwarden's state for the status line: whether this process holds an unlocked session. */
export async function bwUnlocked(st: BwState, signal?: AbortSignal): Promise<boolean> {
	try {
		await ensureUnlocked(st, opencodeHost(signal), signal);
		return true;
	} catch {
		return false;
	}
}

// ---------------------------------------------------------------------------
// Tool results
// ---------------------------------------------------------------------------

/** A tool result in OpenCode's shape: text for the model, and details for a caller. */
export interface OcResult<T = Record<string, unknown>> {
	content: { type: "text"; text: string }[];
	details?: T;
	isError?: boolean;
}

const ok = <T extends object>(text: string, details: T): OcResult<T> => ({ content: [{ type: "text", text }], details });
/** A failure in whatever shape the tool reports, so `details` stays one type for a caller. */
const fail = <T extends object = Record<string, unknown>>(text: string, details: Record<string, unknown> = { ok: false }): OcResult<T> => ({
	content: [{ type: "text", text }],
	details: details as T,
	isError: true,
});
const said = (error: unknown): string => `Bitwarden: ${error instanceof Error ? error.message : String(error)}`;

// ---------------------------------------------------------------------------
// The tools
// ---------------------------------------------------------------------------

/** `bw_list`: Bitwarden's items, metadata only. Unlocks on first use. Reads the CLI's copy; `sync` refreshes it first. */
export async function toolBwList(st: BwState, input: { search?: string; sync?: boolean }, signal?: AbortSignal): Promise<OcResult> {
	try {
		const session = await ensureUnlocked(st, opencodeHost(signal), signal);
		let items = [...(await listItems(st, session, signal, { fresh: true, sync: input.sync === true }))];
		items.sort((a, b) => a.name.localeCompare(b.name));
		const search = input.search?.trim() ?? "";
		if (search) {
			// As bw_list in pi: the type, an SSH key's fingerprint, the name, the username and every URI.
			const query = search.toLowerCase();
			items = items.filter((i) => `${i.type}\n${i.fingerprint ?? ""}\n${i.name}\n${i.username}\n${i.uris.join("\n")}`.toLowerCase().includes(query));
		}
		const lines = items.map(
			(i) => `- ${i.name || "?"} | user: ${i.username || "-"} | type: ${i.type}${i.fingerprint ? ` | fingerprint: ${i.fingerprint}` : ""} | uri: ${i.uri || "-"} | id: ${i.id}`,
		);
		const head = `${items.length} item(s)${search ? ` matching "${forDialog(search, 60)}"` : ""}:\n`;
		return ok(head + lines.join("\n"), {
			count: items.length,
			items: items.map((i) => ({ id: i.id, name: i.name, username: i.username, uri: i.uri, type: i.type, ...(i.fingerprint ? { fingerprint: i.fingerprint } : {}) })),
		});
	} catch (error) {
		return fail(said(error));
	}
}

/** `bw_run`: one command with a Bitwarden secret in its environment; the output comes back scrubbed. */
export async function toolBwRun(
	st: BwState,
	input: { item: string; field?: string; env?: string; command: string },
	cwd: string,
	signal?: AbortSignal,
): Promise<OcResult<{ exit: number; env: string; truncated: boolean }>> {
	try {
		// Settled before any window: a request that cannot run is refused, not approved.
		const field = (input.field ?? "password").trim();
		if (field !== "privateKey" && !FIELD_RE.test(field)) {
			throw new Error(`Invalid field "${field}". Use password | privateKey | totp | code | notes | field:<name>.`);
		}
		const envName = (input.env ?? "VAULT_SECRET").trim().toUpperCase();
		if (!/^[A-Z_][A-Z0-9_]*$/.test(envName)) throw new Error(`Invalid env var name "${input.env}".`);
		if (/^(PATH|HOME|SHELL|USER|PWD|LD_.+|NODE_OPTIONS|BW_.+)$/i.test(envName)) {
			throw new Error(`Env var name "${envName}" is blocked. Pick a specific name like MYAPP_TOKEN.`);
		}
		if (!input.command.trim()) throw new Error("Command is empty.");
		// The Allow window follows bitwarden.confirm, as bw_run's does in pi: this
		// is a direct use of a secret, which is what that setting is about. The
		// core also keeps the approval from outliving the session that made it.
		const host = opencodeHost(signal);
		const approved = await approveItem(
			st,
			host,
			"run",
			tr("Bitwarden · run a command", "Bitwarden · 运行命令"),
			input.item,
			field,
			`Env:    $${envName}\n${forDialog(input.command, 300)}`,
			signal,
		);
		if (!approved) {
			return fail(`user denied running a command with "${input.item}" — do not retry`, { denied: true });
		}
		approved.assertCurrent();
		const { value, itemName } = await secretOf(approved.session, approved.item, field, signal);
		approved.assertCurrent();
		const r = await runWithSecret({ envName, value, command: input.command, cwd, timeoutMs: BW_RUN_TIMEOUT_MS, signal });
		await auditEvent("bw_run", `allow item="${itemName}" field=${field} env=${envName}`, host.sessionLabel);
		return ok(r.output, { exit: r.code, env: envName, truncated: r.truncated });
	} catch (error) {
		return fail(said(error));
	}
}

/** `bw_delete`: to Bitwarden's trash by default, for good with `permanent`. Asks every time. */
export async function toolBwDelete(
	st: BwState,
	input: { item: string; permanent?: boolean },
	signal?: AbortSignal,
): Promise<OcResult<BitwardenDeleteResult>> {
	try {
		const gone = await deleteBitwardenItem(st, opencodeHost(signal), input.item, { permanent: input.permanent }, signal);
		const where = gone.permanent ? "permanently deleted from Bitwarden" : "moved to Bitwarden's trash (restorable there for 30 days)";
		const who = gone.username ? ` (user: ${gone.username})` : "";
		return ok(`${gone.name}${who} ${where}. (${gone.id})`, gone);
	} catch (error) {
		// A denial is the user's final word on this call: the core says so in
		// its own words, and the model is told not to ask again, as every
		// other tool does.
		if (error instanceof Error && /declined the deletion/i.test(error.message)) {
			return fail(`user declined deleting "${input.item}" from Bitwarden — do not retry`, { denied: true });
		}
		return fail(said(error));
	}
}

export interface BwEditInput {
	item: string;
	name?: string;
	username?: string;
	uri?: string[];
	notes?: string;
	fields?: Record<string, string>;
	secrets?: string[];
	customFields?: Record<string, string>;
	customSecrets?: string[];
	removeCustomFields?: string[];
	folder?: string;
}

/** `bw_edit`: change one item in place — what is named changes, the rest stays. A window lists the changes first. */
export async function toolBwEdit(st: BwState, input: BwEditInput, signal?: AbortSignal): Promise<OcResult<BitwardenEditResult>> {
	try {
		// Refused before any window: a login's own secrets given a value. (The
		// core refuses the rest once the item's type is known, naming the type.)
		for (const [field, value] of Object.entries(input.fields ?? {})) {
			if (value && ["password", "totp"].includes(field)) {
				return fail(`"${field}" is a secret field: name it in \`secrets\` so the user types it in a dialog`);
			}
		}
		const host = opencodeHost(signal);
		// The folder is resolved before the window so the window can name it.
		let folderId: string | undefined;
		if (input.folder?.trim()) folderId = (await findBitwardenFolder(st, host, input.folder, signal)).id;
		const saved = await editBitwardenItem(
			st,
			host,
			{
				item: input.item,
				name: input.name,
				fields: input.fields,
				secrets: input.secrets,
				username: input.username,
				uris: input.uri,
				notes: input.notes,
				customFields: input.customFields,
				customSecrets: input.customSecrets,
				removeCustomFields: input.removeCustomFields,
			},
			{
				folderId,
				folderName: input.folder?.trim() || undefined,
				askSecret: (label, askSignal) => promptSecret(dialogs, tr("Bitwarden · new value", "Bitwarden · 新值"), label, askSignal ?? signal),
			},
			signal,
		);
		return ok(`Changed ${saved.changes} ${saved.changes === 1 ? "field" : "fields"} on the Bitwarden item "${saved.name}" (${saved.id}).`, saved);
	} catch (error) {
		if (error instanceof Error && /declined the edit/i.test(error.message)) {
			return fail(`user declined the edit — do not retry`, { denied: true });
		}
		return fail(said(error));
	}
}

/** What `bw_save` needs from the local store: one full entry, read after the user agreed. */
export type LocalReader = (name: string, signal?: AbortSignal) => Promise<VaultItem | undefined>;

/** `bw_save`: copy one local ai-vault entry into Bitwarden — created, or the item it came from updated. */
export async function toolBwSave(
	st: BwState,
	readLocal: LocalReader,
	input: { name: string; folder?: string },
	signal?: AbortSignal,
): Promise<OcResult<BitwardenSaveResult>> {
	try {
		const host = opencodeHost(signal);
		const item = await readLocal(input.name, signal);
		if (!item) return fail(`no such local entry: "${input.name}"`);
		await approvalFor("export", host.sessionLabel, signal);
		const allowed = await confirmWindow(
			dialogs,
			tr("Bitwarden · save to Bitwarden", "Bitwarden · 保存到 Bitwarden"),
			tr(
				`Copy the local entry "${forDialog(item.name)}" (${item.type}) to Bitwarden?${input.folder ? `\nFolder: ${forDialog(input.folder, 80)}` : ""}\nAn entry that came from Bitwarden updates its original item; any other is created. No secret enters the conversation.`,
				`把本地条目「${forDialog(item.name)}」(${item.type}) 复制到 Bitwarden 吗？${input.folder ? `\n文件夹: ${forDialog(input.folder, 80)}` : ""}\n来自 Bitwarden 的条目更新原条目，其余新建。密钥不会进入对话。`,
			),
			signal,
		);
		if (!allowed) {
			await auditEvent("bw.save", `deny item="${item.name}"`, host.sessionLabel);
			return fail(`user denied copying "${item.name}" to Bitwarden — do not retry`, { denied: true });
		}
		let folderId: string | undefined;
		if (input.folder?.trim()) folderId = (await findBitwardenFolder(st, host, input.folder, signal)).id;
		const saved = await saveLocalItemToBitwarden(st, host, item, signal, { folderId });
		const verb = saved.mode === "created" ? "Created" : saved.mode === "updated" ? "Updated" : "Left unchanged";
		return ok(`${verb} the Bitwarden item "${saved.name}" (${saved.id}).`, saved);
	} catch (error) {
		return fail(said(error));
	}
}

export interface BwCreateInput {
	name: string;
	type?: string;
	username?: string;
	uri?: string;
	notes?: string;
	fields?: Record<string, string | undefined>;
	secrets?: string[];
	customFields?: Record<string, string | undefined>;
	customSecrets?: string[];
	folder?: string;
}

/** `bw_create`: an item in Bitwarden directly — the model's non-secret fields, the user's typed secrets. */
export async function toolBwCreate(st: BwState, input: BwCreateInput, signal?: AbortSignal): Promise<OcResult<BitwardenSaveResult>> {
	try {
		const kind = parseItemType(input.type) ?? (input.type ? undefined : "login");
		if (!kind) return fail(`unknown type "${input.type}" — login, note, card, identity, sshkey, bankaccount, driverslicense, passport`);
		const fields: Record<string, string | undefined> = Object.fromEntries(
			Object.entries(input.fields ?? {}).map(([field, value]) => [field, value ?? undefined]),
		);
		const secrets = input.secrets ?? [];
		// Refused before any window, so the user is never asked to approve what cannot be carried out.
		for (const [field, value] of Object.entries(fields)) {
			if (value && isSecretField(kind, field)) return fail(`"${field}" is a secret field: leave it empty so the user types it in a dialog`);
			if (value && !ITEM_TYPES[kind].fields.includes(field)) {
				return fail(`"${field}" is not a field of a ${kind}. Its fields: ${ITEM_TYPES[kind].fields.join(", ") || "(none; use notes)"}.`);
			}
		}
		if (!input.name.trim()) return fail("the item needs a name");
		let toAsk: string[];
		let planned: ReturnType<typeof planCustomFields>;
		try {
			toAsk = secretsToAsk(kind, secrets);
			planned = planCustomFields(input.customFields, input.customSecrets);
		} catch (error) {
			return fail(said(error).replace(/^Bitwarden: /, ""));
		}
		const host = opencodeHost(signal);
		const shown = [
			...(input.username ? [`Username: ${forDialog(input.username, 60)}`] : []),
			...Object.entries(fields).filter(([, v]) => v).map(([f, v]) => `${f} ${isSecretField(kind, f) ? "••••" : forDialog(v as string, 120)}`),
			...toAsk.map((f) => `${f} ••••`),
			...planned.fields.map((f) => `${f.name} ${forDialog(f.value, 120)}`),
			...planned.hidden.map((name) => `${name} ••••`),
			...(input.uri ? [`URI: ${forDialog(input.uri, 120)}`] : []),
			...(input.notes ? [`Notes: ${forDialog(input.notes, 120)}`] : []),
		];
		const folder = input.folder?.trim();
		const allowed =
			(await approvalFor("create", host.sessionLabel, signal)) === "allow" ||
			(await confirmWindow(
				dialogs,
				tr("Bitwarden · create item", "Bitwarden · 新建条目"),
				tr(
					`Create the ${kind} "${forDialog(input.name)}" in Bitwarden?${shown.length ? `\n${shown.join("\n")}` : ""}${folder ? `\nFolder: ${forDialog(folder, 80)}` : ""}\n\nA window opens next for each hidden field. Nothing enters the conversation.`,
					`在 Bitwarden 新建${kind}「${forDialog(input.name)}」吗？${shown.length ? `\n${shown.join("\n")}` : ""}${folder ? `\n文件夹: ${forDialog(folder, 80)}` : ""}\n\n接下来每个隐藏字段弹一个窗口。密钥不会进入对话。`,
				),
				signal,
			));
		if (!allowed) {
			await auditEvent("bw.create", `deny item="${forDialog(input.name, 80)}"`, host.sessionLabel);
			return fail(`user denied creating "${input.name}" in Bitwarden — do not retry`, { denied: true });
		}
		let folderId: string | undefined;
		if (folder) folderId = (await findBitwardenFolder(st, host, folder, signal)).id;
		const saved = await createBitwardenItem(
			st,
			host,
			{
				name: input.name.trim(),
				type: kind,
				fields: fields as Record<string, string>,
				secrets,
				customFields: input.customFields as Record<string, string>,
				customSecrets: input.customSecrets,
				username: input.username,
				uris: input.uri ? [input.uri] : [],
				notes: input.notes,
			},
			{
				folderId,
				askSecret: (label, askSignal) =>
					promptSecret(dialogs, tr("Bitwarden · new item", "Bitwarden · 新条目"), label, askSignal ?? signal),
			},
			signal,
		);
		return ok(`Created the Bitwarden ${kind} "${saved.name}" (${saved.id}). Secrets were typed in windows, not shown.`, saved);
	} catch (error) {
		return fail(said(error));
	}
}
