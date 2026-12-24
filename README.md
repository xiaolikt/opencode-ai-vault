# opencode-ai-vault

OpenCode plugin for [`ai-vault`](https://github.com/xiaolikt/ai-vault): one encrypted store per machine
(`~/.ai-vault`), shared by OpenCode, pi, omp and every other agent on the machine. Import a password once and no
agent has to ask for it in chat again.

The store, its encryption and the desktop dialogs are the `ai-vault` Rust CLI. This package only adds tools and two
commands, `/vault` and `/bw`, to OpenCode. The master password and every hidden field are typed into a desktop window
(zenity on Linux, the CLI's dialog program on Windows, osascript on macOS); they never travel through the
conversation.

## Install

```sh
npm i -g @xiaolikt/ai-vault   # the CLI and its prebuilt binary (once per machine)
```

Then add the plugin to `~/.config/opencode/opencode.json`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["opencode-ai-vault"]
}
```

OpenCode installs the npm package itself; `/reload` picks it up without restarting. The plugin depends on
`@xiaolikt/ai-vault`, so the CLI is also installed beside it if you skip the global install.

First run on a machine: `/vault init` (two windows ask for the new master password). After that the store is
unlocked on demand, and every agent on the machine shares it.

## Tools

| Tool | What it does |
|---|---|
| `vault_status` | Unlock state, entry count, unlock policy, remaining read grants. Never returns secrets. |
| `vault_list` | Entry metadata only: name, type, username, URIs. |
| `vault_get` | Read one entry by exact name. The user approves in a window (see `vault.confirm`); a denial is final. |
| `vault_fill` | Fill a local or Bitwarden login password into an OpenCode Browse MCP tab through the local `browse` CLI, without submitting or returning the password. |
| `vault_add` | Create or update an entry. The model supplies name, type and non-secret fields; each secret field is typed by the user in a window. |
| `vault_import` | Import an unencrypted Bitwarden JSON export. |
| `vault_init` | Create the store (once per machine). |
| `vault_lock` | Drop this process's session token and grants. |
| `vault_audit` | Recent audit lines: who asked for what. Never returns secrets. |
| `vault_settings` | Show or change machine-wide settings. Changes need the master password. |
| `bw_list` | Bitwarden items: name, username, type, URI, id. Metadata only. Unlocks Bitwarden on first use. Search covers every URI, an SSH key's fingerprint and the type; `sync: true` syncs first. |
| `bw_run` | Run one command with a Bitwarden secret in its environment (`$VAULT_SECRET`); the output comes back scrubbed. `field: privateKey` hands over an SSH key, LF-terminated. One Allow window per command unless `bitwarden.confirm` is off or the resolved item ID is listed in `bitwarden.allowIds`. |
| `bw_create` | Create a Bitwarden item directly: the model's non-secret fields, each secret typed by the user in a window. Confirmation follows `bitwarden.confirmCreate` (on by default). |
| `bw_save` | Copy one local entry into Bitwarden — created, or the item it came from updated. |
| `bw_edit` | Change one Bitwarden item in place: only what you name changes, the rest stays; confirmation follows `bitwarden.confirmEdit` (on by default) and a window lists every change first. |
| `bw_delete` | Delete a Bitwarden item: to its trash by default, for good with `permanent: true`. Asks every time. |

Entry types: `login`, `note`, `card`, `identity`, `sshkey`, `bankaccount`, `driverslicense`, `passport`.

Secret fields (`password`, `code`, `number`, `privateKey`, `pin`, `ssn`, …) cannot be passed to `vault_add`; the
call fails instead of putting a secret into the transcript.

### Filling a login in Browse MCP

OpenCode Browse is how the agent drives a browser. After taking a Browse snapshot, call `vault_fill` with the
entry name, the numeric Browse tab id, the password input's `ref` from that snapshot, and the exact trusted
origin:

```json
{ "name": "Example", "tab": 123, "ref": "e12", "origin": "https://login.example.com" }
```

For live Bitwarden, add `"source": "bitwarden"` and use the Bitwarden item ID from `bw_list` as `name`. The
plugin pipes the password over stdin to `~/.local/bin/browse` (or the absolute path in `AI_VAULT_BROWSE_BIN`),
on the same relay Browse MCP uses. Only visible, editable top-level password inputs on HTTPS (or HTTP on
loopback) are filled. The current page origin is rechecked in the same operation as the write and must match a
saved URI on the entry; an entry with no URI asks for a separate one-time approval. The password never enters a
tool result, the conversation or the clipboard, and `vault_fill` never submits the form — submit separately
with Browse after it succeeds. Avoid using it on untrusted pages or while recording your screen.

## Command

```
/vault                     help
/vault status              unlock state, entry count, policy, grants
/vault list                entry metadata
/vault get <name>          read one secret (approval window)
/vault add [name]          add an entry (secrets typed in windows)
/vault import <file>       import a Bitwarden JSON export
/vault init                create the store
/vault lock                drop this session's token and grants
/vault audit [n]           recent audit lines
/vault settings [key val]  show or change settings

/bw                       Bitwarden: unlock state
/bw list                  list the items (metadata only)
/bw lock                  drop this process's Bitwarden session key, and the sealed copy
```

## Security model

- **Approval is a window, not a chat message.** Unlocking asks for the master password; `vault_get` asks again
  unless `vault.confirm` is off (the default, as in pi/omp) — in that mode the unlock is the approval and every
  read is still written to the audit log. Turn the per-read window on with:

  ```
  /vault settings vault.confirm true
  ```

  `bw_run` and `vault_fill` with `source: "bitwarden"` are direct uses of a Bitwarden secret, so they follow
  `bitwarden.confirm` in the same way (on by default; turn it off with `/vault settings bitwarden.confirm false`,
  which needs the master password). `bw_create` and `bw_edit` follow `bitwarden.confirmCreate` and
  `bitwarden.confirmEdit` (both on by default). `bw_save` and `bw_delete` always ask. With
  `bitwarden.confirm` on, `bitwarden.allowIds` is a comma-separated list of full Bitwarden item UUIDs exempt
  from direct-use confirmation (`none` clears it); names never match. Changing policy or exemptions needs the
  master password. After updating, check `ai-vault audit` for local decisions and the plugin's `approval` lines
  in `~/.bw/pi-extension/audit.log`.

- **No secrets in prompts.** Hidden fields are collected by windows. `vault_get` returns the value to the model by
  design, so prefer using it directly instead of printing it.
- **Tool output is scrubbed as it leaves the tool.** A value handed to a command by `bw_run` (and its base64, URL
  and hex forms) is masked if another tool prints it back — the shell reading a file or a variable, a read tool
  showing what was written. A whole OpenSSH private key block is redacted on its own as `[BW_SCRUBBED:SSH]`, in
  the shell's output even before anything has been injected. Only `vault_get` is left as it is: it is the one tool
  that returns a value by design.
- **One token per OpenCode process**, signed with the store's host secret (`<store>/.host`, mode 0600). Other
  processes cannot use a token they find on disk without that secret.
- **Unlock policy** is machine-wide (`vault.unlock`: `never` / `time` / `every`; `vault.hours` for `time`).
  Unlike pi/omp, this plugin does not advertise host UI, so a call that needs a window and cannot open one fails
  with `needs-ui` instead of silently falling back to a terminal prompt.
- **Lock** drops this process's token and grants; the store itself stays encrypted on disk.
- **The sealed Bitwarden key is the machine's.** With `bitwarden.unlock = never`/`time` an unlock is sealed for
  the next plugin instance. One that is disposed (session end, `/reload`) drops only its own session key, and the
  next instance opens no password window. `/bw lock` takes the sealed copy, so the call after it asks again.
  Before a password window opens, the audit (`~/.bw/pi-extension/audit.log`) says why the sealed key was not
  used (`unlock … sealed-key-miss …`, as in pi-ai-vault's README).

## Environment

| Variable | Meaning |
|---|---|
| `AI_VAULT_DIR` | Store directory (default `~/.ai-vault`). |
| `AI_VAULT_BIN` | Path to an `ai-vault` binary. Point it at the executable, not an npm wrapper. Normally unset. |
| `AI_VAULT_BROWSE_BIN` | Absolute path to the local `browse` CLI used by `vault_fill`. Defaults to `~/.local/bin/browse` (`browse.exe` on Windows); PATH is never searched. |
| `AI_VAULT_LANG` | `en` or `zh` for CLI messages and windows. |

## Troubleshooting

- **`needs-ui: …` / no window opens** — there is no usable display (SSH, WSL without an X server, a headless
  session). Unlock on the desktop once, or set the policy so a live session is reused.
- **`local vault is locked`** — the token expired (`vault.hours`) or the store was locked elsewhere. Call
  `vault_list` to unlock again.
- **`another password window is already open for this store`** — answer or close the existing window first.
- **`the store already exists`** — `vault_init` is for a fresh machine; use `/vault unlock` (any call that needs
  the store asks for the password).
- **`ai-vault CLI not found`** — `npm i -g @xiaolikt/ai-vault`, or set `AI_VAULT_BIN` to a compiled binary.

## Development

```sh
npm install
npm run typecheck
AI_VAULT_DIR=/tmp/avtest PATH="$PWD/test/fakebin:$PATH" DISPLAY=:98 FAKE_PW='test passphrase' bun test/flow.ts
bun test/fill.ts
```

`test/fakebin/zenity` replaces the real zenity so the smoke test never opens a window.

The host-agnostic modules (`cli.ts`, `prompt.ts`, `settings.ts`, `types.ts`, `import-map.ts`, `i18n.ts`, `bw-core.ts`, `browse.ts`, `scrub.ts`) come from
[`pi-ai-vault`](https://github.com/xiaolikt/ai-vault/tree/main/packages/pi-ai-vault) and are kept in sync with it;
`src/index.ts` and `src/bitwarden.ts` are the OpenCode-specific parts. The Bitwarden core asks its host for
six things (the master-password window, a yes/no window, the audit label, a timer, a lock hook) through one
interface; `opencodeHost` in `src/bitwarden.ts` is OpenCode's answer.

MIT.
