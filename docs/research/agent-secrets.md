# Secrets for AI coding agents on Linux

Research for [#18](https://github.com/QuantumDancer/k8s-hardening-test/issues/18), blocking
[#7](https://github.com/QuantumDancer/k8s-hardening-test/issues/7). Researched 2026-12-05.

**Question.** How do we hand **one** secret (the OpenTofu state-encryption passphrase for the
`pbkdf2` key provider) to `terragrunt`/`tofu` when (a) the user runs the start/stop scripts and
(b) Claude Code runs a one-off `plan` locally, on a Linux laptop, without giving the agent the
whole Bitwarden vault and without leaving the passphrase in plaintext on disk?

**Short answer.** Nothing on Linux today hides a secret from an agent that is itself allowed to
run the command that consumes it. The realistic goals are: keep the passphrase off disk in
plaintext, out of every shell's environment and out of the agent's context window, and fetch it
only for the one process that needs it. A GNOME Keyring item read by OpenTofu's `external` key
provider does that with no new services. Measured against the AWS SSO token the agent already
holds, stronger options cost more than they protect. The dedicated agent-secrets tools either
don't run on Linux (Automic Vault) or are early previews (Bitwarden Agent Access).

---

## 1. Dedicated "secrets for agents" tools

### Automic Vault (the macOS project the user remembered)

- It exists as **Automic Vault** (`av`), by Max Howell (the creator of Homebrew): repo
  [automic-vault/automic-vault](https://github.com/automic-vault/automic-vault) (Rust,
  Apache-2.0), site <https://www.automicvault.com>. Latest release 5.0.0, 2026-12-03, which ships
  only a macOS `.dmg`
  ([releases](https://github.com/automic-vault/automic-vault/releases)).
- What it does: it moves CLI credentials into the macOS Data Protection Keychain ("Secret
  Custody") and puts an *Authorization Gate* in front of each supported tool. The gate decides
  per operation, based on the verified launcher (for example Claude Code or the terminal), the
  command and its arguments, whether an operation runs automatically or needs Touch ID or iPhone
  approval. Example from the README: with Read Only access, `gh issue list` runs, `gh issue
  create` needs approval, and `gh auth token` is a "Secret Disclosure" that needs approval. It
  supports temporary 10-minute write grants per Claude Code session, and its "Blessed Scripts"
  and "Direct Secret Access" mechanisms cover arbitrary scripts
  ([README](https://github.com/automic-vault/automic-vault#readme)).
- **Linux status: not supported.** The README states "Requires macOS 14.4 or later", and the
  design depends on Keychain, TCC, Hardened Runtime and code signing. Linux exists only as the
  open issue [#198 "Headless Linux support"](https://github.com/automic-vault/automic-vault/issues/198)
  (opened 2026-08-25 by the maintainer, no milestone). The issue proposes a secrets daemon, short-lived
  secret fetches by "isotopes" (Automic Vault-compatible builds of supported CLIs), and approvals
  on the iPhone app. It calls the work "Not a trivial ask", and the maintainer's latest comment
  says how secrets would reach the Linux machine is still open. Two caveats: it targets
  *headless* Linux, not a desktop laptop, and it has no date. A third-party search snippet
  claimed Linux and Windows are "public milestones". The repository has no such milestones, so
  treat that claim as unverified.

### Bitwarden Agent Access (`aac`)

- An official Bitwarden project: [bitwarden/agent-access](https://github.com/bitwarden/agent-access),
  announced in Bitwarden's blog post
  [How Bitwarden helps secure agentic AI access to your credentials](https://bitwarden.com/blog/how-bitwarden-helps-secure-agentic-ai-access-to-your-credentials/)
  (2026-05-05). The post describes it as alpha and says "use sample data". The README says "early
  preview stage. APIs and protocols are subject to change."
- **It has a Linux build** (`aac-linux-x86_64.tar.gz`). The latest release is v0.11.0,
  2026-03-21, although the repo was still being pushed to in 2026-12.
- How it works: the user runs `aac listen`, which drives the Bitwarden CLI (`bw`) and unlocks the
  vault *inside that listener*. The agent side pairs with it once and then runs `aac run --id
  <item> --env TF_VAR_x=password -- <cmd>`, which injects the item's fields into one child
  process's environment. The listener asks the user to approve each credential request, and the
  approval is cached per (device, query) for a time window (`ApprovalCache` in
  [`listen.rs`](https://github.com/bitwarden/agent-access/blob/main/crates/ap-cli/src/command/listen.rs)).
  Traffic is end-to-end encrypted (Noise) over a WebSocket **relay**. The relay cannot read
  payloads, but it sees metadata and can deny service
  ([protocol-v0.md](https://github.com/bitwarden/agent-access/blob/main/protocol-v0.md), status
  "draft").
- Fit: this is the closest match to "Bitwarden, scoped to one item, with a human in the loop". It
  is not ready to depend on yet: a preview protocol, a relay dependency for a purely local use,
  and a listener process that holds an unlocked vault for its lifetime. Not verified: which relay
  the CLI uses by default, and whether that listener's `bw` session token can be read by other
  same-user processes (see §3 on `/proc/<pid>/environ`).

### Other agent-secret tools found (not evaluated in depth)

A search turns up a crowd of small, mostly single-maintainer projects aimed at macOS: `tsm`,
Locksmith (Keychain support is macOS-only), keyshroud, NoxKey ("not cross-platform"), Svault and
Authsia, plus several third-party Bitwarden/Vaultwarden MCP servers. Bitwarden's own MCP server
is a separate thing and gives the agent vault-wide CLI access. None of these has the maturity or
Linux focus to justify adopting it for one passphrase. Their claims were not checked against
their source.

### fnox (with mise): broker, not a vault

[fnox](https://fnox.jdx.dev) (by the author of mise, v1.51.0, 2026-12-02) resolves secrets from a
provider and injects them into **one child process** with `fnox exec -- <cmd>`. Relevant facts
from its docs ([running commands](https://github.com/jdx/fnox/blob/main/docs/guide/running-commands.md),
[mise integration](https://github.com/jdx/fnox/blob/main/docs/guide/mise-integration.md),
[MCP](https://github.com/jdx/fnox/blob/main/docs/guide/mcp.md),
[security](https://github.com/jdx/fnox/blob/main/docs/guide/security.md)):

- Providers include `keychain` (on Linux it talks to the Secret Service directly over D-Bus),
  `bitwarden` (needs an unlocked `BW_SESSION`, which rules it out here), `bitwarden-sm` (via
  `bws` and an access token), `age`, `password-store`, `yubikey` and others.
- Task scoping in mise: wrap each task's command (`run = "fnox exec -- ..."`), and set
  `env = "exec"` so secrets are never loaded into the interactive shell.
- `--redact` replaces secret values with `[REDACTED]` in **piped** output only. The docs say
  plainly: "Redaction is not a sandbox". It does not catch base64 or other transformed values.
- `fnox mcp` can give an agent an `exec` tool without `get_secret`, so the value stays out of the
  model's context "in normal use", but the docs say this is "**not** isolation". `fnox proxy` (a
  credential proxy that swaps placeholders for real values in HTTP requests) does not apply here:
  the passphrase is used locally by `tofu` and never travels in an API call.

fnox is a reasonable choice if the project collects several secrets later. For one passphrase it
adds a tool and a config file without adding any isolation.

## 2. Scoped Bitwarden options

- **Password Manager CLI (`bw`).** There is no per-item scoping. `bw unlock` yields a
  `BW_SESSION` that decrypts the whole vault. Out, as the ticket already concludes.
- **Bitwarden Secrets Manager (`bws`)** is a separate product attached to an *organization*.
  The [plans page](https://bitwarden.com/help/secrets-manager-plans/) lists the Free tier as "Up
  to 2 users", "Up to 3 projects" and "Up to 3 machine accounts", with unlimited secrets
  ([FAQ](https://bitwarden.com/help/secrets-manager-faqs/)). A personal user creates a free
  organization and enables Secrets Manager on it.
  - Scoping: a *machine account* is granted **Can read** or **Can read, write** on specific
    projects ([machine accounts](https://bitwarden.com/help/machine-accounts/)). An *access
    token* authenticates as that machine account only. It is shown once, can expire (default
    "Never"), and can be revoked. After revocation, an already authenticated client "may keep
    retrieving secrets for up to an hour"
    ([access tokens](https://bitwarden.com/help/access-tokens/)).
  - CLI: `BWS_ACCESS_TOKEN` or `--access-token`. `bws run -- '<cmd>'` injects a project's secrets
    as env vars into one child (`--project-id`, `--no-inherit-env`; the docs note it "does not
    create a sandbox"). `bws secret get <id>` returns JSON. By default `bws` caches an encrypted
    auth state under `~/.config/bws/state`
    ([Secrets Manager CLI](https://bitwarden.com/help/secrets-manager-cli/)).
  - What this buys: blast radius narrowed from the whole vault to one read-only project, plus
    revocation. What it doesn't: the access token is itself a long-lived bearer secret that has to
    sit somewhere on the laptop (back to §3), and anything that can read the token can read the
    passphrase. It also adds a network dependency to every `plan`.

## 3. Linux-native stores: how they scope access between same-user processes

The common thread: **Linux has no per-application identity inside one user session**, unlike
macOS TCC and Keychain ACLs, which Automic Vault builds on. Every store below is readable by any
process running as the user while it is unlocked or available. The useful differences are
at-rest encryption, lifetime, and whether reading needs a human.

| Store | At rest | Same-user processes | Notes |
| --- | --- | --- | --- |
| **Secret Service / GNOME Keyring** (`secret-tool`) | Encrypted with the login password | Any process on the session D-Bus can read any item in an unlocked collection | GNOME's [Security FAQ](https://wiki.gnome.org/Projects/GnomeKeyring/SecurityFAQ) and [Security Philosophy](https://wiki.gnome.org/Projects/GnomeKeyring/SecurityPhilosophy) state this explicitly and call per-app isolation inside a session "security theater". Red Hat treats [CVE-2018-19358](https://access.redhat.com/security/cve/CVE-2018-19358) as not-a-bug for the same reason. Running here already (`org.freedesktop.secrets` owned by `gnome-keyring-daemon`). |
| **Kernel keyring** (`keyctl`) | Memory only, gone at reboot | The user keyring is per-UID, and the *user* permission set applies to any caller with the same filesystem UID ([keyrings(7)](https://man7.org/linux/man-pages/man7/keyrings.7.html)) | Supports an expiry (`keyctl timeout`), which makes it a good short-lived cache in front of a persistent store. It is not a store on its own. |
| **`systemd-creds --user`** (systemd ≥ 256; v259 here) | Encrypted with the host key and/or TPM2, bound to UID and machine-id | "may only be decrypted from the specified user's context" ([systemd-creds(1)](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html)). **Experiment:** `systemd-creds encrypt --user` then `decrypt --user` round-tripped a dummy value with no prompt. | Protects against copying the file to another machine or reading a stolen disk. Adds nothing against same-user processes. |
| **`pass`** (gpg) | Encrypted | While `gpg-agent` has the key cached (default 600 s, max 2 h, per [Agent Options](https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html)), any same-user process can decrypt | Behaves like a keyring with a timeout. |
| **`age` / `sops` file** | Encrypted | Depends on where the identity lives: a plaintext identity file is no better than a plaintext secret. A passphrase identity needs a TTY, which the agent's Bash tool lacks. | With [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) and a PIV touch policy of "always", **every decrypt needs a physical touch**. That is the only option here with a per-use human gate. `sops` adds nothing for a single value. |

Two more Linux facts matter for any approach that puts the secret in a process's environment:

- `/proc/<pid>/environ` sits behind a `PTRACE_MODE_READ` check. Yama's `ptrace_scope` only
  restricts `PTRACE_MODE_ATTACH` and `PTRACE_TRACEME` ([ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)),
  so a same-user process can normally read another's environment. On this laptop
  `kernel.yama.ptrace_scope = 0`, so a same-user process can even attach to another and read its
  memory.
- So "inject into one child only" (`bws run`, `fnox exec`, `aac run`, a wrapper exporting
  `TF_VAR_...`) narrows *accidental* exposure: other shells, logs, the agent's context. It is not
  a boundary against a process the user already runs, and the agent is one.

## 4. How the passphrase gets into OpenTofu

From the [state encryption docs](https://opentofu.org/docs/language/state/encryption/):

- `pbkdf2` needs `passphrase` (at least 16 characters) **or** `chain = key_provider.<other>`. The
  `passphrase` can be a `sensitive` variable (`var.x`, so `TF_VAR_x` works), and the whole
  encryption block can also come from the `TF_ENCRYPTION` env var.
- The **`external` key provider** runs a command (`command = ["./script", "arg"]`). The command
  prints a protocol header, reads metadata on stdin, and prints JSON with a base64
  `encryption_key` (plus `decryption_key` when decrypting). The docs say it can be chained into
  `pbkdf2` to fetch the passphrase from an external program. It was added in **OpenTofu 1.10.0**:
  the `internal/encryption/keyprovider/external` package is in `v1.10.0` and absent from `v1.9.0`.
  Current release is v1.13.11. Reference examples: the
  [shell example](https://github.com/opentofu/opentofu/blob/main/website/docs/language/state/examples/encryption/keyprovider-external-provider.sh)
  and the [output schema](https://github.com/opentofu/opentofu/blob/main/internal/encryption/keyprovider/external/protocol/output.schema.json).

The external provider matters most here. **`tofu` fetches the secret itself, only when it needs
it**, so the passphrase never enters an env var, a shell, the agent's context or a terragrunt
config. The same mechanism serves both the user's scripts and the agent's `plan`.

## 5. Claude Code specifics

- **Environment inheritance.** Bash commands, hooks and stdio MCP servers inherit Claude Code's
  environment. Whatever is exported in the shell that launched `claude` reaches every command the
  agent runs. Settings `env` entries are written into that environment too
  ([env vars](https://code.claude.com/docs/en/env-vars)).
  `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` strips credentials, recognized "by its variable name or its
  value", from subprocess environments. On Linux it also forces every command into the sandbox.
  `CLAUDE_CODE_MCP_ALLOWLIST_ENV=1` gives stdio MCP servers a baseline environment only.
- **Sandbox** ([sandboxing](https://code.claude.com/docs/en/sandboxing)): bubblewrap plus a seccomp
  filter. By default **reads are not restricted** ("still allows reading credential files" such
  as `~/.aws/credentials`). Writes are limited to the working directory. `sandbox.credentials.envVars`
  with `mode: deny` unsets named variables, `sandbox.credentials.files` denies files, and
  `filesystem.denyRead` restricts reads. The seccomp filter **blocks creating `AF_UNIX` sockets**
  ([sandbox-runtime README](https://github.com/anthropics/sandbox-runtime#readme)), so a sandboxed
  `secret-tool`, and therefore a sandboxed `tofu` using the external provider, cannot reach the
  D-Bus Secret Service. Workarounds are an `excludedCommands` entry for the `terragrunt`/`tofu`
  invocation (matched on command text, so it runs unsandboxed) or `allowUnixSockets` for the
  session bus, which exposes the whole bus and is worse.
  Not verified: whether the sandbox's nested namespaces get their own session keyring, which
  would decide whether `keyctl` reads work inside the sandbox.
- **Current state of this project.** `.claude/settings.local.json` sets `sandbox.enabled: false`,
  overriding the user-level `enabled: true`. Today the agent's Bash runs unsandboxed and could
  reach the keyring, `~/.aws/sso/cache` and `/proc`. This was observed: from this agent,
  `secret-tool lookup` reached the bus (exit 1 = no such item), and `~/.aws/sso/cache` was
  readable.

## 6. Threat model: compare with the AWS SSO token

- The agent already reads `~/.aws/sso/cache`. That token lets the AWS CLI "retrieve AWS
  credentials for the IAM role" on demand
  ([CLI SSO](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html)) for the
  whole IAM Identity Center session, which defaults to 8 hours and can be configured up to 90
  days ([session duration](https://docs.aws.amazon.com/singlesignon/latest/userguide/user-interactive-sessions.html)).
  With the platform role, that is live control of the AWS account. Most of what the state file
  describes, the agent could read or change directly through the API.
- The state passphrase protects **state at rest**: a stray copy, a backup, an accidental commit,
  a stolen disk. Its job is not to keep the state from an agent that is supposed to run `plan`.
  An agent allowed to run `tofu plan` can always get at the plaintext state (`tofu show`,
  `tofu state pull`) whatever mechanism supplies the key.
- So the proportionate bar is the one the ticket set: no plaintext on disk, no whole-vault
  session, no passphrase in ambient env or in the model's context. A per-use human gate (YubiKey
  touch, `aac` approval) is a real step up only for a passphrase that is worth more than the AWS
  token sitting next to it, and this one isn't.

## Recommendation

1. **Source of truth:** keep the passphrase as an item in the personal Bitwarden vault, for
   backup and human recovery only. Nothing automated touches `bw`.
2. **On the laptop:** copy it once into GNOME Keyring, which is already running and unlocked at
   login:
   `secret-tool store --label='k8s-hardening-test tofu state' service k8s-hardening-test key tofu-state-passphrase`
   (it prompts, so the value doesn't go into history). This is encrypted at rest. It is readable
   by same-user processes, which is the same exposure class as `~/.aws/sso/cache`.
3. **Delivery:** use the OpenTofu **`external` key provider chained into `pbkdf2`** (OpenTofu
   ≥ 1.10). A small committed script runs `secret-tool lookup service k8s-hardening-test key
   tofu-state-passphrase`, base64-encodes the result and prints the protocol JSON. The start/stop
   scripts and the agent's `plan` then work identically, with no `TF_VAR_`/`TF_ENCRYPTION` export
   anywhere and nothing for redaction to catch. If the external provider proves awkward, the
   fallback is a wrapper that runs `TF_VAR_state_passphrase="$(secret-tool lookup ...)" terragrunt
   "$@"` for that one child only. It is less tidy because the value then sits in that process's
   environment.
4. **Claude Code:** keep the passphrase out of the environment `claude` is launched from. If the
   sandbox is re-enabled (worth doing, see open points), add the exact terragrunt invocation to
   `excludedCommands` rather than opening the D-Bus socket.
5. **Don't adopt now:** Bitwarden Secrets Manager (it moves the problem to a bearer token stored
   in the same keyring, and adds an org and a network dependency; reconsider if CI or a second
   machine needs the passphrase), Automic Vault (macOS only), Bitwarden Agent Access (preview,
   relay). fnox/mise is optional sugar if more secrets show up.
6. **Optional upgrade** if the passphrase ever protects something worth more than the AWS
   session: an age file encrypted to a YubiKey with touch policy "always", decrypted by the
   same external-provider script. That gives a physical touch per `plan`.

## Open points

- **Prototype the external provider chain.** Check that `chain` from `external` into `pbkdf2`
  uses the decoded bytes as the passphrase (and enforces the 16-character minimum), and that
  `tofu` calls it on every command that touches state, including under terragrunt. Decide whether
  #7 starts with this or with `var.passphrase`. Switching later means a key-rotation migration
  unless the derived key comes out identical, which is not verified.
- **Sandbox re-enablement.** This project's `.claude/settings.local.json` disables the sandbox,
  which also turns off the user-level setting. That decision belongs to the user, separate from
  this ticket.
- **Bitwarden Agent Access maturity.** Watch for a stable protocol, a self-hostable or local relay
  mode, and documentation of how the listener protects its `bw` session. It would then be the
  Bitwarden-native answer.
- **Automic Vault on Linux.** Track [issue #198](https://github.com/automic-vault/automic-vault/issues/198).
  Even once it lands, it targets headless Linux, and it can't use the macOS mechanisms (TCC,
  code-signing identity) that give it per-app gates.
- **Does the user have a YubiKey?** This decides whether the optional per-use gate is available.
- **Minor discrepancy:** the installed flatpak `com.bitwarden.desktop` reports version 2026.11.0,
  not 2026.11.1. Not relevant to the recommendation.
- **Hardening note:** `kernel.yama.ptrace_scope` is `0` here, so any same-user process can attach
  to any other and read its memory. Setting it to `1` is a cheap, general improvement, separate
  from this ticket.
