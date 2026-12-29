# dsh-tm-guard

**A zero-intervention permission gate for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (DSH) agents on macOS — active on install.** Writes that can be undone via a local git baseline or macOS Time Machine are auto-approved and automatically snapshotted; network access, package installs, process/system management, and reads of sensitive credential paths are blocked; every decision is audited — the audit log keeps everything by default, with optional automatic cleanup of the oldest records.

> Core rule: **operations that can be rolled back are allowed; operations that cannot be rolled back are denied.**

---

## Quick Start (2 minutes)

1. **Install**: `dsh plugin --profile <name> add dsh-tm-guard` (see [Installation](#installation)).
2. **Verify it loaded**: boot the profile — the console prints `[tm-guard] Loaded. Protected paths: ...` (see [Verify the install](#verify-the-install)).
3. **Protect your workspace**: defaults already protect `process.cwd()`, deny network/system operations, and block reads of 12 sensitive credential paths. To protect more directories, add `protectedPaths` to your profile's `cordis.patch.yml` ([Configuration](#configuration)).
4. **Unlock the tools you explicitly trust**: `subagent`, `workflow`, `web_search`, `web_fetch`, `skill`, ... are **DENIED by default** (classified `mixed`/`unknown`). Add the ones you trust to `extraAllowTools` in your profile's `cordis.patch.yml`. ⚠️ Never add `subagent` / `subagent_fork` / `workflow` / `job_output` — the allow-list short-circuits the classifier (see [Limitations](#limitations--honest-scope)).

> The two fields that change the experience most: `protectedPaths` (what the agent may write) and `extraAllowTools` (which tools bypass the gate). Everything else has a safe default.

## What this is — and isn't

**It is** a DSH [Cordis](https://github.com/deepseek-ai/cordis) **plugin / bundle**: an npm package (`dsh-tm-guard`) that declares `dsh.bundle.patch`, hooks DSH's `tools/pre-execute` waterfall, registers `tm_*` model tools, and injects an operating-mode system-prompt section. It installs with the official `dsh plugin add` flow and runs inside the DSH host process with the host's permissions.

**It is not:**

- a Claude Code plugin (no Claude Code plugin manifest or Claude Code hooks),
- a VS Code extension,
- a standalone CLI or product,
- **a security sandbox** (see [Limitations & honest scope](#limitations--honest-scope)).

---

## Prerequisites

- **macOS** with APFS. The plugin shells out to `/usr/bin/tmutil` and uses local APFS snapshots; there is no non-macOS support.
- **Time Machine configured** with a backup destination, and the workspace on a TM-backed volume that is **not** in Time Machine's exclusion list. Verify:

  ```sh
  tmutil destinationinfo
  tmutil listlocalsnapshots /
  ```

- **Full Disk Access** granted to the terminal/app that runs `dsh` (needed for browsable-backup restore and some `tmutil` operations), if you want automated rollback from completed backups. Local snapshot creation itself needs no sudo on normal user volumes.
- **`git` on PATH** for the primary instant rollback net (a local baseline is auto-created per writable directory; all git operations are local/offline).
- **DSH CLI installed**, matching the peer range in `package.json` — currently `@deepseek-ai/cordis >=4.0.0` and `@deepseek-ai/dsh-tools >=0.1.0-rc.1 <0.1.0 || >=0.1.0 <0.1.2-0 || >=0.1.2-0 <0.2.0-0 || >=0.2.0-0 <0.3.0-0 || >=0.3.0-0 <0.4.0-0 || >=0.4.0-0 <0.5.0-0` (covers dsh 0.1.x including `0.1.2-rc.1`, dsh 0.2.x including `0.2.0-rc.2`, dsh 0.3.x including `0.3.0-rc.5`, and dsh 0.4.x including `0.4.0-rc.1`). dsh 0.4 itself requires node `^24.22.3 || >=26.13.1`; the plugin's own `engines.node` stays `>=20`.

---

## Installation

A DSH profile installs out-of-tree bundles via `dsh plugin --profile <name> ...` (forwarded to pnpm inside the profile directory). Choose any profile name, e.g. `web` or a throwaway `tm-lab`.

### From npm (recommended)

Prebuilt `lib/` ships in the package, so no build step or build-script approval is needed:

```sh
dsh plugin --profile web add dsh-tm-guard
```

### From GitHub / source

```sh
# pnpm >=10 blocks git-dependency build scripts until you allow them.
# The package's prepare script runs its zero-dependency build (see Development).
dsh plugin --profile web add github:ChaoJie0/dsh-tm-guard
```

If the install fails on the build-script approval, add the key pnpm prints to the profile's `pnpm-workspace.yaml`:

```yaml
allowBuilds:
  dsh-tm-guard: true
```

and re-run the command. Treat that allowance as permission to run the package's code at install time on your machine; pin a commit when auditing supply chain: `github:ChaoJie0/dsh-tm-guard#<sha>`.

### Local checkout (testing)

```sh
git clone <repo> dsh-tm-guard
cd dsh-tm-guard
npm install        # no runtime deps; runs prepare → builds lib/
dsh plugin --profile tm-lab add .
# or a packed tarball: npm pack → dsh plugin --profile tm-lab add ./dsh-tm-guard-<version>.tgz
```

### Direct source overlay (development only)

Without installing, load the TypeScript source straight into a running DSH via the local overlay file (the path is machine-specific; this is the file shipped in the maintainer's checkout, **not** the bundle patch):

```sh
dsh web --patch "/abs/path/to/dsh-tm-guard/cordis.patch.local.yml"
```

---

## Verify the install

```sh
# 1. The composed tree must contain a dsh-tm-guard layer with a tm-guard row:
dsh --profile tm-lab --dump-config | grep -A2 'dsh-tm-guard'
#   # == dsh-tm-guard
#   - id: tm-guard
#     name: dsh-tm-guard

# 2. Boot the profile — the console should print:
#   [tm-guard] Loaded. Protected paths: ... Audit log: ... Deny-read paths: ...
#   [tm-guard] 首次运行基线报告已生成: .tm-guard/baseline-report.md — 请查看你的实际保护等级
dsh --profile tm-lab

# 3. Read the first-run baseline report — what THIS machine actually protects:
cat .tm-guard/baseline-report.md

# 4. In a session, the registered tools are available — ask the agent to run
#    tm_status, or call tm_audit to inspect the gate log.
```

Remove cleanly with:

```sh
dsh plugin --profile tm-lab remove dsh-tm-guard
```

---

## How it works

```
agent tool call
      │
      ▼
ctx.on('tools/pre-execute')   ← registered with prepend: runs FIRST
      │
      ├─ classify tool + parse every bash segment (chains split on ; && || |)
      ├─ static script egress scan (inspect interpreter scripts, see limits)
      ├─ check target paths against protectedPaths / denyReadPaths
      ├─ ensure a local-git baseline exists for write dirs (instant rollback)
      ├─ fail-closed health check when the git net is absent (Time Machine)
      └─ allow (checkpoint first) or deny with an audited reason
```

Three decision classes:

1. **Local, reversible** — reads; writes under `protectedPaths`; local/offline git (`init/add/commit/reset/checkout/restore/clean/stash/...`); recognized local executors. Allowed. A git baseline is ensured before the first write and an APFS snapshot is taken (throttled by `snapshotCooldownSeconds`).
2. **Irreversible / non-local** — network commands (`wget`, `ssh`, `git push/pull/clone/fetch`), package managers (`npm/pip/brew/cargo/... install`), process/system management (`kill`, `sudo`, `launchctl`, `shutdown`), subagent delegation, catastrophic patterns (`rm -rf /`). Denied. **`curl` exception:** a *strict read-only GET* that writes the response body to a local file (`curl [-sSL] https://… -o file`, or `-O/--remote-name`) is treated as a reversible **file write**, not as network egress: it is allowed when the output file is under `protectedPaths` (a git/APFS restore point is taken), inside the session workspace (a git baseline is auto-created on the first write — no manual setup), or under a temp dir (`/tmp`, `/var/tmp`, `/var/folders`); writes elsewhere are denied, and `curl` to stdout (no `-o/-O`) is denied as network. Any POST/upload, custom method, custom/header or cookie/auth credential, TLS-verification bypass, config file, proxy or referer flag makes it a normal **Denied** network command. A proxy set through an *environment variable* (e.g. `env https_proxy=http://proxy curl … -o file`) is not a command-line flag and is not inspected, so that request still takes the file-write path; control that egress with an external firewall (below). This plugin is not a network firewall — keep `denyNetwork` on and pair it with an external firewall such as LuLu (see [Limitations & honest scope](#limitations--honest-scope)) if you need outbound GETs blocked at the process layer.
3. **Sensitive reads** — anything touching `denyReadPaths`. The built-in list (see [Sensitive paths](#sensitive-paths)) covers `~/.ssh`, `~/.ssh/config`, `~/.aws`, `~/.aws/credentials`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.config`, `~/.config/gh/hosts.yml`, `~/.cursor`, `~/.codex`, `~/.claude.json`, `~/.claude`, `~/.gemini`, `~/.aider.conf.yml`, `~/.continue`, `~/Library/Keychains`, `~/Library/Cookies`, including redirection smuggling (`cat ~/.ssh/config > project/out.txt`). Denied and audited.

Anything unrecognized is denied by default (conservative). For locally executed interpreter scripts, the plugin additionally performs a **static, read-only** egress scan of the entry file, inline `-c`/`-e` code, and heredoc bodies — and follows local imports a few levels deep — flagging real outbound requests or unverifiable `eval/exec/__import__`.

**Rollback.** Local git is the primary mechanism (instant, offline, root-free, covers tracked files and files created after the baseline). Time Machine is the disaster-recovery backstop. `tm_rollback` tries, in order: (1) copy from a browsable completed TM backup (`tm-backup`, needs Full Disk Access), (2) mount the local APFS snapshot (`manual-mount`, needs root), and (3) print exact manual instructions (`manual`).

**Audit & reports.** Every allow/deny is appended to `<workspace>/.tm-guard/audit.jsonl` (tool, category, reason, target paths, snapshot id). After each agent turn with tool activity, a structured Markdown report with an independent acceptance check is written to `.tm-guard/reports/turn-<timestamp>.md`. When `autoApprove` is on (default), the plugin answers DSH approval requests with `allowed-once` for calls the prepended gate already permitted — that is what makes runs prompt-free; only pre-approved calls can reach that stage.

---

## Registered tools

| Tool | Purpose |
|---|---|
| `tm_snapshot` | Create a Time Machine local APFS snapshot checkpoint; takes a `note` label, returns the snapshot date id. |
| `tm_list_snapshots` | List available local snapshots with dates, for choosing a rollback point. |
| `tm_rollback` | Restore an explicit `path` (optionally at `snapshot_date`), or `last_operation=true` to undo the most recent write recorded in the audit log. |
| `tm_audit` | Show recent gate decisions (allow/block, category, target paths, snapshot ids); `limit`, `only_writes`. |
| `tm_status` | Print TM health/destination/snapshot count, workspace protection, gate policy, and audit-log stats. |
| `tm_backup` | Start a backup to the configured TM disk; background by default, `wait=true` blocks for a browsable restore point. |
| `tm_backup_status` | Show whether a backup is running, percent complete, and current phase. |

### First-run baseline report

On the **first** `apply()` in a workspace — detected by `.tm-guard/baseline-report.md` not existing — the plugin writes `.tm-guard/baseline-report.md` and prints one line pointing at it. The report answers the question a fresh install otherwise cannot: **what protection level am I actually in right now?**

It contains six sections, each a read-only probe of *this* machine:

| # | Section | What it reports |
|---|---|---|
| 1 | Time Machine 配置 | `tmutil destinationinfo` result, workspace TM-protection, overall TM health |
| 2 | Workspace 保护状态 | the effective writable scope, and which paths TM's exclusion list misses |
| 3 | Git baseline 可建性 | whether `git` is on PATH and the directory is already a work tree |
| 4 | denyReadPaths 实际生效项 | the effective count and the full list, with the merge semantics in force |
| 5 | 平台支持状态 | `full mode` on macOS, `limited mode` elsewhere |
| 6 | 已知残余风险 | the residual risks from [Limitations](#limitations--honest-scope), restated on your machine |

Three properties are worth stating explicitly:

- **Read-only.** The git probe runs `git rev-parse` and stops. It does **not** call `git init`, does **not** commit, does **not** create a snapshot, and does **not** touch your config. The report says so itself, and section 3 states that the baseline is created lazily at your first write. (This is why the report can be generated at load time without mutating the workspace.)
- **Generated once, kept.** Later `apply()`s do a single `existsSync` and leave the file alone — the report is a first-run *snapshot*, not a live view. If your Time Machine setup changes afterwards, the file keeps showing what was true at first run; use `tm_status` for the live answer. To regenerate, delete the file and restart the session.
- **Never fatal.** If the report cannot be written, `apply()` logs a warning and the gate loads normally. A display artifact must never stop the safety mechanism it describes.

`tm_status` echoes the path in its 【Data sources】 section, so the report is discoverable from the tool a user reaches for when something looks wrong.

### Auto-approval and its blast radius

When `autoApprove` is `true` (the default), the plugin answers DSH approval requests with `allowed-once` on your behalf — that is what makes unattended runs prompt-free. The safety argument for this is narrow and worth stating plainly:

- The `tools/pre-execute` gate is registered with **`prepend`**, so it classifies and denies *before* any other listener can raise an approval `ask`. Only operations that already passed the gate reach the approval stage.
- If another permission plugin registers earlier in the waterfall, or bypasses the gate entirely, an operation could reach that stage **without** having been checked — and it would still be auto-approved. This plugin cannot verify the ordering of plugins it does not control.

For that reason the plugin prints a startup warning whenever `autoApprove` is `true`, telling you to check the ordering if you run it alongside other permission plugins. Set `autoApprove: false` to let approval asks reach the user (or fail closed) instead.

There is one combination with **no backstop at all**: `failClosed: false` (writes are no longer blocked when no rollback net exists) together with `autoApprove: true` (the human prompt that would have caught it is auto-answered). The plugin warns specifically about this pair at startup. Keep `failClosed: true` unless you have a deliberate reason not to.

---

## Configuration

The plugin accepts a `Partial<TmGuardConfig>` on its inserted row. Users normally override fields from their own profile's `cordis.patch.yml` (later patch layers win per row; a patch replaces the whole row `config`).

| Field | Type | Default | Meaning |
|---|---|---|---|
| `protectedPaths` | `string[]` | `[process.cwd()]` | Absolute path prefixes writable by the agent. |
| `snapshotCooldownSeconds` | `number` | `30` | Min seconds between automatic pre-write APFS snapshots. `0` snapshots before every write; negative disables auto-snapshot. |
| `denyNetwork` | `boolean` | `true` | Deny classified network operations. |
| `denySystem` | `boolean` | `true` | Deny process/system-management commands. |
| `denyReadPaths` | `string[]` | credential/keychain paths listed above | Absolute or `~`-prefixed paths the agent may not read. **Additive by default**: entries are appended to the built-in list ([Sensitive paths](#sensitive-paths)), so you cannot accidentally drop the defaults by listing one path. `[]` adds nothing. |
| `denyReadPathsReplace` | `boolean` | `false` | When `true`, `denyReadPaths` **replaces** the built-in sensitive-path list instead of being appended to it. Replacement is the fail-open direction — the dropped defaults are named in a startup warning — so set this only when you are curating the whole list deliberately. |
| `extraAllowTools` | `string[]` | `[]` | Tool names that bypass classification and are always allowed. |
| `extraDenyTools` | `string[]` | `[]` | Tool names that are always denied. |
| `verbose` | `boolean` | `true` | Log every gate decision to the host console. |
| `requireTaskSnapshot` | `boolean` | `true` | System-prompt guidance requires a checkpoint before multi-step tasks. |
| `failClosed` | `boolean` | `true` | Block writes when no rollback net exists (git baseline uncreatable **and** Time Machine unhealthy). |
| `failClosedBlockReads` | `boolean` | `false` | Also block reads when the backstop is unhealthy. Left false so the agent can diagnose. |
| `turnReports` | `boolean` | `true` | Write the per-turn Markdown report + acceptance check. |
| `blockingBackupBeforeWrite` | `boolean` | `false` | Run a blocking full TM backup before each write (slow, SD-card-heavy) instead of an instant local snapshot. |
| `requireGitBaseline` | `boolean` | `true` | Require a committed local-git baseline (auto-created) for file writes. When set to `false`, the per-file recovery probe (`git=no` / `git=unsafe` classification and the forced fresh snapshot) does not run either. |
| `warnOnIgnoredDelete` | `boolean` | `false` | Advisory only. When a delete/rewrite targets a **git-ignored** file (e.g. `.env.local`) — which `git add -A` never commits, so git cannot restore it — the gate classifies that target `git=no` in the audit log and `tm_audit`, and **forces one fresh APFS snapshot before the write even inside the cooldown window**. The same forced-snapshot path applies to a tracked but **special-layout** target that a standard offline git command cannot restore (`git=unsafe`: a skip-worktree/sparse-excluded entry, a gitlink submodule directory, or an out-of-repo symlink). Set this to `true` to also `console.warn` these path(s). It **never denies the write** (ignored files are often regenerable: `node_modules/`, `build/`, `*.log`). The only default change versus older versions is snapshot *frequency*: an ignored/special-layout target bypasses the cooldown skip once. |
| `autoApprove` | `boolean` | `true` | Answer DSH approval requests `allowed-once` for calls already passed by the prepended gate. Prints a startup warning; **its safety depends on this plugin's `prepend` order** — see [Auto-approval and its blast radius](#auto-approval-and-its-blast-radius). Set false to let approval asks reach the user / fail closed. |

| `auditMaxBytes` | `number` | `0` | Per-file audit rotation threshold in **bytes** (default `0` = rotation off, the audit log keeps everything). Set a positive value (e.g. `10485760` = 10 MiB) to enable rotation: when the live `audit.jsonl` would exceed it, the current content is rotated to `.1` and a fresh file starts. See [Audit log rotation](#audit-log-rotation). |
| `auditRetainFiles` | `number` | `5` | How many rotated generations (`.1`, `.2`, …) are kept before the **oldest is physically deleted**. Total retained ≈ `auditMaxBytes × (1 + auditRetainFiles)`. |
| `auditTotalMaxBytes` | `number` | `104857600` | Optional global cap in **bytes** (default 100 MiB) across all generations; a safety net if `maxBytes`/`retainFiles` are raised. |

> **⚠️ Do NOT put `subagent` / `subagent_fork` / `workflow` / `job_output` in `extraAllowTools`.** The allow-list short-circuits classification entirely, so a whitelisted subagent tool bypasses the gate's `mixed`-category denial and can write outside `protectedPaths` without rollback coverage. Subagents are `mixed` by default and denied for exactly that reason; keep them out of the allow-list (see Limitations).

Example — your profile's `cordis.patch.yml` (the shipped bundle itself inserts a bare row; this is how a user configures it):

```yaml
- insert:
    - id: tm-guard
      name: dsh-tm-guard
      config:
        protectedPaths:
          - '/Users/you/projects'
        denyReadPaths:
          - '~/.ssh'
          - '~/.aws'
          - '~/Library/Keychains'
        snapshotCooldownSeconds: 30
        denyNetwork: true
        denySystem: true
        failClosed: true
        requireGitBaseline: true
        turnReports: true
```

### Audit log rotation

Since 0.2.6 the audit log **keeps everything by default** — rotation is off, so
an unattended machine's full history is retained. Rotation is **opt-in** for
users who prefer bounded disk usage: set `auditMaxBytes` (per-file threshold in
**bytes**, e.g. `10485760` = 10 MiB); `auditRetainFiles` is optional and
defaults to 5 generations. With 10 MiB × 5 generations the total is ≈ 50 MiB
(100 MiB hard cap).

- Rotation is **pre-append**: the triggering record lands in the fresh file,
  and `.1` is byte-for-byte the pre-rotation history.
- **The oldest generation is physically deleted** once the retained window is
  full — this is a real, intentional trade-off (0.2.4 had an unbounded log;
  0.2.5 rotated by default; 0.2.6 made rotation opt-in).
  Rollback/forensics reach back only as far as the retained window.
- Cross-process lock keeps several hosts from corrupting the same file.
- **To enable rotation** (bounded disk usage — only for users who prefer a cap
  over full history): set `auditMaxBytes: 10485760` (10 MiB); `auditRetainFiles`
  defaults to 5 if omitted.
- **To keep more history** without going unbounded, raise both, e.g.
  `auditMaxBytes: 104857600` (100 MiB) + `auditRetainFiles: 20`
  (≈ 21 × 100 MiB retained).
- Each rotation is recorded through the plugin's structured logger under the
  name `tm-guard` (visible in the host log surface; e.g. web profile:
  `/tmp/dsh-web.log`), and the current generation count is always readable via
  `tm_status` → 【Data sources】. Rotation is a normal self-healing event — it
  does not interrupt or notify you.

```yaml
config:
  auditMaxBytes: 0              # default: rotation off, keep everything
  # or
  auditMaxBytes: 10485760       # bytes per file (10 MiB, rotation on)
  auditRetainFiles: 5           # generations kept (optional, default 5)
```

---

## Sensitive paths

`denyReadPaths` is a list of **prefixes**. Every entry matches the path itself and everything beneath it, so `~/.ssh` covers `~/.ssh/id_rsa`, `~/.ssh/config` and so on. A match denies the operation whether the path is being read *or* written — the list protects credentials from being overwritten, not just read.

The built-in list ships with the plugin (source of truth: `src/sensitive-paths.ts`, exported as `DEFAULT_SENSITIVE_PATHS`):

| Group | Paths | What it protects |
|---|---|---|
| Cloud & shell credentials | `~/.ssh`, `~/.ssh/config`, `~/.aws`, `~/.aws/credentials`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.config` | Private keys, cloud CLI credentials and SSO token caches, GPG keyrings, kubeconfig bearer tokens, registry auth, plaintext HTTPS tokens. `~/.config` is the XDG base directory (`gh`, `gcloud`, `heroku`, …). |
| Agent & CLI credentials | `~/.config/gh/hosts.yml`, `~/.cursor`, `~/.codex`, `~/.claude.json`, `~/.claude`, `~/.gemini`, `~/.aider.conf.yml`, `~/.continue` | Credential stores belonging to the agent/CLI tools this plugin runs alongside — the GitHub CLI OAuth token, and the auth/session state of the Cursor, Codex, Claude Code, Gemini, Aider and Continue tooling. These are long-lived tokens for *other* execution surfaces, so an autonomous agent reading them widens its own blast radius. |
| Platform keystores | `~/Library/Keychains`, `~/Library/Cookies` | The macOS login/System keychain databases and browser session cookies. |

### Adding your own paths (additive by default)

`config.denyReadPaths` is **appended** to the built-in list, so a profile can add a project-specific secret location without weakening anything:

```yaml
- insert:
    - id: tm-guard
      name: dsh-tm-guard
      config:
        denyReadPaths:
          - '~/work/private-credentials'   # added to the defaults above
```

This is deliberate. The earlier semantics replaced the whole list, so a profile that appended one path silently dropped *every* cloud and agent credential entry — a fail-open change disguised as a small config tweak.

To replace the list outright (e.g. you curate the set yourself and want a narrower policy), set `denyReadPathsReplace: true`. The plugin then names every dropped default in a startup warning, because losing them is exactly the kind of change that should never be silent:

```yaml
      config:
        denyReadPathsReplace: true
        denyReadPaths:
          - '~/.ssh'
          - '~/.aws'
```

`denyReadPaths: []` with `denyReadPathsReplace: true` disables the restriction entirely. That is a documented opt-out — reads are then unrestricted, including of private keys, so it is only appropriate on a disposable machine with no real credentials.

---

## Platform support

The plugin probes `process.platform` at load time.

On **macOS (`darwin`)** it runs in **full mode**: local APFS snapshots, `tmutil` health checks, rollback strategies and the fail-closed Time Machine backstop are all active.

On **any other platform** there is no `tmutil`, so the plugin runs in **limited mode** rather than pretending otherwise:

- A one-line `console.error` states the platform is unsupported and that the gate is running in "no Time Machine rollback net" mode — write protection rests on the **git baseline only**.
- The gate **does not block writes** for absence of a TM net (there is none to check); the TM-health fail-closed check and every `tm_*` snapshot/rollback path are inert. The git baseline is still created and committed before writes exactly as on macOS.
- A `console.warn` restates the degradation **once per apply()** the first time a write is approved, so a long unattended run cannot forget it. It is deliberately not repeated per call — a warning that fires constantly is one users learn to ignore.
- `tm_status` reports `platform: <platform> — limited mode (no TM)` and marks TM health `N/A — no TM on this platform (git baseline is the rollback net)` instead of the misleading `UNHEALTHY — writes BLOCKED`.
- The **first-run baseline report** labels section 5 `limited mode（无 TM）`, names the git baseline as the only rollback net, and renders section 1 as "TM 不适用 … 能力限制，不是故障" — it never claims a Time Machine destination or health it cannot have. This is pinned by test: a non-macOS report must not contain `TM 已配置` or `HEALTHY ✅`.

The point of stating this loudly is that **silent degradation is the dangerous outcome in a safety tool**. Before this probe, a non-macOS user saw a handful of failing `tm_*` tools while the gate still spoke fail-closed language about Time Machine protection — easy to read as "a rollback net exists" when none did. If you need real rollback guarantees, run on macOS with Time Machine configured, or use a disposable VM/profile.

---

## Limitations & honest scope

Please read this before trusting the plugin. It raises the bar for unattended runs; it is not a proof of isolation.

- **macOS + Time Machine only.** Everything on the snapshot side depends on `/usr/bin/tmutil`, APFS local snapshots, and a configured TM destination. There is no Linux/Windows path. Local snapshot creation is sub-second, but mounting a fresh local snapshot back for command-line restore needs root or the Time Machine UI — prefer the git baseline for instant undo. On a non-macOS host the plugin still loads and still gates, but degrades to **limited mode** — see [Platform support](#platform-support).
- **Full Disk Access matters.** Without it, automated restore from completed TM backups (`tm-backup` strategy) cannot read the backup; the plugin falls back to root-required mounting or printed manual steps.
- **The static egress scan has blind spots.** It is a regex/text analysis, not execution tracing. URLs assembled at runtime, `eval(decodedBytes)`, targets hidden behind Makefiles or `cargo run`, or code in unscanned transitive files are not caught. `denyNetwork=true` also does not prevent a determined actor from using an allowed channel.
- **Programs must be system programs; the workspace is where scripts go (since 0.3.0, r16; sharpened r18–r20).** The boundary is the protected workspace, not the directory a command happens to run in — a `workdir` moves the shell, never the boundary. A segment's program is refused when it is a file inside the workspace, however the name reaches it: `./bin/tool`, `bin/tool`, `../bin/tool` from a sub-directory, an absolute path, a bare name on a PATH the command assigns (refused even before the file exists — `$PWD` and `${PWD}` in the assignment are read as the segment's own directory and `$HOME` as HOME, while a `$VAR` or a glob the text does not settle refuses every bare name rather than guessing, since the shell, not the text, would then decide what runs; and such an entry is read both as spelled and through any link it is, so an outside directory that is a link onto a directory this command filled — or that sits anywhere under one it made or filled, including a link the same command makes and the copy it sends to that link's target — refuses bare names too; and after an unpack or a tree crosses the boundary (a copy in from outside, or a copy out to a directory a PATH entry names), a bare name is settled only when it still lands in a system directory the gate trusts, so a directory the command produced earlier in PATH — read as spelled, as what a link opens, and as the target a link that dangles here names — refuses it even when `/usr/bin` behind it would be the winner, while `tar -xzf pkg.tgz -C sub && cat sub/README` still works because `cat` is `/usr/bin/cat`, as does an entry that does not exist yet — with `outer -> o`, `tar -xzf link.tar -C o && PATH=outer cat` is refused, because the archive, not the text, decides what `outer` holds (r76) — and on a PATH the command does **not** assign, the shell's own rule holds instead, so an inherited `node_modules/.bin` refuses a name only when a file of that name is really there; `npm run` prepends exactly such a directory, and refusing every bare name inside it would deny `cat`, `git` and `echo` in every npm script), a file the same command created, copied, extracted, `chmod`'d executable in any spelling (`+x`, `u=rwx`, octal) or linked under another name, `perl -S`/`ruby -S` (PATH picks the script). Identity is checked, not only spelling: a PATH winner that is a symlink is judged by what it opens, so a link onto a workspace file — or onto a hard link of one, or a link that dangles now and is filled in by this same command — is refused; a program file with **more than one link** is refused wherever the gate resolves that name — on a PATH the command assigns, an explicit path, or a bare name in the directory it runs in (an entry on a PATH the command does **not** assign is the inherited environment and is not scanned; see the residuals below), and an explicit path to it is judged by its directory's mode bits rather than by the directory's name; and `ln`, `cp -l` and `cp -s` cannot carry a workspace file's inode to a path outside the workspace — every source is judged, and the one-operand form (`cd outside && ln W/file`) counts, because it links into the current directory under the source's own name; the landing is judged after every component, so a directory in the middle that is a link out of the workspace refuses it even when the name is spelled inside (a link that stays inside is the workspace's own business, and running it later in the same command is refused). An empty PATH component counts as the current directory, as in the shell, and a `PATH=` segment carries forward. A directory counts as the system's only if **root** owns it, it is not a link to another directory, and no group or other write bit is set — a directory this user owns is one this user can make writable at will, and an ACL can grant a write the mode bits do not show, so neither is trusted: `/opt/homebrew/bin` is owned by the user on a stock install, so a link planted there is judged like any other (verified by planting a hard link named `cat` there and removing it). Interpreters still run the workspace's own code: `node script.mjs`, `python3 tool.py`, `bash build.sh` pass, with the script scanned as a file. The writing side is absolute: a command that creates any name inside a PATH entry that sits inside the workspace is refused outright — by a link, a copy, a redirection, `mkdir`, or an archive unpacked there, however the path is spelled (relative, `..`, through a link, or with `$PWD`/`$HOME`/`~`/`~+`; a name spelled `~-`, `~user` or `$OLDPWD` is refused outright in any segment — an unpacker's `-C` writes too — since none of those directories is readable here), and a directory that merely *contains* the entry is refused for an archive or a moved/copied tree (mv needs no flag to move one) that comes from outside the workspace once the source is resolved, however that source is spelled, or that comes from inside but carries any link at all, or a file with more than one link (a copy keeps the link and copies the shared content, so what it carries is a name the tree does not own, and the same command can swap that name after the copy; only a tree of plain files and directories is copied onto a directory that holds a PATH entry, and only where none of its members lands on the entry itself (names are compared the way the filesystem compares them: case, Unicode normalisation and compatibility forms such as the long s do not make a different name on macOS; this holds for the destination of the copy as well as for what the tree carries, so `cp -R plain/. Node_Modules` is refused like `cp -R plain/. node_modules`, and a destination the same command creates as a link is judged by where that link lands, so `ln -s node_modules link && cp -R plain/. link` and `ln -s node_modules link && tar -xzf pkg.tgz -C link` are refused too; a destination that is a link because the command copied or moved one there counts the same way, `cp -a sym link && cp -R plain/. link` included; the link's own text is read in the directory it actually lands in, so a parent that is itself a link counts too; and a directory an archive was unpacked into is not written into by a later segment of the same command, because the archive decides what is inside it, links included — `tar -xzf pkg.tgz -C sub && cp x sub/` is refused for that reason, not because of the names in the text, and a second archive into that directory is refused the same way, `tar -xzf one.tgz -C sub && tar -xzf two.tgz -C sub/a` included; an archive and a program are not run in one call either, and after an unpack or a tree copied across the boundary (in either direction, with the destination read the way the shell reads it: $HOME, ~, $PWD and ~+ (the working directory) expanded — `~` stays the account's home from the password database even when `HOME` is unset, while `$HOME` is then the empty string the shell substitutes — anything unsettled treated as across, and when the text does not settle it at all (`PWD=` or `HOME=` reassigned in the same command, `~-`, `~user`, an unknown variable, or a `cd` (or `pushd`) while `CDPATH` is set — inherited or assigned — on a name the shell searches that list for, which is everything except an absolute path and one whose first component is `.` or `..`, since the shell then enters a directory the text does not name) a bare name after it is refused whenever the PATH holds an entry that is not a system directory, since that entry may be the one the copy filled) the rule is asked from the other side — only plain file plumbing and read-only commands (`cat`, `ls`, `cp`, `mkdir`, `rm`, `echo`, …) may follow, and anything else counts as a program, because the archive decides what it does: `tar -xzf evil.tgz -C sub && bash write.sh && cat x.txt` is refused, and so are `tclsh`, `lua`, `awk`, `make`, `npm install` and `git status` after a `tar` — the list of interpreters is endless, so the whitelist is what is read; a second archive is allowed, since where it lands is checked the same way), and not even that when the same command does anything but plain file plumbing — a program (any interpreter, not just the named ones), an unpacker, a build tool — since what that work writes is not in the text), or that a program this same command ran may have written into (a script body writes what it likes, so the tree is not the one the check read), whose own names the text does not carry, and an extraction that keeps or rewrites the archive's own member names (`-P`, `--absolute-names` and any unambiguous prefix of it, `--transform`, `-s`) is refused outright, as is an extraction that runs a program of its own (`-I`, `--use-compress-program`, `--to-command`, `--checkpoint-action`), because the `-C` directory then says nothing about where the files land — so one line cannot plant `node_modules/.bin/cat` and then run `cat` (r42–r48). Residuals, stated plainly: a PATH the command does **not** assign is the inherited environment and is **not** scanned entry by entry, so an inherited entry that already points at a workspace file is missed; a script that computes its own targets at runtime is only scanned for literal sensitive paths; and an interpreter's own module graph is not followed (`PYTHONPATH=.` plus a `sitecustomize.py`, a `--require`d module), so code reached that way is judged only as the argument text it appears in.
- **git runs only where the repository names no program (since 0.3.0, r16; sharpened r18–r20).** Any `git` sub-command **in the command text** that can reach repository-supplied code — hooks, the message editor, the signer, the sequencer, the pager, the fsmonitor daemon, clean/smudge filters, external diff, a merge driver, a `!` alias — is refused outright: `commit`, `merge`, `rebase`, `pull`, `push`, `checkout`, `switch`, `reset`, `cherry-pick`, `am`, `revert`, `gc`, `clone`, `init`, `submodule`, `worktree`, `bisect`, `filter-branch`, `notes`, plus everything that writes the index (`add`, `rm`, `mv`, `restore`, `stash` — they run `post-index-change`, and a conflicted `stash apply` runs a merge driver). The rest (`status`, `diff`, `log`, `show`, `ls-files`, `grep`, …) run only when where they run is settled by the text — or by the body of a script whose name the text spells out, at any depth — and every config file git would read — repo config, `config.worktree`, the common directory of a linked worktree, `~/.gitconfig`, `$XDG_CONFIG_HOME/git/config` — sets none of `hooksPath`, `fsmonitor`, `pager`, `askPass`, `sshCommand`, `textconv`, `external`, `program`, `clean`, `smudge`, `process`, `editor`, `command`, `tool`, `interactive`, `driver` and defines no `!` alias. `cd` is read as the shell reads it — `--` ends the options (`cd -- -P` enters `-P`), only `-L` and `-P` are options (`cd -e` is rejected by the shell and does not move), the target has to be a directory that exists or one this same command created (`mkdir -p fresh && cd fresh` is settled; `cd missing` is not), `~+` is `$PWD` and stays settled while `~-` and `~+/x` are refused, and no operand goes HOME — and when the text cannot settle the directory (`cd -`, bare `pushd`, `pushd +N`, `popd`, `dirs`, an operand with `$` or a glob) the command is refused from that point on, not guessed; that holds for every segment, not only git. A config that `include`s another file is refused rather than followed: following it would make the gate read whatever the include names, and an include of a credential file becomes a read oracle. The config answer is not cached, because the files an include reaches are not in any cache key. Options are read the way git parses them — GNU long options may be abbreviated (`tag --ann`) and short options cluster (`grep -nO<file>`) — and any option that reaches an editor, a signer or a pager is refused (`tag -a|-s`, `branch --edit-description`, `diff --ext-diff|--textconv`, `grep -O`). A `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_GLOBAL|SYSTEM`, `HOME` or `XDG_CONFIG_HOME` assignment in the command text is refused. A command that writes a git configuration file first is refused by where the write **lands**, not by how it is spelled: the destination is resolved through **every component** — a link to `.git`, a link inside the workspace to `.git`, and a link to the `XDG` directory all count, a dangling link included, since it already names the file it will become, and `.git/.` is the same directory as `.git/` — a destination directory counts whether or not it is spelled with a slash (`cp x .git`, `ln -s x .git`), a link the same command makes is substituted from the text before it exists (`ln -s .git gitlink` then `cp … gitlink/`), the substitution resolves a relative target against the link's own directory (`ln -s config .git/alias` names `.git/config`), resolves a write through a link that names a directory (`ln -s .git tmp`, then `ln -sf x tmp`, writes `.git/x`), follows a rename of the link or of a directory that contains it, resolves a link that was **already on disk** as a component of the destination (`tmp -> .git` in place, then `ln -s x tmp`, still names `.git/x`), is **not** cleared by a removal the same command spells out (whether `rm d` succeeds is the kernel's decision after the classification, and it fails on a non-empty directory while the link under it stays); the write is refused **whether or not the command spells a `git` segment at all** — the write alone decides what a later call reads, and a script the same command may run can call git itself, so `cp evil .git/config`, `mv`, a redirect, `~/.gitconfig`, and that same write inside a command that only runs `sh` are all a deny; the destination is read as the last **operand**, not the last word, so `cp evil .git/config > /dev/null` and `tee .git/config < evil` are refused on the same rule; and a script the command may run is refused when its **body** does what the text would be refused for: it names a git configuration file at all — in any spelling the filesystem folds to the same path (`.git//config`, `.git/./config`, `".git"/"config"`, `.GIT/CONFIG`) and at any depth of one script naming another — writes one under a relative name after its own `cd` (`cd .git` then `cp evil config`), or runs `git` that the same rule refuses (`git config`, `git -c`, a hook sub-command) — the `cd` read in every spelling it has (`-P`, `--`, a trailing slash, `.` and `..` components, and the string a `sh -c` runs), the `git` found behind an alias, a backslash anywhere in the word, a wrapper's own options (`command -p`, `env -S`, `nice -n`, `timeout`) and a `find -exec` (including a shell it starts with `-c`, whose own `cd` is followed, the string of a `python3 -c`, `node -e` or `perl -e` one-liner that names `git` — read after escapes are decoded (`\x67`, `\u0067`, `\147`) and the literal pieces a `+`, a `join`, a `%s` or a `chr(103)` puts together are folded back into one text, and a name written as numbers (`bytes([103,105,116])`, `Buffer.from([…])`, `String.fromCharCode(…)`, `String.fromCodePoint(…)`, `format(103,'c')`, `'%c%c%c' % (…)`, `pack("C",103)`, `sprintf("%c%c%c",…)`, `'%c' % 103`, `\N{LATIN SMALL LETTER G}`, `bytes([0x67,0x69,0x74])`) is decoded and glued to what stands beside it — and a file it runs as a script, read the same way whatever the file is called — the escape is decoded before the shell's own backslash strip, and a `.py`, `.pl`, `.rb`, `.php`, `.lua`, `.js`, `.mjs`, `.cjs` or `.ts` file or a file with no extension at all that starts a program from its own language is read too), the write found however the target is spelled while the body stands in `.git` (`of=config`, `>config`, a code string), and `--git-dir` judged by the repository it names; a name the body **assembles** rather than writes out is not read (see *Names a body assembles are not folded* below) — and the substitution is bounded at 1024 hops; a chain longer than that — or any path the kernel refuses (a link loop, a component that is too long, a component the caller may not traverse) — is a deny rather than an internal error and every throw from a path the text built is a deny whatever it is called, including a NUL byte that reaches the path API as `ERR_INVALID_ARG_VALUE` instead of an `E*` errno. A directory an **extraction** writes into counts as one this command produced: `tar -x`, tar's own letter bundle with no leading dash (`tar xf a.tar`), `unzip` including its `-d` target in both spellings (`-d <dir>` and the glued `-d<dir>`), `cpio -i`, `7z x` including `-o<dir>`, and every `-C`/`--directory` target — plus the repository itself when the target is its own `.git`, since unpacking into `<repo>/.git` writes the file `<repo>` reads. It counts because the files it writes are the archive's and an archive can overwrite a `.git/config` the gate has already read, `config.worktree` and the global files count, and a write into a file that already has more than one link is refused because the other name may be the repository's config. Discovery walks up from the segment's directory to the repository root, so a sub-directory is judged by the repository's config — and a directory this same command **produced** (a link to a repository, a `cp -r` copy, a `tar -x` extraction, a renamed repository) is refused outright, because the config git would read there is not the one on disk when the command was classified. The accepted cost: an agent cannot commit, stage or stash; those come from the human, or from `extraAllowTools` with your eyes open.
- **Names a body assembles are not folded (0.3.0, stated limit).** The fold reads spellings that are written out: a decoded escape, a `+`/`join`/`%s`/`chr()` concatenation, a number list in decimal or hex, `fromCharCode`/`fromCodePoint`/`pack`/`format`/`sprintf`/`'%c'`, `\N{…}`. It does not evaluate the body. A name built by spreading a list into a call (`String.fromCharCode(...[103,105,116])`), by mapping over a list (`[103,105,116].map(c=>String.fromCharCode(c)).join('')`), by a variable, by arithmetic or by a loop is a name the gate never sees, and a script the command runs that starts a program that way is allowed when nothing else in the text refuses it. Measured on this commit, in a script the command runs: both spellings above run `git config --local core.fsmonitor …` and leave `fsmonitor = …` in `.git/config`, and both are allowed. (Typed as a bare `node -e "…require('child_process')…"` the same line is denied — the hole opens when the line sits in a body, not at the prompt.) This is a limit, not a closure claim — the guarantee is argv0-level (the program a segment names against the whitelist, the git sub-command ban, and the literal spellings above); everything past that is best-effort. The structural fix, refusing any body that starts a program whatever it names, is deferred to 0.4.0 because it also refuses `node scripts/build.mjs`, `npm`-style wrappers and every release script.
- **Bash path protection is best-effort, not a sandbox (since 0.3.0).** The gate reads command text, not a shell AST, and every rule above is a pattern. Three review rounds closed the substitution / expansion / `xargs` / `find -exec` families they found, and the literal-only rule (above) removes the whole class of runtime-built targets — but a construction nobody has written yet can still be mis-read. Do not treat "allowed" as "proven safe"; keep irreversible work off credential-rich machines.
- **It is not a kernel-level sandbox.** The plugin runs as trusted host code with the DSH process's own permissions; the gate inspects tool calls the harness routes through it. It does not confine syscalls. The maintainer's own deployment pairs it with **[LuLu](https://objective-see.org/products/lulu.html)**, an **external, separately installed** macOS network firewall, to block outbound traffic at the process layer (e.g. deny egress for `python3`/`bash`, allow only the host's model endpoint). LuLu is a third-party product; this plugin neither installs nor configures it.
- **Heuristic command classification.** Exotic one-liners may be misclassified; the default for the unknown is deny. Tune with `extraAllowTools`/`extraDenyTools`, and keep `denyNetwork`/`denySystem` on.
- **Strict literal grammar: a runtime construct denies the whole command (since 0.3.0).** Anything the gate cannot resolve statically — `$(…)`, backticks, `${…}` (except a bare `$HOME`/`$PWD`/`$USER`/`$LOGNAME`/`${…}` of those), `$'…'`/`$"…"` quoting, `xargs`, `eval`, `printf -v`, process substitution, or a construct inside a `sh -c` / heredoc shell payload — makes the call `unknown` and denied. The rule is **not** limited to file arguments and **not** limited to a list of reader verbs: `gzip -c $(printf …)`, `dd if=$'…'`, `install $(printf …)`, `/bin/cat $'…'`, `env /bin/cat …`, `source $'…'`, `. $'…'` and `sh -c 'cat $(printf …)'` all fail closed, because a verb allow-list is exactly what three review rounds walked through. Literal forms stay allowed: `cat file`, `ls -la`, `git status`, `cat $(pwd)/a.txt`, `echo "$(date)" > log.txt` (echo/printf **content** names no file and the destination is literal), and a **quoted** heredoc fed to a non-shell interpreter (`node <<'JS' … JS`) is not expanded by the shell, so the code scanner handles it separately. Since 0.3.0 the same rule covers, **positionally and quote-aware**, every carrier a review round used to read real credential files. A shell payload is found wherever the shell sits (`find … -exec sh -c 'cat "$F"'`, `env sh -c …`); a here-string payload and a **shell heredoc body** are recursed into as scripts; and a **script operand is selected the way the shell selects it** — after option parsing (including `-o pipefail`, `-euo pipefail`, `-O extglob`, `-W ignore`), after input redirection in any spelling (`bash < f`, `bash <f`, `bash 0<f`, `bash /dev/stdin < f`, `bash /dev/fd/3 3< f`), through any wrapper or quoting (`env/nohup/command bash setup.sh`, `bash '…'`, `bash read.txt`, `python3 tool`), and `-c` after the operand is treated as a script argument, not as code. A script body is adjudicated as strictly as inline `-c` code (runtime variables, `$(…)`, `$'…'`, process substitution, `eval`/`xargs`, glob/brace all fail closed), runs in the *caller's* working directory, and nesting is followed up to 8 levels; scripts above 256 KiB or unreadable fail closed. Unquoted — or partly quoted — glob and brace words are expanded (`cat .npm*`, `"$H"/.npm*`, `.npm''*`); braces are *not* expanded inside quotes, so `"{a,b}"` stays one literal word. Recursion over a directory that contains a sensitive path (`grep -r … .`, `find … -execdir cat {}`, `tar/cp/rsync .`) is resolved against the working directory, and the working directory is tracked through `cd` in all its common forms (`cd -P`, `cd --`, `cd "$D"` with a literal assignment, `( cd … )`, `builtin cd`, `command cd`, `pushd`, `if cd …`, and a `source`d script's own `cd`). Symlinked directories are canonicalised, so `/tmp/x-link/.npmrc` and `/tmp/x/.npmrc` compare equal. Exempt from the glob rule: `{}` / `{}+` find placeholders, `${…}` expansions (adjudicated by the variable rule), URLs and IPv6 literals; `$1`-style positional parameters are invocation-bound. The same round closed the remaining carriers: a here-string on a numbered fd (`bash /dev/fd/3 3<<< '…'`) is inline code, not a file; `env -C DIR` / `env --chdir=DIR` moves the working directory for everything it wraps; `$PWD`, `${PWD}` and `$(pwd)` are resolved against the tracked `cd`, including `$PWD/../…`; a program named directly by `find -exec`/`-execdir` has its `#!` body read like any other script; and a `cd` inside a `case` arm or inside a sourced `if`/`case`/`while` body is tracked like a top-level `cd`. The ninth round closed the carriers left open by the eighth: a `cd` inside a **nested or indirect** `source` (`source a.sh`, where `a.sh` sources `b.sh` that `cd`s) is followed up to 8 levels, and a `source` target that is unreadable or not a literal makes the working directory unknown (later relative paths then fail closed); a **`trap` action body** is scanned as shell code at the point the segment ends; **`awk` `getline < "path"`** counts as a read; a **relative path inside an interpreter `-c`/`-e` payload** (`python3 -c "open('.npmrc')"`, `node -e`, `ruby -e`) is resolved against the tracked working directory, including after `env -C` / `cd`; a **plain name in the working directory that is a symlink** to a sensitive file is resolved by name, not skipped for lacking a `/`; and a file descriptor that cannot be `stat`ed (`/dev/fd/N` throwing `EBADF`) is treated as uncacheable rather than as an internal error. The tenth round closed the carriers the ninth left: **code payloads are now adjudicated as one family**. A short option is read as a **cluster**, so `bash -lc`, `sh -ec`, `bash -euc`, `python3 -uc`/`-Bc`, `perl -E`/`-we`, `ruby -we`, `node -p`/`-pe` and `--eval=` carry code exactly like `-c`/`-e`; a **heredoc fed to an interpreter** is that interpreter's program, and its relative literals resolve against the directory the command runs in; a **script file** (shell, Python, Tcl) has its literal relative operands resolved against the directory it runs in, not only its absolute ones; **`awk` `getline < file` and `sed` `r`/`w`** operands are read out of the program and resolved the same way, while a target the gate cannot name (a `-v` variable, `ENVIRON[…]`, an unquoted identifier) fails closed; **`env`** wrappers are followed to the program they start. Working-directory tracking now covers a **sourced body arriving through a descriptor or stdin** (`source /dev/fd/3 3<<< 'cd DIR'`, `source /dev/stdin < f`), and **stacked wrapper words** (`command builtin cd`, `builtin command cd`). A **`trap`** action is judged in *every* directory the command passes through — `DEBUG` fires before the next command, `ERR` on the failure, `EXIT` at the end — an action armed inside a nested payload (a sourced script, a `bash -c` body) denies because it outlives that payload and no directory bounds it, and an unknown directory anywhere makes a relative action path fail closed. Canonical forms are cached per path but revalidated against the identity (device, inode, mtime) of the directory that owns the name, so a symlink retargeted between two classifications cannot serve the earlier answer; within one classification each path is resolved once. The eleventh round stopped enumerating carriers and changed the rule: **anything the command text does not spell out is refused**, and the refusal is a deny. Code glued to a short option (`python3 -c"…"`, `perl -e'…'`, `python3 -uc"…"`), a versioned interpreter name (`python3.12`), a module (`-m`/`--module`), a program on stdin (`-`, a pipe, or a descriptor the text does not fill), compiled bytecode (`.pyc`/`.pyo`), an `awk` `getline` whose target is computed (`(ENVIRON["HOME"] "/.npmrc")`, a parenthesised literal), a `sed` operand glued to the command letter (`1r.npmrc`, `1,/x/r .npmrc`), wrapper words in front of `awk`/`sed`/`env` (`command`, `nohup`, `nice`, `stdbuf`, `time`, `sudo`), a rotated directory stack (`pushd ±N`, bare `pushd`), a `trap` action that itself moves the directory, startup and preload variables (`BASH_ENV`, `ENV`, `NODE_OPTIONS`, `RUBYOPT`, `PERL5OPT`, `PYTHONSTARTUP`/`PYTHONHOME`, `LD_PRELOAD`/`LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `CDPATH`, `GIT_CONFIG`), a preload flag with a path operand (`-r ./x`, `-M./x`), a name list kept in a file (`tar -T`/`--files-from`) and `git config --file`/`-f` all fail closed; a preload flag naming a **bare module** (`ruby -rdate`, `perl -Mstrict`) stays allowed because it resolves on the interpreter's search path, not against the tracked directory. The accepted cost: `python3 -m pytest` and every `-m` module run are now `unknown`/deny — remove the interpreter from your trusted tools if that is too strict. Residuals, stated plainly: a script file that *computes* its own target at runtime (`open('~'+'/.npmrc')`, string concatenation, decoding) is still only scanned for literal sensitive paths, a `cd` performed in an earlier, separate tool call cannot be seen, and a working directory that becomes unknown (an unresolvable `cd`) makes later relative paths fail closed.
- **Identity, not names (since 0.3.0, r14.1/r14.2/r15).** Four things a name cannot settle are resolved: a program is identified by the path it resolves to, the PATH it resolves on is the segment's own `PATH=` assignment when the text sets one, and an explicit path (`./bin/cat`) is judged as written — a PATH winner inside the watched directory refuses the segment; `git commit|checkout|push|rebase|…` inspect the repository's hooks (including a worktree's common directory, `include`/`includeIf`, a lowercase `hookspath`, and the global/XDG config) and refuse when a hook would run; a read target with more than one link is compared by `dev:ino` against the protected files wherever the link lives — including a `..` spelling that crosses a symlink — so a hard link to `~/.ssh/id_rsa` is caught; and the option-selected programs `npm|pnpm version`, `node --run`, `node --test`, `node --env-file`, `zsh`, `bash -l`, `perl -d|-M`, `ruby -C`, `git rebase --exec`, `tar -C<dir>`, `sort --compress-program` are refused. Long options are matched as GNU abbreviations (`--exe` is `--exec`). The accepted cost: `git commit` in a repository with any executable file in `.git/hooks` is denied outright — not an approval prompt, a plain deny — and that includes a non-hook file left there by another tool, and `--no-verify` does not lift it.
- **Safe shapes are listed; everything else is refused (since 0.3.0, r14).** Thirteen review rounds closed individual carriers and the count kept rebounding (4 → 12 → 8 root-cause groups), because "deny what is known to be dangerous" has an inexhaustible complement. r14 inverts the first decision: a command is allowed on **shape** only — its verb must be on a shape allow-list and its arguments must match that verb's allowed form. Ordering, precisely: the shape gate runs on a command whose earlier classification would have been allowed; a verdict that was already a deny keeps its own category and reason, so "on shape only" is the first gate a would-be-allowed command meets, not literally the first line of code. Everything else is `unknown`/deny. The path gate is untouched and still decides what an allowed verb may touch; `TM_GUARD_MODE=legacy` restores the old semantics for pinning. Refused by shape: inline code flags (`-c/-e/-m/-r/-I/-p/--eval/--print/--require/--import/--module/--loader`, glued or spaced), any program that lives outside the command text (`npm run|test|start`, `make`, `bash -c`, `node <<JS`, `env FOO=1 …`, `curl`, `dd`), member lists and program files (`tar -T`, `tar -cT`, `zip -@`, `gzip -r`, `cpio -o`, `awk -f`, `sed -f`, `sed -i`, `sort -o<file>` glued, `jq -f<file>` glued, `find -exec|-delete|-fprint`), every git sub-command that can run repository code, and `sed`/`awk` programs whose text can read or write (`r`/`w`/`e`/`getline`/`system`/`ARGV`/`ENVIRON`). The accepted cost is explicit: false denies rise by design — `python3 -m pytest`, `npx tsc`, `npm test`, `make`, `bash -lc`, `git commit` are now plain denials (not approval prompts). On the maintainer's own 45-command everyday probe the refusal count moved from 24 (r15) to 25 (r16); that probe is not a labelled set and the digits are not a rate.
- **A container is not the payload: stdin, flag, variable, manifest (since 0.3.0, r13).** The twelfth review found twelve families that all reduce to one shape — the command names where a program *lives*, not the program. Each now fails closed: a program read from **stdin** (`python3 /dev/stdin <<< …`, `/dev/fd/N`, `-` fed by a here-string), an **`awk`/`sed` program file** named by `-f` (spaced or glued, `-fW/…`), `env` options that consume their own argument (`-u`, `-S`, `-P`) so the tracked directory cannot be desynchronised, a **`trap` action that sources a script**, library search paths handed to an interpreter (`-I`, `NODE_PATH`, `RUBYLIB`), **shell startup files** (`ZDOTDIR`, `bash --rcfile`, `bash --init-file`), a **manifest or Makefile body** (`npm|pnpm|yarn|bun run|test|start`, `make [-f file]` — the file is read, and a body naming a protected path denies), module and bytecode operands (`-mpymod`, `.pyc`), interpreters outside the usual four (`swift`, `tclsh`, `deno run`, `bun`, `osascript`, `rscript`) treated exactly like `python3`, `awk` rewriting its own `ARGV`, and **member lists or recursive compressors** (`cpio -o < list`, `zip -@`, `gzip -r`). A manifest or Makefile that is absent means the tool does nothing and the command stays allowed; one that exists but cannot be read is refused. The accepted cost: `npm run …` and `make` inside a repository now read `package.json`/`Makefile` before deciding, and a script body that mentions .npmrc, .ssh, .aws or another protected name turns the whole command into `unknown`/deny.
The cost is deliberate and blunt: `ls $(date +%Y)`, `find -exec sh -c 'echo $(basename …)'` and `node -e $'console.log(1)'` are denied too. Write the literal path, or put the script in a file.
- **Path extraction is heuristic, and the write-flag list is curated.** Paths carried by command arguments (positional paths, redirections, `key=value` operands, glued `--flag=value` values) are recovered by pattern matching, not by a shell parser. The write-side glued-flag list (`--output`, `--outfile`, `--target-directory`, …) is a maintainer-curated allow-list: a new write flag or exotic variant not yet listed will not be surfaced to the write-protection check. Unknown = denied by default keeps the common case fail-closed; review new write flags as you encounter them, and keep `denyNetwork` on as the egress backstop.
- **Interpreter `-c/-e` code is only scanned for literal sensitive paths.** `python3 -c "print(open('/Users/alice/.ssh/id_rsa').read())"` is blocked, but the code text is a Turing-complete program — dynamically assembled paths (`'.'+'ssh'`, `os.path.join(expanduser('~'), ...)`, decoding, …) can evade the text scan. That residual gap is covered by `denyNetwork` egress blocking, the audit log, and the agent's own judgment; remove `python3 -c`/`node -e` from your trusted tools if you need stricter behavior.
- **Inline code that wraps local dev commands is denied since 0.2.5.** `python3 -c "subprocess.run(['npm','test'])"`, `node -e "execFileSync('git',['status'])"` or any inline `npm/git/cargo/go` invocation are rejected (`package`/`vcs_remote`/`unknown`): static analysis cannot prove the wrapped `npm` is `test` and not `install`, or that the wrapped `git` is local `status` and not a remote op. The direct forms (`npm test`, `git status`, `cargo test`, `go run`) still pass, and **script-file forms are unaffected** — `node x.js` / `python x.py` are scanned as files, not as inline code. Prefer running the command directly or writing it to a script file.
- **The audit log keeps everything by default (since 0.2.6).** Rotation is off unless you opt in: set `auditMaxBytes` (e.g. `10485760` = 10 MiB; `auditRetainFiles` defaults to 5 if omitted) to enable bounded retention; **once the window is full the oldest generation is physically deleted and cannot be recovered** — forensics and rollback reach back only as far as the retained window. With the cap off, unbounded growth becomes your own disk problem. See [Audit log rotation](#audit-log-rotation).
- **Raw socket egress without a URL literal is not detected.** `python3 -c "import socket; socket.create_connection(('host',4444))"` has no URL/`urllib`/`requests` pattern for the egress net to match — a static-text limitation that exists in every version (README's "honest scope"). Since 0.2.5 recognizes versioned interpreter names (`python3.12`, `pypy3`, …) instead of mis-blocking them as `unknown`, this same blind spot now also applies to those names — identical to bare `python3`, not a regression. `denyNetwork` still blocks the *category* when the command is classified network; socket is the residual hole. For credential-rich hosts, remove inline interpreters from your trusted tools and pair with an egress firewall (see below).
- **Temp-dir exemption normalizes paths (since 0.2.6).** Scratch writes under `/tmp`, `/private/tmp`, `/var/tmp`, `/var/folders` are allowed without a snapshot; the check now resolves `//`, `.`, `..` and case (same normalization as the sensitive-path checks), so `/tmp/../etc/…` no longer matches the exemption (the OS would land it outside `/tmp`).
- **A strict GET download to a local file is a reversible write, not "no network".** `curl -sSL https://… -o file` (or `-O/--remote-name`) is allowed under the rollback-net model when the output is under `protectedPaths`, inside the session workspace (a git baseline is auto-created on the first write), or in a temp dir; the local file is snapshotted (see [How it works](#how-it-works)). The readonly-download predicate is an **allowlist of known-benign flags (since 0.2.9)**: only stdout downloads and requests carrying a body/upload, custom method, header/cookie/auth, TLS-bypass, proxy, config or destination-override flag are category `network`, and any unlisted flag denies by default. A proxy supplied via an environment variable (`https_proxy=…`) is not a flag and is not inspected; the request still takes the file-write path. `denyNetwork` does not gate this file-write path; use LuLu (above) when outbound GETs themselves must be impossible.
- **Subagents are blocked by default** because child operations cannot be fully verified; only enable them if they inherit equivalent constraints.
- **For production or credential-rich machines**, use a real OS sandbox / disposable profile / VM, least-privilege credentials, and egress filtering in addition to this plugin. Review the source before installing any DSH plugin — a plugin is trusted host code, not sandboxed agent code.

---

## Development

The build is **zero-dependency**, using Node's built-in TypeScript type-stripping (`module.stripTypeScriptTypes`). Build machine requirement: **Node.js ≥ 22.6 (or ≥ 20.19 LTS)**. The emitted `lib/` is plain ESM JavaScript plus a hand-maintained `lib/index.d.ts`; consumers need no TypeScript toolchain.

```sh
npm run build      # node scripts/build/build.mjs → lib/
npm run prepare    # alias of build; run automatically on npm/git installs
```

Project layout:

```text
src/
  index.ts         # plugin entry: pre-execute gate, hooks, system prompt, tm_* tools
  classifier.ts    # tool mapping + bash segment parser + decision matrix
  scan-scripts.ts  # static egress scan for interpreter scripts / inline code / heredocs
  tm.ts            # tmutil wrapper: snapshots, health, 3-strategy rollback
  git.ts           # local-git baseline creation
  audit.ts         # JSONL audit log
  report.ts        # per-turn markdown report
  verify.ts        # independent per-turn acceptance check
  status.ts        # tm_status layered rendering (pure)
  baseline-report.ts # first-run safety baseline self-check (U-27, read-only)
cordis.patch.yml       # bundle layer (references the package by name)
cordis.patch.local.yml # maintainer-only absolute-source overlay (not published)
scripts/build/build.mjs
```

Smoke tests are dependency-free Node scripts importing the TypeScript source (Node strips types at import time; same Node version requirements as the build):

```sh
node --experimental-strip-types test-classifier.mts
node --experimental-strip-types test-scan-scripts.mts
node --experimental-strip-types test-runtime.mts
node --experimental-strip-types test-git-rollback.mts
node --experimental-strip-types test-rollback.mts
node --experimental-strip-types test-verify.mts
node --experimental-strip-types test-report.mts
node --experimental-strip-types test-hook.mts
```

Some tests invoke real `tmutil`/git on the local machine and create temp directories; they do not touch the network.

Inspect what would be published:

```sh
npm pack --dry-run
```

---

## License

[MIT](LICENSE) © 2026 dsh-tm-guard contributors.
