/**
 * Operation classifier — determines whether a dsh tool call is
 * Time-Machine-rollback-able (allow) or not (deny).
 *
 * Classification philosophy:
 *   - READ operations     → always allow (no side effects), UNLESS the read
 *                           targets a denyReadPaths sensitive prefix
 *   - FILE_WRITE on protected paths → allow (TM can roll back)
 *   - NETWORK / external  → deny (cannot roll back remote state)
 *   - SYSTEM / process mgmt → deny (side effects beyond filesystem)
 *   - PACKAGE managers    → deny (network + global state)
 *   - VCS remote ops      → deny (git push / pull / clone = network)
 *   - VCS local ops       → allow (files only)
 *   - UNKNOWN / ambiguous → deny (conservative for zero-intervention)
 */

import { homedir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { SYSTEM_PATH_DIRS, checkAssignments, checkGit, checkShape, createdByRedirect, createdNames, inheritedWorkspacePathDirs, pathAssignment, pathAssignmentEx, trustedSystemDir } from './allowlist.ts'
import { closeSync, existsSync, lstatSync, openSync, readFileSync, readlinkSync, readSync, readdirSync, realpathSync, statSync } from 'node:fs'

export type OpCategory =
  | 'read'
  | 'file_write'
  | 'local_exec'
  | 'network'
  | 'local_network'
  | 'process'
  | 'system'
  | 'package'
  | 'vcs_local'
  | 'vcs_remote'
  | 'mixed'
  | 'unknown'

export interface ClassifyResult {
  category: OpCategory
  /** Human-readable reason for the classification */
  reason: string
  /** For file_write: the target paths extracted from args/command */
  targetPaths: string[]
  /** True when the operation should be blocked regardless of TM status */
  forceDeny?: boolean
  /**
   * True for local VCS operations that actually mutate state (commit, reset,
   * checkout, clean, merge, …) as opposed to read-only ones (status, log, diff).
   * Such ops need a restore point in strict mode, just like file writes.
   */
  mutates?: boolean
}

/** Most-restrictive-first ranking for merging segment verdicts (B7). */
const PRIORITY: OpCategory[] = [
  'system', 'network', 'vcs_remote', 'package', 'process',
  'mixed', 'unknown', 'file_write', 'vcs_local', 'local_exec', 'local_network', 'read',
]

/* ------------------------------------------------------------------ */
/* Command word lists                                                  */
/* ------------------------------------------------------------------ */

const READ_COMMANDS = new Set([
  'cat', 'head', 'tail', 'less', 'more', 'nl', 'od', 'xxd',
  'ls', 'dir', 'vdir', 'tree', 'find', 'fd', 'rg', 'grep', 'egrep',
  'fgrep', 'ag', 'ack', 'wc', 'stat', 'file', 'which', 'where',
  'whoami', 'id', 'pwd', 'echo', 'printf', 'true', 'false', 'sleep', 'test',
  'expr', 'date', 'cal', 'uname', 'hostname', 'sw_vers', 'env',
  'printenv', 'set', 'declare', 'typeset', 'readonly', 'help',
  'man', 'apropos', 'whatis', 'info', 'tty', 'users', 'w', 'who',
  'uptime', 'top', 'ps', 'lsof', 'fs_usage', 'netstat', 'ifconfig',
  'ipconfig', 'route', 'arp', 'ndp', 'system_profiler', 'sysctl',
  'defaults read', 'plutil', 'xattr', 'lsattr',
  'du', 'df', 'mount', 'diskutil list', 'brew list', 'brew info',
  'npm list', 'npm ls', 'pip list', 'gem list', 'git status',
  'git log', 'git diff', 'git show', 'git branch', 'git tag',
  'git stash list', 'git reflog', 'git blame', 'git grep',
  'svn status', 'svn log', 'svn diff', 'svn info',
  'mdfind', // Spotlight search — local, read-only
  'code', 'cursor', // editors launched in background = read-ish
  'jq', 'yq', // filters; redirect handled separately
  'sed', // filters without -i; redirect handled separately
  'sort', 'uniq', 'cut', 'paste', 'join', 'comm', 'tr', 'col',
  'expand', 'unexpand', 'fold', 'fmt', 'pr', 'rev', 'tac',
  'split', 'csplit', 'shuf',
  // Path/identity resolution and checksums — pure reads
  'readlink', 'realpath', 'dirname', 'basename',
  'shasum', 'md5', 'md5sum', 'sha1sum', 'sha256sum', 'sha512sum',
  'checksum', 'sum', 'cksum', 'strings', 'filepath',
  // Read-only process / binary / metadata inspection (R1)
  'pgrep', // find processes by name/pattern — read-only query
  'otool', // inspect Mach-O binaries (linked libraries) — read-only
  'mdls', // Spotlight metadata queries — read-only
  'afinfo', // audio file metadata — read-only
])

const FILE_WRITE_COMMANDS = new Set([
  'mkdir', 'rmdir', 'touch', 'rm', 'mv', 'cp', 'ln', 'link',
  'unlink', 'rename', 'chmod', 'chown', 'chgrp', 'chflags',
  'setfattr', 'truncate', 'dd', 'mknod', 'mkfifo', 'install',
  'trash', // delete-to-trash: recoverable, treated like a write (TM-rollback-able)
  'tar', 'zip', 'unzip', 'gzip', 'gunzip', 'bzip2', 'bunzip2',
  'xz', 'unxz', 'zstd', 'unzstd', '7z', 'rar', 'unrar', 'cpio',
  'patch', 'diff', 'ed', 'ex', 'vi', 'vim', 'nvim', 'nano',
  'pico', 'emacs', 'code --wait', 'sed -i', 'perl -i', 'ruby -i',
  'tee', '>file', '>>append', 'clobber',
  'defaults write', 'defaults delete', 'plutil -replace',
  'xattr -w', 'xattr -d', 'xattr -c',
  'git add', 'git commit', 'git rm', 'git mv', 'git checkout',
  'git reset', 'git restore', 'git clean', 'git stash',
  'git merge', 'git rebase', 'git cherry-pick', 'git revert',
  'git tag -a', 'git branch -D', 'git worktree',
  // Local-only package installs are handled as special cases in the
  // network block below (rsync / npm --no-save / pip --no-index).
])

const NETWORK_COMMANDS = new Set([
  // Bare 'git' routes every git invocation through the git subcommand
  // dispatch below (local subs → vcs_local, remote/unknown → vcs_remote).
  'git',
  'curl', 'wget', 'httpie', 'http', 'https', 'fetch',
  'ssh', 'scp', 'sftp', 'rsync', // rsync with remote = network
  'nc', 'netcat', 'ncat', 'telnet', 'ftp', 'ftps',
  'ping', 'ping6', 'traceroute', 'tracepath', 'mtr',
  'dig', 'nslookup', 'host', 'whois', 'drill',
  'aria2c', 'axel', 'youtube-dl', 'yt-dlp',
  'git clone', 'git push', 'git pull', 'git fetch', 'git ls-remote',
  'git remote', 'git submodule update', 'git submodule init',
  'svn checkout', 'svn co', 'svn update', 'svn up', 'svn commit',
  'svn ci', 'svn import', 'svn switch', 'svn merge',
  'npm install', 'npm i', 'npm update', 'npm uninstall', 'npm rm',
  'npm publish', 'npm cache', 'npm audit',
  // NOTE: 'npm view' / 'npm search' are NOT here — they are read-only
  // registry lookups handled as read by the package block below (R1).
  'yarn', 'yarn add', 'yarn remove', 'yarn upgrade', 'yarn install',
  'pnpm add', 'pnpm install', 'pnpm remove', 'pnpm update',
  'pip install', 'pip3 install', 'pip uninstall', 'pip download',
  'gem install', 'gem uninstall', 'gem update', 'bundle install',
  'cargo install', 'cargo add', 'cargo remove', 'cargo update',
  'go get', 'go install', 'go mod download', 'go mod tidy',
  'brew install', 'brew uninstall', 'brew remove', 'brew update',
  'brew upgrade', 'brew tap', 'brew untap', 'brew fetch',
  'port install', 'port uninstall', 'port selfupdate',
  'nix-env', 'nix-shell', 'nix profile',
  'docker pull', 'docker push', 'docker login', 'docker logout',
  'kubectl', 'helm', 'terraform', 'ansible', 'aws', 'gcloud',
  'az', 's3cmd', 'rclone', 'restic', 'borg',
  // NOTE: 'open' is intentionally NOT here anymore — it is handled in
  // classifySingleCommand: opening a local file/dir is a read, only URL
  // opens count as network egress.
])

/**
 * Local code execution / build / test / lint tools. These run LOCAL code whose
 * effects stay on the local filesystem (rollback-able via the git baseline) —
 * package INSTALLATION / fetching is NOT here (those stay in the network sets).
 */
const LOCAL_EXEC_COMMANDS = new Set([
  // Language interpreters / runners
  'python', 'python3', 'python2', 'node', 'nodejs', 'deno', 'bun',
  'ruby', 'php', 'lua', 'luajit', 'tclsh', 'wish', 'rscript', 'julia',
  'java', 'javac', 'kotlin', 'kotlinc', 'scala', 'groovy', 'dotnet', 'mono',
  'swift', 'rustc', 'ghc', 'runhaskell', 'runghc', 'elixir', 'escript',
  // Code-carrying hosts: perl/awk inline programs and script files are
  // statically scanned for risky primitives (B1/B3/B4/B6) instead of riding
  // read; a plain `awk '{print}'` / `perl -pe 's/x/y/'` stays clean and allows.
  'perl', 'awk',
  // Build / task runners
  'make', 'cmake', 'ninja', 'bazel', 'bazelisk', 'rake', 'rake',
  // Test runners
  'pytest', 'py.test', 'tox', 'nosetests', 'jest', 'mocha', 'vitest',
  'karma', 'jasmine', 'rspec', 'ctest',
  // Linters / formatters / type-checkers (local, read/write local files)
  'tsc', 'eslint', 'prettier', 'stylelint', 'rubocop', 'flake8', 'pylint',
  // Local document extraction (read-only, writes a local .txt/.json output)
  'pdftotext', 'pdfinfo',
  'black', 'ruff', 'mypy', 'pyright', 'shellcheck', 'hadolint', 'biome',
  'oxlint', 'standard', 'gofmt', 'goimports', 'golangci-lint', 'rustfmt',
  // Local servers / CLIs that only touch local files
  'flask', 'uvicorn', 'gunicorn',
  // Local media / document converters and inspectors (R1): writing is
  // decided by the OUTPUT path via extractWritePaths, so conversion within
  // protected roots is allowed while /tmp or other unprotected outputs are
  // denied. `-version`/`--help` probes fall under the read-only rule below.
  'ffmpeg', 'ffprobe',
  'avconvert', 'afconvert',
  'soffice', 'libreoffice', 'textutil',
  'qpdf', 'gs', 'mutool', 'magick', 'convert',
  'uv', // uv version/help/init are local; `uv run --with` still hits network via LOCAL_PKG_SUBCOMMANDS absence → package
  'swiftc',
])

// R10: versioned/pypy python interpreters — `python3.12 -c 'print(1)'` is a
// daily reality on macOS/Homebrew and must ride local_exec like `python3`,
// not fail closed as unverifiable. isPython mirrors the SAME names so the
// python `#` comment channel applies to them too. LOCAL_EXEC_COMMANDS keeps
// the exact literal set; this regex widens the accept for `pythonX.Y` /
// `pypyX` while the interpreter-with-inline-code nets below still classify
// the wrapped argv (a `python3.12 -c "os.system('id')"` still denies).
// R11-followup: ABI/build suffixes `m`/`t`/`d` and `-dbg` are real
// executable names (python3.12m, python3.12t free-threading, python3.12-dbg)
// — accepted here, still fail-closed for anything else (python3.12x,
// python3.12-config stay unknown).
const PY_INTERPRETER_RE =
  /^(?:python(?:\d+(?:\.\d+)*)?(?:[mtd]|-dbg)?|pypy(?:\d+(?:\.\d+)*)?(?:[mtd]|-dbg)?)$/

/** Package-manager subcommands that are LOCAL (build/test) vs network (install/fetch). */
const LOCAL_PKG_SUBCOMMANDS: Record<string, Set<string>> = {
  npm: new Set(['test', 'run', 'run-script', 't']),
  pnpm: new Set(['test', 'run']),
  yarn: new Set(['test', 'run']),
  cargo: new Set(['test', 'build', 'run', 'check', 'clippy', 'fmt', 'doc', 'bench', 'fix']),
  go: new Set(['test', 'build', 'run', 'vet', 'fmt', 'doc']),
  mix: new Set(['test', 'compile', 'run']),
  dotnet: new Set(['test', 'build', 'run']),
  bundle: new Set(['exec']),
}

const PROCESS_COMMANDS = new Set([
  'kill', 'killall', 'pkill', 'xkill', 'skill', 'slay',
  'launchctl', 'launchctl load', 'launchctl unload',
  'launchctl start', 'launchctl stop', 'launchctl kickstart',
  'osascript', 'applescript', 'say', 'afplay', 'afconvert',
  'screencapture', 'sips', 'qlmanage', 'diskutil',
  'hdiutil', 'drutil', 'asr', 'softwareupdate',
  'tmutil', // Time Machine itself - system-level
  'sudo', 'su', 'doas', 'pkexec',
])

const SYSTEM_COMMANDS = new Set([
  'shutdown', 'reboot', 'halt', 'poweroff', 'restart',
  'systemsetup', 'nvram', 'csrutil', 'bless', 'fdisk',
  'gpt', 'newfs', 'fsck', 'mount', 'umount',
  'diskutil eraseDisk', 'diskutil partitionDisk', 'diskutil reformat',
  'dd if=/dev', 'dd if=/dev/zero', 'dd if=/dev/random',
  'rm -rf /', 'rm -rf /*', 'rm -rf ~', 'rm -rf $HOME',
  'rm -rf /System', 'rm -rf /Library', 'rm -rf /usr',
  'chmod -R 777 /', 'chown -R',
  'defaults write NSGlobalDomain', // system-wide defaults
  'pmset', 'energy saver',
])

/* ------------------------------------------------------------------ */
/* Catastrophic patterns — always deny, even if file_write             */
/* ------------------------------------------------------------------ */

const CATASTROPHIC_PATTERNS = [
  /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*\s+|-rf\s+|-\w*f\w*r\w*\s+)\/(\s|$)/,
  /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*\s+|-rf\s+|-\w*f\w*r\w*\s+)\$?HOME(\s|$)/,
  /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*\s+|-rf\s+|-\w*f\w*r\w*\s+)~(\s|$)/,
  /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*\s+|-rf\s+|-\w*f\w*r\w*\s+)\*(\s|$)/,
  /\bdd\s+if=\/dev\/(zero|random|urandom)\s+of=\/dev\//,
  /\bmkfs\b/,
  /\bformat\s+\/dev\//,
  /\bchmod\s+-R\s+777\s+\/(\s|$)/,
  /\bchown\s+-R\s+\S+\s+\/(\s|$)/,
  /:\s*\(\s*\)\s*\{[^}]*\|[^}]*&[^}]*\}/, // fork bomb: :(){ :|:& };:
  /\b>\s*\/dev\/sd[a-z]/,
  /\bshutdown\b/,
  /\breboot\b/,
  /\bhalt\b/,
]

/* ------------------------------------------------------------------ */
/* Path extraction from commands                                       */
/* ------------------------------------------------------------------ */

/**
 * Split a command into tokens on whitespace, respecting shell quotes so that
 * paths containing spaces (e.g. "/Users/me/My Projects/f.txt") stay intact.
 * Surrounding quotes are stripped; an explicit empty pair ("" or '') yields
 * an empty-string token (matters for `sed -i ''`).
 */
function tokenize(command: string): string[] {
  const tokens: string[] = []
  let cur = ''
  let has = false
  let quote: string | null = null
  const push = () => {
    if (has) {
      tokens.push(cur)
      cur = ''
      has = false
    }
  }
  for (const ch of command) {
    if (quote) {
      if (ch === quote) {
        quote = null
        has = true
      } else {
        cur += ch
        has = true
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      has = true
      continue
    }
    if (/\s/.test(ch)) {
      push()
      continue
    }
    cur += ch
    has = true
  }
  push()
  return tokens
}

/**
 * Archive "bytes -> interpreter" sinks (review-029-r1 F2 / f1f2 closeout).
 * A tar archive can be told to pipe every extracted member through a shell
 * (`--to-command=sh`), execute a command at each checkpoint
 * (`--checkpoint-action=exec=…`), run a remote shell hook
 * (`--rmt-command` / `--rsh-command`), or decompress through an arbitrary
 * program (`-I` / `--use-compress-program`); cpio's interactive rename (`-r`)
 * is the same family. These are B1-class primitives: untrusted archive bytes
 * reach an interpreter with zero checked write targets.
 *
 * review-029-f2b-closeout hardening:
 * - Normalise shell quoting AND backslash escapes first (`\=`, `--to-com""mand`)
 *   so injected quotes/escapes cannot break the substring match (the shell
 *   consumes them, GNU tar sees the real option).
 * - Scope long-option matching to a tar-family first word (tar/gtar/bsdtar);
 *   scope -I/--use-compress-program to tar only, and cpio rename detection to
 *   cpio only — never a generic -i sweep (that wrongly denied sed -i,
 *   perl -i and plain cpio -idmv extraction).
 * - cpio rename is checked on ORIGINAL-case tokens so `-R owner` (restore
 *   ownership) is not mistaken for `-r`.
 * Single source of truth: index.ts and test-hook.mts import this function.
 */
const ARCHIVE_COMPRESSORS = new Set([
  'gzip', 'gunzip', 'bzip2', 'bunzip2', 'xz', 'unxz',
  'zstd', 'unzstd', 'lz4', 'lzip', 'zcat', 'bzcat',
  'xzcat', 'zstdcat', 'lzop', 'pigz', 'pbzip2', 'pixz', 'cat',
])
// No-op / pass-through prefixes: the real program is the next token.
const PASSTHROUGH_PREFIXES = new Set([
  'env', 'command', 'nohup', 'time', 'nice', 'ionice', 'strace',
  'xargs', 'busybox', 'exec', 'builtin', 'sudo', 'doas',
])
// Options of a pass-through prefix that consume their own argument token
// (env -u FOO, --unset NAME, env -C dir). env -i takes no argument.
const OPT_TAKES_ARG: Record<string, ReadonlySet<string>> = {
  env: new Set(['-u', '--unset', '-C', '--chdir', '--directory']),
}
// Shells whose -c STRING form executes a command string.
const COMMAND_SHELLS = new Set([
  'sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'csh', 'tcsh', 'fish',
])

function hasTarSink(tokens: string[], start: number): boolean {
  const rest = tokens.slice(start).map((t) => t.toLowerCase())
  const c = rest.join(' ')
  if (c.includes('--to-command')) return true
  const cpa = c.indexOf('--checkpoint-action')
  if (cpa !== -1) {
    const tail = c.slice(cpa)
    const val = tail.match(/^--checkpoint-action[=\s]+([^\s]+)/)
    if (val && val[1].includes('exec')) return true
  }
  if (c.includes('--rmt-command') || c.includes('--rsh-command')) return true
  for (let i = 0; i < rest.length; i++) {
    const tl = rest[i]
    if (tl === '-i' || tl === '--use-compress-program') {
      const v = rest[i + 1] ?? ''
      if (!ARCHIVE_COMPRESSORS.has(v)) return true
      i++
      continue
    }
    if (tl.startsWith('-i') && tl.length > 2 && !tl.startsWith('--')) {
      // Glued form: -Ish
      const v = tl.slice(2)
      if (!ARCHIVE_COMPRESSORS.has(v)) return true
    }
    if (tl.startsWith('--use-compress-program=')) {
      const v = tl.slice('--use-compress-program='.length)
      if (!ARCHIVE_COMPRESSORS.has(v)) return true
    }
  }
  return false
}

function hasCpioSink(tokens: string[], start: number): boolean {
  // Interactive rename (-r / --rename) is an exec-style sink; check on
  // ORIGINAL-case tokens so -R owner is not confused with -r.
  for (const t of tokens.slice(start)) {
    if (t === '--rename') return true
    if (t.startsWith('-') && !t.startsWith('--') && t.slice(1).includes('r')) return true
  }
  return false
}

/**
 * Split on shell control operators (`;`, `&&`, `||`, `|`, `&`, newline)
 * OUTSIDE quotes. A sink in any clause of a compound command must deny
 * (review-029-f2d GAP-C), so every clause is scanned independently.
 */
function splitCommandClauses(command: string): string[] {
  const clauses: string[] = []
  let cur = ''
  let quote: string | null = null
  const push = () => {
    if (cur.trim()) clauses.push(cur)
    cur = ''
  }
  for (let k = 0; k < command.length; k++) {
    const ch = command[k]
    if (quote) {
      if (ch === quote) quote = null
      cur += ch
      continue
    }
    if (ch === '\\') {
      // Escaped character: `\;` is a literal semicolon, not a separator
      // (review-029-f2e (5) — avoid over-splitting on escaped operators).
      if (k + 1 < command.length) {
        cur += ch + command[k + 1]
        k++
      } else {
        cur += ch
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      cur += ch
      continue
    }
    if (ch === ';' || ch === '&' || ch === '|' || ch === '\n') {
      push()
      continue
    }
    cur += ch
  }
  push()
  return clauses
}

/**
 * Archive "bytes -> interpreter" sinks (review-029-r1 F2 / f1f2 closeout).
 * A tar archive can be told to pipe every extracted member through a shell
 * (`--to-command=sh`), execute a command at each checkpoint
 * (`--checkpoint-action=exec=…`), run a remote shell hook
 * (`--rmt-command` / `--rsh-command`), or decompress through an arbitrary
 * program (`-I` / `--use-compress-program`); cpio's interactive rename (`-r`)
 * is the same family. These are B1-class primitives: untrusted archive bytes
 * reach an interpreter with zero checked write targets.
 *
 * review-029-f2b/f2c closeout hardening:
 * - Normalise shell quoting AND backslash escapes first (`\=`, `--to-com""mand`)
 *   so injected quotes/escapes cannot break the match (the shell consumes
 *   them, tar sees the real option).
 * - Wrapper-aware program resolution instead of a bare first-word equality:
 *   skip pass-through prefixes (env/command/nohup/time/nice/ionice/strace/
 *   xargs/busybox/exec/builtin/sudo/doas) and their leading options, resolve
 *   the program by basename (`/usr/bin/tar`, `./tar`, `tar.exe`), and recurse
 *   into `sh -c "STRING"` command strings (the agent's common composite form).
 * - Only a resolved tar-family program is tested for tar sinks, only a
 *   resolved cpio for rename sinks — sed -i / perl -i / gzip -i are never
 *   swept by a generic -i match.
 *
 * review-029-f2d closeout hardening (GAP-A/B/C):
 * - Compound commands: scan every clause split on `;`/`&&`/`||`/`|`/`&`/
 *   newline outside quotes — a sink in the tail of a compound command no
 *   longer hides behind the leading clause.
 * - Shell startup options before `-c`: `bash -x -c "STRING"`, `sh -e -c`,
 *   `bash -xc`, `sh -o pipefail -c`, `bash --norc -c` — skip the shell's
 *   leading options (short clusters, `-o NAME`, long no-arg flags) until the
 *   `-c`/`-cSTRING` command string is reached, then recurse.
 * - Environment assignments (`FOO=1 tar …`, `env FOO=1 tar …`, `FOO=1 env
 *   tar …`) are skipped as non-program tokens, and option-with-argument
 *   flags of pass-through prefixes (`env -u FOO`, `env --unset NAME`,
 *   `env -C dir`) consume their argument token.
 * Single source of truth: index.ts and test-hook.mts import this function.
 */
export function hasArchiveExecSink(command: string): boolean {
  for (const clause of splitCommandClauses(command ?? '')) {
    if (hasSinkInClause(clause)) return true
  }
  return false
}

function hasSinkInClause(clause: string): boolean {
  // Shell consumes backslash escapes and quotes before the tool sees its
  // argv; strip both so the matcher sees the real option string.
  const norm = clause.replace(/\\/g, '').replace(/["']/g, '')
  const tokens = tokenize(norm)
  let i = 0
  let lastPrefix = ''
  while (i < tokens.length) {
    const t = tokens[i]
    if (PASSTHROUGH_PREFIXES.has(t)) {
      lastPrefix = t
      i++
      continue
    }
    if (t.startsWith('-')) {
      // Leading options of a pass-through prefix. Options that take an
      // argument consume the following token (env -u FOO, --unset NAME).
      if (lastPrefix && OPT_TAKES_ARG[lastPrefix]?.has(t)) i++
      i++
      continue
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
      // Environment assignment (FOO=1 tar …): not a program name.
      i++
      continue
    }
    if (COMMAND_SHELLS.has((t.split('/').pop() ?? t).toLowerCase())) {
      // shell [-opts] [-c STRING | script] executes a command string when a
      // -c form is present. Parse the startup options with getopts semantics
      // (review-029-f2f): within a short cluster, 'o' takes the REMAINDER of
      // the cluster as its option name (or the next token when it is last);
      // 'c' takes the remainder of the cluster as the glued command string.
      // A positional argument is tolerated (bash allows one) — keep scanning
      // for a later -c instead of bailing, so `-exop pipefail -c …` and
      // `+eo pipefail -c …` still reach the recursion.
      const shellName = (t.split('/').pop() ?? t).toLowerCase()
      let j = i + 1
      let posArgs = 0
      while (j < tokens.length) {
        const opt = tokens[j]
        if (opt === '-c') {
          const strIdx = j + 1
          if (strIdx < tokens.length) {
            const inner = tokens.slice(strIdx).join(' ')
            if (hasArchiveExecSink(inner)) return true
          }
          return false
        }
        if (opt === '--option' || opt === '--rcfile' || opt === '--init-file') {
          j += 2
          continue
        }
        if (opt.startsWith('--')) {
          // Other long option, no argument: --norc, --noprofile, ...
          j++
          continue
        }
        if (opt.startsWith('-') || opt.startsWith('+')) {
          const body = opt.slice(1)
          if (!body) {
            j++
            continue
          }
          let consumedNext = false
          for (let p = 0; p < body.length; p++) {
            const ch = body[p]
            if (ch === 'c') {
              // bash/zsh ignore remaining flags after 'c' in the cluster and
              // take the NEXT argv token as the command string. Fail-closed
              // by shell (review-029-f2h/f2i): a whitelist per shell is
              // unbounded, so only characters the shell definitively rejects
              // mark the cluster as never executing. bash/sh/dash accept
              // alphabetic flags only; zsh additionally accepts digits and a
              // single trailing '-'. Rejected clusters are at worst a safe
              // over-denial.
              const rest = body.slice(p + 1)
              let legal = true
              if (shellName === 'zsh') {
                for (let r = 0; r < rest.length; r++) {
                  const rc = rest[r]
                  const alpha = (rc >= 'a' && rc <= 'z') || (rc >= 'A' && rc <= 'Z')
                  const digit = rc >= '0' && rc <= '9'
                  if (alpha || digit) continue
                  if (rc === '-' && r === rest.length - 1) continue
                  legal = false
                  break
                }
              } else {
                for (const rc of rest) {
                  if (!(rc >= 'a' && rc <= 'z') && !(rc >= 'A' && rc <= 'Z')) {
                    legal = false
                    break
                  }
                }
              }
              if (!legal) return false
              const inner = tokens.slice(j + 1).join(' ')
              if (hasArchiveExecSink(inner)) return true
              return false
            }
            if (ch === 'o') {
              if (p + 1 < body.length) {
                // Option name is the remainder of the cluster (-op NAME:
                // NAME stays inline); do NOT consume the next token.
                break
              }
              // -o / +o at the end of the cluster consumes the next token.
              consumedNext = true
              break
            }
            // Other single-char option (x, e, v, ...): no argument.
          }
          if (consumedNext) {
            j += 2
            continue
          }
          j++
          continue
        }
        // Non-option token: bash tolerates a single positional argument
        // before -c; a second one means the command is not executed.
        posArgs++
        if (posArgs > 1) return false
        j++
        continue
      }
      return false
    }
    const base = (t.split('/').pop() ?? t).toLowerCase()
    if (base === 'tar' || base === 'gtar' || base === 'bsdtar' || base.endsWith('tar.exe')) {
      return hasTarSink(tokens, i)
    }
    if (base === 'cpio' || base.endsWith('cpio.exe')) {
      return hasCpioSink(tokens, i)
    }
    // F2-a: GNU gzip/xz/bzip2 accept `-I PROG` / `--use-compress-program=PROG`
    // (read from stdin, decompress THROUGH an arbitrary program) — the same
    // bytes->interpreter sink family as tar's -I. The classifier's own
    // compression rule knows this; hasArchiveExecSink must too, because the
    // deep substitution loop in index.ts re-runs ONLY hasArchiveExecSink +
    // egress on normalized bodies (gzip -I hidden behind ≥2 backtick layers
    // previously read->ALLOW).
    if (base === 'gzip' || base === 'gunzip' || base === 'xz' || base === 'unxz' ||
        base === 'bzip2' || base === 'bunzip2' || base === 'lz4' || base === 'lzma' ||
        base === 'unlzma' || base === 'lzop' ||
        ['gzip.exe', 'gunzip.exe', 'xz.exe', 'bzip2.exe', 'lz4.exe', 'lzma.exe', 'lzop.exe'].includes(base)) {
      const rest = tokens.slice(i).map((t) => t.toLowerCase())
      for (let k = 0; k < rest.length; k++) {
        const tl = rest[k]
        if (tl === '-i' || tl === '--use-compress-program') {
          const v = rest[k + 1] ?? ''
          if (!ARCHIVE_COMPRESSORS.has(v) && v !== '') return true
          k++
          continue
        }
        if (tl.startsWith('-i') && tl.length > 2 && !tl.startsWith('--')) {
          const v = tl.slice(2)
          if (!ARCHIVE_COMPRESSORS.has(v) && v !== '') return true
        }
        if (tl.startsWith('--use-compress-program=')) {
          const v = tl.slice('--use-compress-program='.length)
          if (!ARCHIVE_COMPRESSORS.has(v) && v !== '') return true
        }
      }
      return false
    }
    // A real non-archive command (sed, perl, gzip, ...): its -i is its own.
    return false
  }
  return false
}

/**
 * Pure-listing / print / dry-run archive operations that write nothing to
 * disk: `tar -t|--list|-O|--to-stdout`, `unzip -l|-p|-Z`, `7z l|i`,
 * `rsync -n|--dry-run` (including glued short clusters such as -an). These
 * are classified read so an unprotected system cwd (e.g. /usr/local) does
 * not deny a zero-write operation (review-029-f1f2 (c)).
 */
function isReadOnlyArchiveOp(cmd: string, command: string): boolean {
  const tokens = tokenize(command)
  if (cmd === 'tar') {
    for (const t of tokens) {
      if (t === '--list' || t === '--to-stdout' || t === '-t' || t === '-O') return true
      if (t.startsWith('-') && !t.startsWith('--') && t.length > 2 &&
          (t.slice(1).includes('t') || t.slice(1).includes('O'))) return true
    }
    return false
  }
  if (cmd === 'unzip') {
    return tokens.some((t) => t === '-l' || t === '--list' || t === '-p' || t === '-Z')
  }
  if (cmd === '7z' || cmd === '7zz' || cmd === '7za') {
    const sub = (tokens[1] ?? '').toLowerCase()
    return sub === 'l' || sub === 'i'
  }
  if (cmd === 'rsync') {
    const short = tokens.filter((t) => t.startsWith('-') && !t.startsWith('--') && t.length > 1)
    return tokens.some((t) => t === '--dry-run' || t === '-n') ||
      short.some((t) => t.slice(1).includes('n'))
  }
  return false
}

/**
 * Extract file paths that a command might modify.
 * Best-effort heuristic; quote-aware so spaced paths survive.
 */
function extractWritePaths(command: string): string[] {
  const paths: string[] = []
  const tokens = tokenize(command)
  // B-F-abs-prefix: the verb may arrive with a path prefix (`/usr/bin/touch`,
  // `/opt/homebrew/bin/rm`, `./tools/tar`) — normalize to the basename so the
  // verb-specific target extraction below fires. Without this, an
  // absolute-path verb fell into the implicit-target branch with an empty
  // targetPaths and was vouchsafed by session-cwd coverage alone, allowing
  // out-of-workspace writes (`/bin/rm -rf /etc/...` -> ALLOWED).
  const cmd = ((tokens[0] ?? '').replace(/^['"]+|['"]+$/g, '')).split('/').pop().toLowerCase()

  // Redirection targets: > file, >> file, 1> file, &> file (and glued forms
  // like >file / 2>>file). The next token is the target.
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (/^(?:\d?>>?|&>>?)$/.test(t)) {
      if (tokens[i + 1] !== undefined) paths.push(tokens[i + 1])
      i++
      continue
    }
    const glued = t.match(/^(?:\d?>>?|&>>?)(?![&\d=])(.+)$/)
    if (glued && glued[1]) paths.push(glued[1])
    // B-F8-5: a word GLUED to the redirect operator with no space at all —
    // `echo P>/tmp/x` / `echo P>>/tmp/x` — bash redirects onto the target
    // even without whitespace, and the classifier must not let the
    // cwd-constraint escape through the missing space. Only tokens that
    // START with a non-redirect word match here (a bare `>file` token is
    // already handled by the glued branch above).
    const tailGlued = t.match(/^(.+?)(?<=[^=])(?:\d?>>?|&>>?)(?![&\d=])(.+)$/)
    if (tailGlued && tailGlued[2]) paths.push(tailGlued[2])
  }

  // Glued WRITE-typed option values: `--output=…`, `--out=…`, `-o=…`,
  // `--target=…`, `--dest=…`, `--destination=…` — the value is a write
  // target even for otherwise-read commands (sort --output=). Deliberately
  // NOT a generic path-like extraction: `--files-from=…` / `--from-file=…`
  // are READ inputs (their values belong in the read-side extraction) and
  // feeding them into the write path list would deny legitimate in-scope
  // writes whenever the input list lives outside the protected prefix.
  const WRITE_VALUE_FLAGS = new Set([
    '--output', '--out', '-o', '--target', '--dest', '--destination',
    '--outfile', '--output-file', '--target-directory', '--dest-dir',
    '--destination-directory', '--output-directory',
  ])
  for (const t of tokens) {
    if (!t.startsWith('-')) continue
    const eq = t.indexOf('=')
    if (eq <= 1) continue
    const flag = t.slice(0, eq)
    if (!WRITE_VALUE_FLAGS.has(flag)) continue
    const val = t.slice(eq + 1)
    if (val && (val.startsWith('/') || val.startsWith('~') || val.includes('/'))) {
      paths.push(val)
    }
  }

  // curl -o/--output SEPARATE values (`-o /tmp/x`): the download lands on a
  // local path, so it must be extracted or legitimate `curl -o /tmp/x`
  // downloads get blocked as unprotected writes (0.2.6 edge 2 fix side).
  // -O/--remote-name writes into cwd using the remote basename; there is no
  // explicit target token, so synthesize cwd for the rollback check.
  if (cmd === 'curl') {
    let hasRemoteName = false
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      if (t === '-o' || t === '--output' || t === '--output-file' || t === '--outfile') {
        const v = tokens[i + 1]
        if (v && !v.startsWith('-') && !/^https?:\/\//.test(v)) {
          paths.push(v)
          i++
        }
        continue
      }
      if (t === '--remote-name' || t === '--remote-name-all') {
        hasRemoteName = true
        continue
      }
      // -O in a short cluster (-sO, -O, -sfLO). A lowercase `-o` anywhere
      // consumes the rest as a filename, so only the letters before it count.
      if (t.startsWith('-') && !t.startsWith('--')) {
        const oIdx = t.indexOf('o')
        const head = oIdx === -1 ? t.slice(1) : t.slice(1, oIdx)
        if (head.includes('O')) hasRemoteName = true
      }
    }
    if (hasRemoteName) paths.push(process.cwd())
  }

  if (['rm', 'mv', 'cp', 'touch', 'mkdir', 'rmdir', 'chmod', 'chown',
       'truncate', 'dd', 'install', 'ln', 'unlink', 'trash'].includes(cmd)) {
    for (let i = 1; i < tokens.length; i++) {
      const tok = tokens[i]
      // dd key=value operands: `of=` is the write target (and `if=` is the
      // read input, handled in extractReadPaths). These are NOT env
      // assignments — without this, `dd of=/tmp/x` was never extracted at all
      // (the generic skip treats `of=…` as FOO=bar).
      if (cmd === 'dd') {
        if (tok.startsWith('of=')) { paths.push(tok.slice(3)); continue }
        if (tok.startsWith('if=')) continue // read side, handled there
      }
      if (tok.startsWith('-')) {
        continue
      }
      // Skip leading env assignments (FOO=bar); the rest are paths.
      if (tok.length > 0 && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
        paths.push(tok)
      }
    }
  }

  // tee output file: first non-flag argument.
  if (cmd === 'tee') {
    for (let i = 1; i < tokens.length; i++) {
      if (!tokens[i].startsWith('-')) {
        paths.push(tokens[i])
        break
      }
    }
  }

  // sed -i / perl -i / ruby -i in-place edits: after the -i flag there is an
  // optional backup-suffix token (macOS passes ''), then the script, then the
  // target files. `-i` may ride inside a short cluster (`perl -pi`,
  // `ruby -pi`, `perl -ni`, `perl -pi.bak`) — B1 regression: without the
  // cluster match, `perl -pi -e 's/x/y/' /etc/hosts` was classified local_exec
  // with zero write targets and sailed through.
  if (cmd === 'sed' || cmd === 'perl' || cmd === 'ruby') {
    let idx = -1
    for (let k = 0; k < tokens.length; k++) {
      const t = tokens[k]
      if (t === '-i') { idx = k; break }
      if (t.startsWith('-') && !t.startsWith('--') && /^[a-zA-Z0-9]*i(?:\.\S+)?$/.test(t.slice(1))) {
        idx = k
        break
      }
    }
    if (idx >= 0) {
      let j = idx + 1
      if (tokens[idx] === '-i' && tokens[j] === '') j++ // macOS: -i '' suffix
      // Skip remaining flags AND -e/-E/-M script values so the trailing
      // non-flag tokens are the real target files (`perl -pi -e 's/x/y/'
      // /etc/hosts` → /etc/hosts, not the script text).
      while (j < tokens.length) {
        const t = tokens[j]
        // -e / -E / -M / -m take a value (script or module); a short cluster
        // ending in `e` (-pe, -ne) also carries the script value after it.
        if (t === '-E' || t === '-M' || t === '-m' || /^-[a-zA-Z]*e$/.test(t)) { j += 2; continue }
        if (t.startsWith('-')) { j++; continue }
        break
      }
      for (; j < tokens.length; j++) {
        if (tokens[j] && !tokens[j].startsWith('-')) paths.push(tokens[j])
      }
    }
  }

  // R1: media/document converter outputs — the trailing non-flag token is the
  // output file (ffmpeg -y -i IN.m4a -ar 16000 OUT.wav; avconvert), while the
  // `-i` INPUT marker must be skipped. `-f null -` probes write nothing.
  // soffice writes converted files into `--outdir DIR`. ffprobe is a pure
  // metadata probe (stdout only) and must NOT get an output extraction —
  // `ffprobe in.mov` would otherwise mis-flag its input as a write target
  // (review T3).
  if (cmd === 'ffmpeg' || cmd === 'avconvert' || cmd === 'afconvert') {
    // Help mode: no output file to extract (`ffmpeg -h long` must not yield
    // a phantom write target — review T3).
    if (tokens.some((t) => t === '-h' || t === '-help' || t === '--help')) return paths
    for (let i = 1; i < tokens.length; i++) {
      const tok = tokens[i]
      if (tok.startsWith('-')) continue
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) continue
      if (tokens[i - 1] === '-i') continue // ffmpeg input marker
      if (tok === '-') continue // stdout sink (`-f null -` probe)
      // Any token carrying a redirection (<, >, &) is not an output file —
      // covers `2>&1`, `2>/dev/null`, `>log` glued forms (review T3).
      if (/[<>]/.test(tok)) continue
      // Last non-flag token is the output; earlier bare tokens are inputs
      // that are not write targets.
      if (i === tokens.length - 1) paths.push(tok)
    }
  }
  if (cmd === 'soffice' || cmd === 'libreoffice') {
    for (let i = 1; i < tokens.length; i++) {
      if (tokens[i] === '--outdir' && tokens[i + 1]) {
        paths.push(tokens[i + 1])
        break
      }
    }
  }
  // pdftotext IN OUT: with an explicit output file the trailing non-flag
  // token is the write target; a bare `pdftotext -layout IN` writes to stdout
  // (only 1 non-flag token → nothing extracted).
  if (cmd === 'pdftotext') {
    const nonFlags = tokens.slice(1).filter(
      (t) => !t.startsWith('-') && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(t) &&
             !/^(?:\d*[<>]&?\d*|\d*[<>]{1,2}|&[<>])$/.test(t),
    )
    if (nonFlags.length >= 2) paths.push(nonFlags[nonFlags.length - 1])
  }
  // swiftc -o OUT: the compile output path decides write permission.
  if (cmd === 'swiftc' || cmd === 'rustc' || cmd === 'javac' || cmd === 'kotlinc') {
    for (let i = 1; i < tokens.length; i++) {
      if (tokens[i] === '-o' && tokens[i + 1]) {
        paths.push(tokens[i + 1])
        break
      }
    }
  }
  // R1 review N1: converters added to local_exec must expose their output
  // paths or writes to /etc & co. would sail through as local_exec.
  // - magick/convert/qpdf/mutool: positional output = trailing non-flag token
  //   (only when ≥2 non-flag tokens, so a bare input probe stays a read).
  // - gs: -sOutputFile=FILE and -o FILE.
  // - textutil: -output FILE (;-stdout form writes nothing).
  if (cmd === 'magick' || cmd === 'convert' || cmd === 'qpdf') {
    const nonFlags = tokens.slice(1).filter(
      (t) => !t.startsWith('-') && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(t) &&
             !/[<>]/.test(t) && !/^(?:\d*[<>]&?\d*|\d*[<>]{1,2}|&[<>])$/.test(t),
    )
    if (nonFlags.length >= 2) paths.push(nonFlags[nonFlags.length - 1])
  }
  // mutool: `mutool draw -o OUT in.pdf` — the -o value is the output; the
  // trailing positional is the INPUT. Positional fallback only when -o absent.
  if (cmd === 'mutool') {
    const oIdx = tokens.indexOf('-o')
    if (oIdx !== -1 && tokens[oIdx + 1]) {
      paths.push(tokens[oIdx + 1])
    } else {
      const nonFlags = tokens.slice(1).filter(
        (t) => !t.startsWith('-') && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(t) &&
               !/[<>]/.test(t) && !/^(?:\d*[<>]&?\d*|\d*[<>]{1,2}|&[<>])$/.test(t),
      )
      if (nonFlags.length >= 2) paths.push(nonFlags[nonFlags.length - 1])
    }
  }
  if (cmd === 'gs') {
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      const eq = t.indexOf('=')
      if (t.startsWith('-sOutputFile=') && t.slice(t.indexOf('=') + 1)) {
        paths.push(t.slice(t.indexOf('=') + 1))
      }
      if (t === '-o' && tokens[i + 1]) {
        paths.push(tokens[i + 1])
        break
      }
      void eq
    }
  }
  if (cmd === 'textutil') {
    for (let i = 1; i < tokens.length; i++) {
      if (tokens[i] === '-output' && tokens[i + 1]) {
        paths.push(tokens[i + 1])
        break
      }
    }
  }

  // Archive / sync commands with implicit targets (review-029-r1 F1):
  // without extraction these were classified file_write with 0 targets, and
  // the zero-target protection branch could not enforce a workspace boundary,
  // so `tar -cf /out/…` / `rsync -a S/ OUT/` / `unzip -d OUT …` could write
  // outside the session with no baseline. Extract their real write targets so
  // they flow through the normal per-target boundary + git-baseline checks.
  if (cmd === 'tar') {
    let archivePath: string | undefined
    let changeDir: string | undefined
    let mode = 'create' // tar with no action letter creates an archive
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      if (t === '-f' || t === '--file') {
        const v = tokens[i + 1]
        if (v && !v.startsWith('-')) { archivePath = v; i++ }
        continue
      }
      if (t.startsWith('--file=')) { archivePath = t.slice(7); continue }
      if (t === '-C' || t === '--directory') {
        const v = tokens[i + 1]
        if (v) { changeDir = v; i++ }
        continue
      }
      if (t.startsWith('--directory=')) { changeDir = t.slice(12); continue }
      if (t === '-x' || t === '--extract' || t === '--get' || t === '-t' ||
          t === '--list' || t === '-d' || t === '--diff' || t === '--compare') {
        mode = 'extract'
        continue
      }
      if (t === '-c' || t === '--create' || t === '-r' || t === '--append' ||
          t === '-u' || t === '--update') {
        mode = 'create'
        continue
      }
      if (t.startsWith('-') && !t.startsWith('--')) {
        // Short-option cluster: `-czf` contains the `f` marker whose value is
        // the next token; `-C` consumes the next token (or a glued value
        // `-Cdir`) as the directory. An action letter (x/c/t/d/r/u) re-marks
        // the mode.
        const letters = t.slice(1)
        if (letters.includes('C')) {
          const rest = letters.slice(letters.indexOf('C') + 1)
          if (rest) { changeDir = rest }
          else if (i + 1 < tokens.length && !tokens[i + 1].startsWith('-')) {
            changeDir = tokens[i + 1]
            i++
          }
        }
        if (letters.includes('x') || letters.includes('t') || letters.includes('d')) mode = 'extract'
        if (letters.includes('c') || letters.includes('r') || letters.includes('u')) mode = 'create'
        if (letters.includes('f') && i + 1 < tokens.length && !tokens[i + 1].startsWith('-') &&
            !letters.includes('C')) {
          archivePath = tokens[i + 1]
          i++
        }
        continue
      }
      // Bare action cluster (GNU/bsd tar traditional form): `tar xf a.tar`
      // carries no `-` before the action letters. Only treat a token as a
      // bare cluster when its FIRST letter is an action letter and the rest
      // are tar option letters — a plain file name like `backup` must not be
      // mistaken for one (review-l5b-0.2.10d B5-1).
      if (!t.startsWith('-') && !archivePath && /^[xctdru][xctdruzjJvhwKmMPWgf]*$/.test(t)) {
        const letters = t
        if (letters.includes('x') || letters.includes('t') || letters.includes('d')) mode = 'extract'
        if (letters.includes('c') || letters.includes('r') || letters.includes('u')) mode = 'create'
        if (letters.includes('f') && i + 1 < tokens.length && !tokens[i + 1].startsWith('-')) {
          archivePath = tokens[i + 1]
          i++
        }
      }
    }
    // `-C DIR` is a real write directory in BOTH create and extract modes —
    // extract mode additionally lands extracted members there. Push it
    // unconditionally (unless pure listing, which writes nothing) so a
    // `tar xf a.tar -C link/../dir` target flows through toAbsolute()/the B4
    // sentinel and the per-target boundary instead of vanishing into a
    // zero-target allow (review-l5b-0.2.10d B5-1).
    if (changeDir) {
      const listing = tokens.some((t) => t === '-t' || t === '--list' ||
        (t.startsWith('-') && !t.startsWith('--') && t.slice(1).includes('t')) ||
        (t === '--to-stdout' || t === '-O') ||
        /^[xctdru][xctdruzjJvhwKmMPWgf]*$/.test(t) && t.includes('t'))
      if (!listing) {
        paths.push(changeDir)
        // create mode with -C also writes the archive file itself
        if (mode === 'create' && archivePath) paths.push(archivePath)
      }
    } else if (mode === 'extract') {
      if (!tokens.some((t) => t === '--to-stdout' || t === '-O')) {
        // Extraction lands in the session cwd; synthesize it so the boundary
        // check can approve only rollback-covered directories. Pure listing
        // (-t/--list) and member-to-stdout (-O/--to-stdout) write nothing and
        // must NOT synthesize a write target (review-029-f1f2 (c)).
        const listing = tokens.some((t) => t === '-t' || t === '--list' ||
          (t.startsWith('-') && !t.startsWith('--') && t.slice(1).includes('t')) ||
          (/^[xctdru][xctdruzjJvhwKmMPWgf]*$/.test(t) && t.includes('t')))
        if (!listing) paths.push(process.cwd())
      }
    } else if (archivePath) {
      paths.push(archivePath)
    }
  }
  if (cmd === 'unzip') {
    // -p / -Z / -l / -q -l print/scan/list modes write nothing to disk.
    if (tokens.some((t) => t === '-p' || t === '-Z' || t === '--pipe' ||
        t === '-l' || t === '--list')) {
      // no write target
    } else {
      let outDir: string | undefined
      for (let i = 1; i < tokens.length; i++) {
        if (tokens[i] === '-d' && tokens[i + 1]) { outDir = tokens[i + 1]; break }
      }
      paths.push(outDir ?? process.cwd())
    }
  }
  if (cmd === 'rsync') {
    // Local-only rsync (remote forms are classified network): the last
    // positional argument is the destination. `--dry-run`/`-n` (including a
    // glued short cluster such as -an) writes nothing.
    const short = tokens.filter((t) => t.startsWith('-') && !t.startsWith('--') && t.length > 1)
    const dryRun = tokens.some((t) => t === '--dry-run' || t === '-n') ||
      short.some((t) => t.slice(1).includes('n'))
    if (!dryRun) {
      const positionals = tokens.slice(1).filter(
        (t) => !t.startsWith('-') && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(t),
      )
      if (positionals.length >= 2) {
        const dst = positionals[positionals.length - 1]
        if (!dst.includes(':') && !dst.includes('::')) paths.push(dst)
      }
    }
  }
  if (cmd === '7z' || cmd === '7zz' || cmd === '7za') {
    // Subcommand `x`/`e` extract (to -o<dir> or cwd); `a`/`u`/`d` operate on
    // the archive named as the first positional. `l` (list) and `i` (info)
    // write nothing.
    const sub = (tokens[1] ?? '').toLowerCase()
    if (sub === 'x' || sub === 'e') {
      const o = tokens.find((t) => t.startsWith('-o'))
      if (o && o.length > 2) paths.push(o.slice(2))
      else paths.push(process.cwd())
    } else if ((sub === 'a' || sub === 'u' || sub === 'd')) {
      const first = tokens.slice(2).find((t) => !t.startsWith('-'))
      if (first) paths.push(first)
    }
  }
  if (cmd === 'zip' || cmd === 'zipinfo' || cmd === 'unzip') {
    if (cmd === 'zip') {
      // `zip out.zip files…`: the first positional is the archive being
      // written; `-d`/`-x` are membership filters, not write targets.
      const first = tokens.slice(1).find((t) => !t.startsWith('-'))
      if (first) paths.push(first)
    }
  }

  // B7: zero-target / implicit-target writers whose options the extractor
  // missed — without extraction they classify as file_write with 0 targets and
  // sail through the cwd-rollback allowance into an unprotected path.
  // cpio: `-D DIR` / `--directory DIR` is where extracted members land.
  if (cmd === 'cpio') {
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      if ((t === '-D' || t === '--directory') && tokens[i + 1]) { paths.push(tokens[i + 1]); break }
      if (t.startsWith('--directory=')) { paths.push(t.slice(12)); break }
    }
  }
  // rar/unrar: `x`/`e` extract into cwd, or `-wDIR`/`-oDIR` when given.
  if (cmd === 'rar' || cmd === 'unrar') {
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      if (t.startsWith('-w') && t.length > 2) { paths.push(t.slice(2)); break }
      if (t.startsWith('-o') && t.length > 2 && t[2] !== '+' && t[2] !== '-' && t[2] !== 'p') {
        paths.push(t.slice(2))
        break
      }
    }
  }
  // zstd: `-o OUT` separate value (the glued `--output=` form is already
  // covered); without `-o` the input is compressed in place (f → f.zst).
  if (cmd === 'zstd' || cmd === 'unzstd') {
    let hasOut = false
    for (let i = 1; i < tokens.length; i++) {
      if (tokens[i] === '-o' && tokens[i + 1] && !tokens[i + 1].startsWith('-')) {
        paths.push(tokens[i + 1])
        hasOut = true
        break
      }
    }
    if (!hasOut) {
      const first = tokens.slice(1).find((t) => !t.startsWith('-'))
      if (first) paths.push(first)
    }
  }
  // gzip/bzip2/xz/lz4 compress or decompress IN PLACE: the input file is the
  // write target (`gzip /etc/hosts` rewrites it → /etc/hosts.gz). Decompress
  // to stdout (`-dc` / `-d -c`) writes no input file.
  if (cmd === 'gzip' || cmd === 'gunzip' || cmd === 'bzip2' || cmd === 'bunzip2' ||
      cmd === 'xz' || cmd === 'unxz' || cmd === 'lz4' || cmd === 'lzop') {
    const decompressStdout = tokens.some((t, i) =>
      (t === '-dc' || t === '-cd' || t === '--stdout' || t === '--to-stdout') ||
      (t === '-d' && tokens.some((u, j) => j !== i && (u === '-c' || u === '--stdout'))))
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      if (t.startsWith('-')) continue
      if (t === '-') continue // stdout sink
      if (t === '<') { i++; continue } // stdin redirect: the next token is a read input, not a write target
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) continue
      if (decompressStdout) continue // input is read, output goes to stdout
      paths.push(t)
    }
  }
  // rar/unrar: `x <archive> [dest-dir]` extracts INTO dest-dir — the trailing
  // non-flag positional is the write destination (`rar x a.rar /srv/out`).
  if (cmd === 'rar' || cmd === 'unrar') {
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      if (t.startsWith('-')) continue
      if (t.endsWith('.rar') || t.endsWith('.zip') || t.endsWith('.7z')) continue
      paths.push(t)
      break
    }
  }
  // ed/ex/vim open a FILE for editing — the first non-flag positional is the
  // write target (`ed /etc/hosts` can rewrite /etc/hosts; `vim -c ':w /tmp/x'`
  // is separately handled by the editor-injection detector).
  if (cmd === 'ed' || cmd === 'ex' || cmd === 'vim' || cmd === 'vi' || cmd === 'nvim') {
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      if (t.startsWith('-')) continue
      if (t.startsWith('+') || t === '-') continue
      if (t === '--') continue
      paths.push(t)
      break
    }
  }
  // patch: `-d DIR` chdirs before applying hunks — writes land under DIR.
  if (cmd === 'patch') {
    for (let i = 1; i < tokens.length; i++) {
      if (tokens[i] === '-d' && tokens[i + 1]) { paths.push(tokens[i + 1]); break }
      if (tokens[i].startsWith('--directory=')) { paths.push(tokens[i].slice(12)); break }
    }
  }
  // find -exec <copy-verb> {} <target>: the trailing non-placeholder token is
  // the write destination (`find . -name x -exec cp {} /tmp/out \;`).
  // Deletion verbs keep their existing actionVerbDestructive handling.
  if (cmd === 'find' || cmd === 'fd') {
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]
      if (t !== '-exec' && t !== '-execdir' && t !== '-ok' && !t.startsWith('-exec')) continue
      const verb = tokens[i + 1]
      if (!verb || verb.startsWith('-')) continue
      if (!['cp', 'mv', 'tee', 'dd', 'install', 'ln'].includes(verb.toLowerCase())) continue
      for (let j = i + 2; j < tokens.length; j++) {
        const a = tokens[j]
        if (a === ';' || a === '+' || a === '{}') continue
        if (a.startsWith('-')) break
        let k = j
        while (k + 1 < tokens.length) {
          const nxt = tokens[k + 1]
          if (nxt === ';' || nxt === '+' || nxt === '{}') break
          if (nxt.startsWith('-')) break
          k++
        }
        paths.push(tokens[k])
        break
      }
    }
  }

  return paths.filter(
    (p) => p.length > 0 && p !== '/dev/null' && p !== '/dev/stdout',
  )
}

/* ------------------------------------------------------------------ */
/* Interpreter-wrapped argv extraction (R5)                             */
/* ------------------------------------------------------------------ */

/**
 * Pull the wrapped executable out of interpreter inline code so it is
 * classified on its own argv. Covers the bypass forms observed in the
 * production audit: python subprocess/os, node child_process, and
 * process.kill.
 *
 * N3 (review): array/list arguments are reassembled into a full command
 * string and re-classified — `['bash','-c','curl …']` must classify as the
 * inner curl, not as a safe `bash`.
 *
 * Returns null when no wrapped executable is visible (plain print/side-effect
 * code stays local_exec); the caller then checks DANGEROUS_CALL_PATTERNS and
 * fails closed to unknown when a dangerous call site cannot be verified.
 */
/**
 * Shared inline-code extraction (H4): strip environment-style flags that do
 * NOT carry code (--input-type=module/commonjs, --experimental-*, --no-*)
 * BEFORE matching `-c/-e/--eval CODE`. The old regex matched
 * `--input-type=module` as a code-carrying flag, so
 * `node --input-type=module -e "import('child_process')…"` took `-e` as the
 * code and the N2 gate never fired. Both call sites (extractWrappedCommand
 * and the N2 branch in classifyBashCommand) MUST use this same function.
 */
/**
 * Y1: string-aware comment masking (mini-lexer). The previous regex masks
 * (`(^|[^:\w])//…` and `#[^\n]*`) ran on RAW code and any string literal
 * containing `//` or `#` washed out the REST OF THE LINE — e.g.
 * `const s='//'; import {writeFileSync as w} from 'node:fs'; w('/etc/x','a')`
 * collapsed to `const s='//'` and the write sailed through as allow. A
 * comment mask is lexical by nature: strings (single/double/backtick +
 * python triple-quoted), JS regex literals, `//` and node block comments,
 * plus `#` (python, only at line-start / after whitespace) must be told
 * apart. The output keeps line structure (comments become spaces, not
 * newlines) so line-anchored nets see unchanged positions.
 */
function maskComments(code: string, isPython = false): string {
  const out: string[] = []
  let i = 0
  const n = code.length
  const REGEX_PRECEDERS = /[=({\[,;:!&|?+\-*%^~<>]/
  const KW_RE = /\b(?:return|case|typeof|instanceof|in|of|new|delete|void|do|else|yield|await)$/
  while (i < n) {
    const ch = code[i]
    const prev = i > 0 ? code[i - 1] : ''
    // 1) strings — content is APPENDED VERBATIM (the nets must still see
    // 'node:fs', 'fs', mode strings etc.; only comments get blanked).
    if (ch === '"' || ch === "'" || ch === '`') {
      if (ch !== '`' && code.startsWith(ch.repeat(3), i)) {
        const end = code.indexOf(ch.repeat(3), i + 3)
        const stop = end === -1 ? n : end + 3
        out.push(code.slice(i, stop))
        i = stop
        continue
      }
      let j = i + 1
      while (j < n) {
        if (code[j] === '\\') { j += 2; continue }
        if (code[j] === ch) break
        if (ch !== '`' && code[j] === '\n') break // unclosed single-line string
        j++
      }
      const stop = j < n ? j + 1 : n
      out.push(code.slice(i, stop))
      i = stop
      continue
    }
    // 2) JS regex literal — only when the preceding token admits an expression
    if (ch === '/' && i + 1 < n && code[i + 1] !== '/' && code[i + 1] !== '*' &&
      (i === 0 || REGEX_PRECEDERS.test(prev) || KW_RE.test(code.slice(0, i)))) {
      let j = i + 1
      let inClass = false
      while (j < n) {
        if (code[j] === '\\') { j += 2; continue }
        if (code[j] === '[') inClass = true
        else if (code[j] === ']') inClass = false
        else if (code[j] === '/' && !inClass) break
        j++
      }
      const stop = j < n ? j + 1 : n
      out.push(code.slice(i, stop))
      i = stop
      continue
    }
    // 3) node line comment `//` (preceded by non-`:`, non-identifier)
    if (ch === '/' && code[i + 1] === '/' && prev !== ':' && !/[A-Za-z0-9_$]/.test(prev)) {
      while (i < n && code[i] !== '\n') { out.push(' '); i++ }
      continue
    }
    // 4) node block comment `/* … */`
    if (ch === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2)
      const stop = end === -1 ? n : end + 2
      for (; i < stop; i++) out.push(code[i] === '\n' ? '\n' : ' ')
      continue
    }
    // 5) python line comment `#` — in python any `#` outside a string starts
    // a comment (x=1#os.system('id') is legal python); in node `#` is a
    // private-field/shebang marker, so node keeps the whitespace/line-start
    // rule (round-9: no-space inline python comments were still denied).
    if (ch === '#' && (isPython || i === 0 || /\s/.test(prev))) {
      while (i < n && code[i] !== '\n') { out.push(' '); i++ }
      continue
    }
    out.push(ch)
    i++
  }
  return out.join('')
}

function extractInlineCode(rest: string): string {
  let s = rest.trim()
  // N4/J3: strip ALL leading node flags (--flag or --flag=value) before the
  // code-carrying flag. The whitelist of env flags (--input-type=, --no-*,
  // --experimental-*) missed `--experimental-default-type=module` (equals
  // form), reopening the H4 extraction hole via experimental flags. Only
  // leading flags are removed so a `--flag` inside the -e code string is
  // untouched. J3: --eval must NOT be stripped here — `--eval  CODE`
  // (space form) was consumed by the flag loop and the code never
  // extracted; the negative lookahead keeps --eval for the extract match.
  let prev = ''
  while (s !== prev) {
    prev = s
    s = s.replace(/^--(?!=?eval\b)[a-zA-Z-]+(?:=\S+)?\s+/, '')
  }
  const m = s.match(/^(?:-c|-e|--eval)\s*(?:=\s*)?(?:"([^"]*)"|'([^']*)'|(\S+))/)
  return m?.[1] ?? m?.[2] ?? m?.[3] ?? ''
}

function extractWrappedCommand(rest: string, isPython = false): { command: string; kind: 'exec' | 'kill'; shellString?: boolean } | null {
  // python3 -m MODULE … — module mode runs a real command (python3 -m pip
  // install x is package management, python3 -m http.server is a local server).
  const moduleM = rest.match(/^(?:-m|-m=|--module)\s*([A-Za-z0-9_.-]+)/)
  if (moduleM) {
    const mod = moduleM[1]
    if (mod === 'pip' || mod === 'pip3') {
      const args = rest.replace(/^(?:-m|-m=|--module)\s*[A-Za-z0-9_.-]+\s*/, '').trim()
      return { command: `pip3 ${args}`.trim(), kind: 'exec' }
    }
    if (mod === 'http.server' || mod === 'SimpleHTTPServer') {
      return { command: 'python3 http.server', kind: 'exec' }
    }
    return null
  }
  const code = maskComments(extractInlineCode(rest), isPython)
  if (!code) return null

  // Reassemble a python list literal into a shell-ish command string:
  // ['bash','-c','curl http://x'] → bash -c "curl http://x" (each element
  // re-quoted so tokenize keeps embedded spaces inside one token).
  const pyList = code.match(
    /(?:subprocess\.(?:run|call|check_call|check_output|Popen)\s*\(\s*\[\s*)((?:"[^"]*"|'[^']*')(?:\s*,\s*(?:"[^"]*"|'[^']*'))*)\s*\]/,
  )
  if (pyList) {
    const els = pyList[1].match(/["'][^"']*["']/g) ?? []
    // First element is the executable (bare); flags stay bare (a quoted -c
    // would not match the shell `-c` branch); the rest keep quotes so
    // embedded spaces survive tokenize:
    // ['bash','-c','curl http://x'] → bash -c "curl http://x"
    const joined = els.length > 0
      ? [els[0].slice(1, -1), ...els.slice(1).map((e) => {
          const raw = e.slice(1, -1)
          return raw.startsWith('-') ? raw : `"${raw}"`
        })].join(' ')
      : ''
    if (joined) return { command: joined, kind: 'exec' }
  }
  // node spawn/execFile with separate args array: spawn('rm',['-rf','/tmp/x'])
  const ndArgs = code.match(
    /(?:child_process\.)?(?:execFileSync|execFile|spawn|spawnSync)\s*\(\s*["']([^"']+)["']\s*,\s*\[\s*((?:"[^"]*"|'[^']*')(?:\s*,\s*(?:"[^"]*"|'[^']*'))*)\s*\]/,
  )
  if (ndArgs) {
    const els = ndArgs[2].match(/["'][^"']*["']/g) ?? []
    const joined = [ndArgs[1], ...els.map((e) => {
      const raw = e.slice(1, -1)
      return raw.startsWith('-') ? raw : `"${raw}"`
    })].join(' ')
    return { command: joined, kind: 'exec' }
  }
  // python: subprocess.run(['cmd', 'a']) first-element fallback /
  // os.system('cmd') / os.popen('cmd')
  const py = code.match(
    /(?:subprocess\.(?:run|call|check_call|check_output|Popen)\s*\(\s*\[\s*["']([^"']+)["']|os\.(?:system|popen)\s*\(\s*["']([^"']+)["'])/,
  )
  if (py) {
    const cmd = py[1] ?? py[2] ?? ''
    // H1: os.system/os.popen are shell-string execution primitives — the
    // string can hold ANY command and a benign-looking literal cannot be
    // proven safe against concatenation, so mark it shellString and let the
    // caller fail closed even when the inner string classifies local/read.
    const shellString = py[2] != null
    if (cmd) return { command: cmd, kind: 'exec', shellString }
  }
  // python requests/urllib direct network calls in inline code
  const net = code.match(/(?:requests\.(?:get|post|put|delete|head)\s*\(\s*["'](https?:\/\/[^"']+)["']|urllib\.request\.urlopen\s*\(\s*["'](https?:\/\/[^"']+)["'])/)
  if (net) {
    const url = net[1] ?? net[2] ?? ''
    if (url) return { command: `curl ${url}`, kind: 'exec' }
  }
  // node: child_process.execSync('cmd') / exec('cmd') string forms
  const nd = code.match(
    /child_process\.(?:execSync|exec|execFileSync|execFile|spawn|spawnSync)\s*\(\s*["']([^"']+)["']/,
  )
  if (nd) {
    const cmd = nd[1] ?? ''
    if (cmd) return { command: cmd, kind: 'exec' }
  }
  if (/\bprocess\.kill\s*\(/.test(code)) return { command: 'kill', kind: 'kill' }
  return null
}

/**
 * N2 fail-closed gate (review M1/M2 rewrite).
 *
 * The previous regex list had symmetric holes and overreach at once:
 * aliased/indirect call forms (`process['kill'](`, `const f=fetch; f(URL)`,
 * `getattr(s,'run')(...)`, `import subprocess as s; s.run(...)`) sailed
 * through, while plain read-only stdlib calls (`os.getcwd()`,
 * `shutil.which()`, `pathlib.Path('.').exists()`) were denied. This rewrite
 * flips the semantics:
 *
 *  1. When a HIGH-RISK module/capability (subprocess/os/shutil/pathlib/
 *     requests/urllib + node child_process/process/fetch/require) enters the
 *     code block in ANY form (import x as / from x import / require() /
 *     destructure / bare identifier), the block is treated as untrusted:
 *     every call that the extractor did NOT successfully verify is
 *     fail-closed unknown.
 *  2. Provably read-only member calls (os.getcwd, os.path.join, shutil.which,
 *     pathlib.Path(...).exists, process.env, fs.readFileSync, console.log...)
 *     are stripped FIRST so normal agent behavior is not denied (M2).
 *  3. Dynamic/indirect shapes (subscript `m['run'](`, getattr, module alias
 *     member calls, aliased const = fetch/requests..., dangerous from-import
 *     aliases, bare dangerous names, dynamic import/require) all deny.
 */
function hasUnverifiableDanger(code: string, isPython = false): boolean {
  // K3/Y1: mask comments BEFORE any net runs with the string-aware lexer —
  // a `# open('/etc/x','w')` or `// p.write_text('a')` comment must not trip
  // the write nets, and a `'//'`/`'#'`/URL string must NOT wash out the rest
  // of its line (the Y1 fail-open the regex masks introduced).
  code = maskComments(code, isPython)
  // H3b/F3: python may load code from sys.path — a mutation targeting an
  // absolute path or a variable is unverifiable (a pure relative literal
  // stays inside the session cwd and is allowed).
  if (isPython) {
    const sysThreat = pythonSysPathThreat(code)
    if (sysThreat) return true
  }
  // K1/J1-spill: constructor names — literal Path/PurePath plus aliases from
  // `from pathlib import Path as P` (used by the bound-writer net AND the
  // section-0 strict-chain net, so aliased P('/x').write_text( still denies).
  const ctorNames = new Set(['Path', 'PurePath'])
  for (const m of code.matchAll(
    /\bfrom\s+pathlib\s+import\s+(?:Path|PurePath)(?:\s+as\s+(\w+))?\b/g,
  )) {
    if (m[1]) ctorNames.add(m[1])
  }
  const ctorReStr = [...ctorNames].join('|')
  // X1: fs bound to a RENAMED variable (const f=require('fs'), import f from
  // 'node:fs', import * as f, fs/promises submodule) — collected here so the
  // section-0 open-write-mode net and the read-only strip both cover the
  // alias, exactly like the literal `fs.` surface.
  const fsVarAliases = [
    ...(code.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(\s*['"](?:node:)?fs(?:\/promises)?['"]\s*\)/g) || []),
    ...(code.matchAll(/\bimport\s+(\w+)\s+from\s*['"](?:node:)?fs(?:\/promises)?['"]/g) || []),
    ...(code.matchAll(/\bimport\s*\*\s*as\s+(\w+)\s+from\s*['"](?:node:)?fs(?:\/promises)?['"]/g) || []),
  ].map((m) => m[1])
  const fsAliasesPart = fsVarAliases.length ? `|${fsVarAliases.join('|')}` : ''
  // Y3: builtins/io import-as aliases (import io as ii; ii.open('/etc/x','w'))
  // — the section-0 open-mode net only matched literal builtins./io./open.
  const biAliases = [
    ...(code.matchAll(/\bimport\s+(?:builtins|io)\s+as\s+(\w+)\b/g) || []),
  ].map((m) => m[1])
  const biAliasesPart = biAliases.length ? `|${biAliases.join('|')}` : ''
  // Round-9 blocker: `from io import open as op; op('/etc/x','w')` (NAME
  // rename, unlike the MODULE renames above) still sailed through — op is a
  // bare call, not a member. Collect from-import open aliases + module
  // aliases + two-hop rebinds (o2=op) into the BARE open nets below; the
  // mode/chain checks keep read-only uses allowed (op('/etc/hosts').read()).
  const openAliases = new Set<string>()
  for (const m of code.matchAll(
    /\bfrom\s+(?:io|builtins)\s+import\s+open(?:\s+as\s+(\w+))?\b/g,
  )) {
    if (m[1]) openAliases.add(m[1])
  }
  for (const m of code.matchAll(/\bimport\s+(?:builtins|io)\s+as\s+(\w+)\b/g)) {
    openAliases.add(m[1])
  }
  for (let i = 0; i < 3; i++) {
    for (const m of code.matchAll(/\b(?:const|let|var)?\s*(\w+)\s*=\s*(\w+)\b/g)) {
      if (openAliases.has(m[2])) openAliases.add(m[1])
    }
  }
  const openAliasesPart = [...openAliases].length ? `|${[...openAliases].join('|')}` : ''
  // 0) UNCONDITIONAL shapes — these are dangerous with or without any import
  // (H3): python builtin open() in a WRITE mode (w/a/x, optional b/+/t)
  // writes arbitrary paths, and Path-family write methods (Path('/etc/x')
  // .write_text(...), aliased P(...) from `from pathlib import Path as P`,
  // or an unimported call) write too. Read-mode open('/etc/hosts').read()
  // and Path(...).resolve()/exists() read-only calls stay allowed (the
  // read-only strip handles those). `[^;)]*` must swallow the path (string
  // or variable); a chr()-obfuscated argument can defeat it, but the literal
  // path is what the gate needs to catch.
  // NOTE: `(?<![\w.$])` on open means `obj.open('w')` (an unrelated object
  // method) is NOT caught (W1 mis-fire); explicit `builtins.open` / `io.open`
  // module-prefix forms ARE caught (real write channels).
  if (new RegExp(`(?<![\\w.$])\\b(?:open${openAliasesPart})\\s*\\([^)]*['"](?:[wax](?:[bt]\\+?|[bt])?|r(?:[bt])?\\+)[bt+]*['"]`).test(code)) return true
  if (new RegExp(`\\b(?:builtins|io${biAliasesPart})\\s*\\.\\s*open\\s*\\([^)]*['"](?:[wax](?:[bt]\\+?|[bt])?|r(?:[bt])?\\+)[bt+]*['"]`).test(code)) return true
  // K1: node fs.open/openSync — the SECOND argument is a mode string, same
  // charset as python open; write modes must deny (they were in the fs
  // read-only strip table, so fs.openSync('/etc/x','w') rode local_exec).
  // X1: the prefix also covers renamed bindings (f=require('fs'), import f
  // from 'node:fs') — their write-mode open must deny exactly like `fs.`.
  if (new RegExp(`\\b(?:fs${fsAliasesPart})\\.open(?:Sync)?\\s*\\([^)]*['"](?:[wax](?:[btx]\\+?|[btx])?|r(?:[bt])?\\+|rs\\+)[btx+]*['"]`).test(code)) return true
  if (/\b(?:require|import)\s*\(\s*['"](?:node:)?fs(?:\/promises)?['"]\s*\)\s*\.\s*open(?:Sync)?\s*\([^)]*['"](?:[wax](?:[btx]\+?|[btx])?|r(?:[bt])?\+|rs\+)[btx+]*['"]/.test(code)) return true
  // J2: open() strict chain with a write method — the no-mode form
  // (open('/etc/x').write('a')) has no mode literal at all, so the mode
  // scan above misses it; the .write call itself is the danger.
  if (new RegExp(`(?<![\\w.$])\\b(?:open${openAliasesPart})\\s*\\([^;)]*\\)\\s*\\.\\s*(?:write|truncate|writelines)\\s*\\(`).test(code)) return true
  if (new RegExp(`\\b(?:builtins|io${biAliasesPart})\\s*\\.\\s*open\\s*\\([^;)]*\\)\\s*\\.\\s*(?:write|truncate|writelines)\\s*\\(`).test(code)) return true
  // W2: the old ANY-identifier chain net (obj.writeFileSync( / Store()
  // .write_text() ) mis-denied unrelated classes — narrow it to Path-family
  // and open constructors only (aliased P(...) included via ctorNames).
  if (new RegExp(`\\b(?:${ctorReStr}|pathlib\\.\\w+|(?<![\\w.$])open)\\s*\\([^;)]*\\)\\s*\\.\\s*(?:write_text|write_bytes|unlink|mkdir|rmdir|rename|replace|touch|chmod|symlink_to|hardlink_to|open|write|truncate|writelines)\\s*\\(`).test(code)) return true

  // 0.5) N3/J2/W1: variables bound from a Path-family constructor or open()
  // get a write-method net. N3's original "constructor present → ANY
  // identifier's write call denies" was W1: it mis-fired on unrelated
  // classes/comments (the block is high-risk already, but an unrelated
  // obj.open('w') should stay local). Instead the BOUND names (+ one-hop
  // alias chains q=p, p already bound) are tracked and only their
  // write-method calls deny. Strict chains Path('x').write_text( are
  // unconditional in section 0; f=open('/etc/x','w'); f.write('a') — the
  // variable-held open — lands here. Runs BEFORE the high-risk check so
  // import-less blocks (f=open(...); f.write('a')) are covered too.
  const boundWriters = new Set<string>()
  const ctorRe = new RegExp(`\\b(?:const|let|var)?\\s*(\\w+)\\s*=\\s*(?:${ctorReStr}|\\w+\\.(?:Path|PurePath))\\s*\\(`, 'g')
  for (const m of code.matchAll(ctorRe)) boundWriters.add(m[1])
  for (const m of code.matchAll(
    /\b(?:const|let|var)?\s*(\w+)\s*=\s*open\s*\([^;)]*\)/g,
  )) boundWriters.add(m[1])
  for (const m of code.matchAll(/\bwith\s+open\s*\([^;)]*\)\s+as\s+(\w+)\b/g)) {
    boundWriters.add(m[1])
  }
  // one-hop alias chains (q = p): iterate a few rounds to chase re-binds.
  for (let i = 0; i < 3; i++) {
    for (const m of code.matchAll(
      /\b(?:const|let|var)?\s*(\w+)\s*=\s*(\w+)\b/g,
    )) {
      if (boundWriters.has(m[2])) boundWriters.add(m[1])
    }
  }
  if (boundWriters.size > 0) {
    for (const n of boundWriters) {
      if (new RegExp(`\\b${n}\\s*\\.\\s*(?:write_text|write_bytes|unlink|mkdir|rmdir|rename|replace|touch|chmod|symlink_to|hardlink_to|open|write|truncate|writelines)\\s*\\(`).test(code)) return true
    }
  }

  // 1) High-risk capability introduced into the block.
  const HIGH_RISK_IMPORT = [
    /\b(?:import|from)\s+(?:subprocess|os|shutil|pathlib|requests|urllib)\b/,
    /\brequire\(\s*['"](?:child_process|fs)['"]\s*\)/,
    /\bimport\(\s*['"](?:child_process|fs)['"]\s*\)/,
    /\bchild_process\b/,
    /\bprocess\b/,
    /\bfetch\b/,
    /\brequire\s*\(/,
    // H4: dynamic import() of ANY module is a capability injection point
    // (import('child_process').then(m=>m.execSync(...))); read-only imports
    // (import('path')) are stripped below by the symmetric import() list.
    /\bimport\s*\(/,
    // N2: ESM static named/default imports of fs / node:fs / node:child_process
    // (import {writeFileSync} from 'node:fs' — never seen by require()/import()
    // nets). child_process is also matched by \bchild_process\b; fs is not.
    // J4: source prefix covers fs/promises (import {cp} from 'node:fs/promises').
    /\bfrom\s*['"]node:(?:fs(?:\/promises)?|child_process)['"]/,
    /\bfrom\s*['"](?:fs(?:\/promises)?|child_process)['"]/,
  ]
  if (!HIGH_RISK_IMPORT.some((re) => re.test(code))) {
    // No high-risk module: keep only the bare dangerous-name net
    // (exec/eval/fetch/spawn...) for inline code without imports.
    // W2/K3: bare-name net must not catch MEMBER calls (Store().writeFileSync
    // ( — unrelated object methods mis-denied). (?<![\w.$]) keeps the net for
    // true bare calls; member forms are adjudicated by the module/binding
    // nets.
    return /(?<![\w.$])\b(?:execSync|execFileSync|spawnSync|spawn|Popen|check_call|check_output|urlopen|kill|system|popen|exec|eval|fetch|new\s+Function|runInNewContext|runInThisContext|writeFileSync|writeFile|appendFileSync|appendFile|rmSync|rm|unlinkSync|unlink|chmodSync|chmod|renameSync|rename|copyFileSync|copyFile|truncateSync|truncate|cp|mkdir|mkdirSync|rmdir|rmdirSync|symlink|symlinkSync|link|linkSync|chown|chownSync|createWriteStream|writeSync|fsyncSync|fsync|fdatasyncSync|fdatasync|futimesSync|futimes|fchmodSync|fchmod|fchownSync|fchown|ftruncateSync|ftruncate)\s*\(/.test(code)
  }

  // 2) Strip provably read-only member calls first (M2).
  const READONLY_MEMBERS = [
    // python os / os.path (read-only surface)
    '\\bos\\.(?:getcwd|listdir|scandir|stat|lstat|fstat|statvfs|access|getenv|getpid|getuid|getgid|geteuid|getegid|uname|environ|sep|name|path|linesep|devnull|curdir|pardir|altsep|extsep|pathsep|get_terminal_size|getloadavg|cpu_count|times|fwalk|walk)\\b',
    '\\bos\\.path\\.(?:join|basename|dirname|exists|isfile|isdir|islink|isabs|abspath|realpath|expanduser|expandvars|splitext|normpath|normcase|relpath|getsize|ismount|samefile|sameopenfile|samefile|commonpath|commonprefix|split|splitdrive|splitroot)\\b',
    '\\bshutil\\.(?:which|disk_usage|get_terminal_size|get_archive_formats|unpack_archive)\\b',
    // pathlib Path construction + read-only methods
    '\\bPath\\s*\\([^;\\n]*?\\)\\s*\\.\\s*(?:exists|is_file|is_dir|is_symlink|is_socket|is_fifo|is_block_device|is_char_device|stat|lstat|resolve|absolute|read_text|read_bytes|glob|rglob|iterdir|name|parent|parents|stem|suffix|suffixes|home|cwd|expanduser|joinpath|with_name|with_suffix|parts|anchor|drive|root|as_posix|as_uri|owner|group|match|samefile)\\b',
    '\\bpathlib\\.\\w+\\s*\\([^)]*\\)\\s*\\.\\s*(?:exists|is_file|is_dir|stat|lstat|resolve|absolute|read_text|read_bytes|glob|rglob|iterdir|name|parent|stem|suffix|home|cwd|expanduser|joinpath|parts|as_posix|samefile)\\b',
    // node process read-only surface
    '\\bprocess\\.(?:env|argv|cwd|pid|ppid|version|platform|arch|title|exitCode|stdin|stdout|stderr|execPath|execArgv|versions|release|uptime|hrtime|memoryUsage)\\b',
    '\\bconsole\\.\\w+\\s*\\(',
    // node fs read-only methods — inline chain (require('fs').readFileSync…)
    // AND variable-held forms (const fs=require('fs'); fs.existsSync(…)) (H7)
    // AND promises-namespace read-only members (N2 symmetric blind spot).
    // X1: the member prefix covers renamed bindings too, or f.readFileSync
    // (f=require('fs')) would be denied by the module-member net.
    '\\b(?:require|import)\\s*\\(\\s*[\'"](?:node:)?fs(?:\\/promises)?["\']\\s*\\)\\s*\\.\\s*(?:readFileSync|readFile|existsSync|statSync|lstatSync|readdirSync|readdir|realpathSync|realpath|readlinkSync|readlink|accessSync|access|fstatSync|openSync|open|createReadStream|watch|watchFile|unwatchFile|constants)\\b',
    `\\b(?:fs${fsAliasesPart})\\s*\\.\\s*(?:readFileSync|readFile|existsSync|statSync|lstatSync|readdirSync|readdir|realpathSync|realpath|readlinkSync|readlink|accessSync|access|fstatSync|openSync|open|createReadStream|watch|watchFile|unwatchFile|constants)\\b`,
    '\\bfs\\.promises\\.(?:readFile|readdir|stat|lstat|realpath|readlink|access|constants)\\b',
    // require('fs') bound to a variable is itself inert — the danger is in
    // the member call, which the fs read/write nets above/below adjudicate.
    '\\b(?:const|let|var)\\s+\\w+\\s*=\\s*require\\s*\\(\\s*[\'"](?:node:)?fs(?:\\/promises)?["\']\\s*\\)',
    // W4: fs destructuring with rename — {readFileSync: r} = require('fs') is
    // read-only too; strip it or r(...) gets denied while the non-renamed
    // destructure is allowed.
    '\\b(?:const|let|var)\\s*\\{\\s*(?:readFileSync|readFile|existsSync|statSync|lstatSync|readdirSync|readdir|realpathSync|realpath|readlinkSync|readlink|accessSync|access|fstatSync|openSync|open|createReadStream|watch|watchFile|unwatchFile|constants)\\s*(?::\\s*\\w+)?\\s*\\}\\s*=\\s*require\\s*\\(\\s*[\'"]fs[\'"]\\s*\\)',
    // read-only dotted import alias: import os.path as op — os.path has no
    // write surface; without stripping, the alias would land in the member
    // net and op.join(...) would mis-deny.
    '\\bimport\\s+os\\.path\\s+as\\s+\\w+\\b',
    // W3: two-level destructure {promises:{readdir}} = require('fs') — the
    // modern read API nests under promises.
    '\\b(?:const|let|var)\\s*\\{\\s*promises\\s*:\\s*\\{\\s*(?:readFile|readdir|stat|lstat|realpath|readlink|access|readFileSync|readdirSync|statSync|lstatSync|realpathSync|readlinkSync|accessSync)\\s*(?::\\s*\\w+)?\\s*\\}\\s*\\}\\s*=\\s*require\\s*\\(\\s*[\'"]fs[\'"]\\s*\\)',
    // node read-only stdlib requires. NOTE: networking modules (http/https/
    // net/tls/dns/worker_threads) are deliberately NOT here — require('http')
    // .request(...) would be stripped whole and ride local_exec. Symmetric
    // import() list for H4 so import('path') stays local while
    // import('http')/import('child_process') trip the dynamic-import net.
    '\\brequire\\s*\\(\\s*[\'"](?:path|util|url|os|events|stream|crypto|zlib|buffer|string_decoder|querystring|timers|assert|perf_hooks|async_hooks|cluster|domain|v8|vm|wasi|repl|readline|module|punycode|sys|trace_events|inspector)["\']\\s*\\)',
    '\\bimport\\s*\\(\\s*[\'"](?:path|util|url|os|events|stream|crypto|zlib|buffer|string_decoder|querystring|timers|assert|perf_hooks|async_hooks|cluster|domain|v8|vm|wasi|repl|readline|module|punycode|sys|trace_events|inspector)["\']\\s*\\)',
  ]
  const stripped = code.replace(new RegExp(READONLY_MEMBERS.join('|'), 'g'), '')

  // X2: unified dangerous-alias registry — fed by the N4 receivers, the d)
  // assignment net, ESM named-import aliases and dangerous from-imports;
  // the transitive closure + call check run at the END of the net section
  // so every alias source is in the set before re-binds are chased.
  const dangerAliases = new Set<string>()

  // 3) Unverified dangerous call shapes.
  // a) subscript member call: m['run']( / process['kill'](
  if (/\b\w+\s*\[\s*['"]\w+['"]\s*\]\s*\(/.test(stripped)) return true
  // b) dynamic getattr
  if (/\bgetattr\s*\(/.test(stripped)) return true
  // c) high-risk module member calls, incl. `import subprocess as s` aliases
  // and DOTTED python imports (`import urllib.request as u` — the .urlopen
  // member call was riding the bare-name net until the W2 lookbehind).
  const moduleAliases = [
    ...(stripped.matchAll(/\bimport\s+[\w.]+(?:\s+as\s+(\w+))?\b/g) || []),
  ].map((m) => m[1]).filter((x): x is string => !!x)
  // K1/W2-spill: fs bound to a RENAMED variable (const f=require('fs'),
  // import f from 'node:fs', import * as f) — the read-only strip removes
  // the binding itself, and with the bare-net lookbehind the member call
  // f.writeFileSync(...) must be adjudicated by the module member net.
  // fsVarAliases itself is collected at the top (section 0 + read-only strip
  // need it before the member net runs).
  const modNames = ['subprocess', 'os', 'shutil', 'pathlib', 'requests',
    'urllib', 'child_process', 'fs', ...moduleAliases, ...fsVarAliases]
  for (const mod of modNames) {
    if (new RegExp(`\\b${mod}\\s*\\.\\s*\\w+\\s*\\(`).test(stripped)) return true
  }
  // N2: fs.promises.<method>( two-hop member net — promises is the modern
  // node write API and the single-hop regex let writeFile/rm/unlink/
  // appendFile/chmod sail through.
  if (/\bfs\.promises\s*\.\s*\w+\s*\(/.test(stripped)) return true
  // N4/K2: destructuring / array-binding / optional-chain receivers of
  // high-risk capabilities. All alias registrations go into one set, then a
  // transitive-closure pass (same as boundWriters) chases two-hop re-binds
  // (const {fetch:f}=globalThis; const hh=f; hh(URL)) — the per-net immediate
  // check let hh through.
  for (const m of stripped.matchAll(
    /\b(?:const|let|var)\s*\{\s*(\w+)\s*(?::\s*(\w+))?\s*\}\s*=\s*(?:(?:globalThis|global|window)|require\([^)]*\))\b/g,
  )) {
    dangerAliases.add(m[2] || m[1])
  }
  // J3: nested destructuring {process:{kill:k}} — one more brace level than
  // the net above; the rename slips the one-level pattern.
  for (const m of stripped.matchAll(
    /\b(?:const|let|var)\s*\{\s*\w+\s*:\s*\{\s*\w+\s*(?::\s*(\w+))?\s*\}\s*\}\s*=\s*(?:(?:globalThis|global|window)|require\([^)]*\))\b/g,
  )) {
    dangerAliases.add(m[1])
  }
  // N4/J3: array binding with the target at ANY position (const [x,f]=
  // [1,globalThis.fetch] — the single-element net anchored [f]= and the
  // comma form [,f] slipped). Every name in the left bracket is checked.
  // K2: the right side may reach the capability through a ROOT variable
  // (const g=globalThis; const [f]=[g.fetch]) — roots = the literals plus
  // any identifier assigned from them.
  const rootNames = new Set(['globalThis', 'global', 'window'])
  for (const m of stripped.matchAll(
    /\b(?:const|let|var)\s*(\w+)\s*=\s*(?:globalThis|global|window)\b/g,
  )) rootNames.add(m[1])
  // Y3: root-name closure (const g=globalThis; const h=g; h.fetch(URL)) —
  // two hops through plain re-binds.
  for (let i = 0; i < 3; i++) {
    for (const m of stripped.matchAll(
      /\b(?:const|let|var)?\s*(\w+)\s*=\s*(\w+)\b/g,
    )) {
      if (rootNames.has(m[2])) rootNames.add(m[1])
    }
  }
  const rootRe = [...rootNames].join('|')
  for (const m of stripped.matchAll(
    new RegExp(`\\b(?:const|let|var)\\s*\\[\\s*([^\\]]*)\\s*\\]\\s*=\\s*\\[\\s*[^\\]]*\\b(?:${rootRe})\\s*\\.\\s*(?:fetch|process)\\b`, 'g'),
  )) {
    for (const name of (m[1].match(/\w+/g) ?? [])) dangerAliases.add(name)
  }
  // d) aliased assignment calls: const f = fetch; f(URL). The RHS may be a
  // member expression (globalThis.fetch, globalThis.process.kill, any dotted
  // chain) — a bare-identifier-only RHS candidate was the hole. N4 adds the
  // optional-chain form globalThis?.fetch; J3 adds multi-hop optional chains
  // (globalThis?.process?.kill), subscript receivers (globalThis['fetch'])
  // and .call/.apply borrow (f.call(globalThis, URL)).
  for (const m of stripped.matchAll(
    /\b(?:const|let|var)?\s*(\w+)\s*=\s*(?:(?:globalThis|global|window)\s*\.\s*)?(?:fetch|requests\.\w+|subprocess\.\w+|child_process\.\w+|process\.\w+|require\([^)]*\)|import\([^)]*\)|exec|eval|spawn|execSync|execFileSync|\w+(?:\?\.\w+|\.\w+)+|\w+\s*\[\s*[^\]\s]*['"]\w+['"][^\]\s]*\s*\])(?=[^$\w]|$)/g,
  )) {
    if (m[1]) dangerAliases.add(m[1])
  }
  // J3: .call/.apply borrow WITHOUT an assignment — globalThis.fetch.call(
  // globalThis, URL) rides a member expression, so no alias net ever sees
  // `f(`. High-risk receiver + call/apply.
  if (/\b(?:(?:globalThis|global|window)\s*\.\s*)?(?:fetch|requests\.\w+|subprocess\.\w+|child_process\.\w+|process\.\w+|require\([^)]*\)|import\([^)]*\))\s*\.\s*(?:call|apply)\s*\(/.test(stripped)) return true
  // e) dangerous from-import aliases: from shutil import rmtree as r; r(...)
  // H3.3/H6: constrain by SOURCE module — an import name from a high-risk
  // module (subprocess/os/shutil/pathlib/requests/urllib) is a dangerous
  // alias no matter how generic the name (chmod/remove from os, get from
  // requests). pathlib Path is handled by the write-method net above
  // (construction itself is read-only).
  const DANGEROUS_IMPORT_NAMES = new Set([
    'run', 'call', 'check_call', 'check_output', 'Popen', 'system', 'popen',
    'urlopen', 'exec', 'eval', 'spawn', 'execSync', 'execFileSync',
    'spawnSync', 'kill', 'rmtree', 'remove', 'unlink', 'unlinkSync',
    'chmod', 'chmodSync', 'writeFile', 'writeFileSync', 'appendFile',
    'appendFileSync', 'rename', 'renameSync', 'symlink', 'symlinkSync',
    'copyfile', 'move', 'shutil', 'rm', 'truncate', 'link', 'linkSync',
    'cp', 'mkdir', 'mkdirSync', 'rmdir', 'rmdirSync', 'chown', 'chownSync',
    'createWriteStream', 'writeSync', 'fsync', 'fsyncSync', 'fdatasync',
    'futimes', 'fchmod', 'fchmodSync', 'fchown', 'fchownSync', 'ftruncate',
  ])
  const HIGH_RISK_SOURCES = new Set(
    ['subprocess', 'os', 'shutil', 'pathlib', 'requests', 'urllib'],
  )
  // W3: names that are read-only no matter their source (from os import
  // getcwd; from shutil import which; from os.path import join — the same
  // operation as their dotted forms, which are allowed). Judge by ORIGINAL
  // name so `getcwd as g` still allows.
  const FROM_IMPORT_READONLY = new Set([
    'getcwd', 'getenv', 'listdir', 'scandir', 'stat', 'lstat', 'fstat',
    'statvfs', 'access', 'environ', 'getpid', 'getuid', 'getgid', 'geteuid',
    'getegid', 'uname', 'sep', 'name', 'path', 'linesep', 'devnull',
    'get_terminal_size', 'getloadavg', 'cpu_count', 'times', 'fwalk', 'walk',
    'which', 'disk_usage', 'get_archive_formats', 'unpack_archive',
    'join', 'basename', 'dirname', 'exists', 'isfile', 'isdir', 'islink',
    'isabs', 'abspath', 'realpath', 'expanduser', 'expandvars', 'splitext',
    'normpath', 'normcase', 'relpath', 'getsize', 'ismount', 'samefile',
    'sameopenfile', 'commonpath', 'commonprefix', 'split', 'splitdrive',
    'splitroot',
  ])
  // J1/K1/X2: ESM named imports with `as` aliases — import {writeFileSync as
  // w} from 'node:fs' renames the primitive, so the bare-name net (keyed on
  // ORIGINAL names) misses w(...). Policy flip (K1): a named import from
  // fs/child_process NOT on the read table is DANGEROUS (fail-closed, so
  // future write APIs can't silently sail through) — register the alias in
  // dangerAliases (X2) instead of inline-checking, so `const w2=w; w2(...)`
  // is caught by the transitive closure. open/openSync are TWO-SIDED: their
  // second arg is a MODE string, so judge by the mode argument — 'w'/'a'/
  // 'r+' deny, read modes and no-mode (default 'r') stay allowed (X1).
  const FS_READ_PRIMS = new Set([
    'readFileSync', 'readFile', 'existsSync', 'statSync', 'lstatSync',
    'readdirSync', 'readdir', 'realpathSync', 'realpath', 'readlinkSync',
    'readlink', 'accessSync', 'access', 'fstatSync', 'createReadStream',
    'watch', 'watchFile', 'unwatchFile', 'constants',
  ])
  const OPEN_MODE_RE =
    /['"](?:[wax](?:[btx]\+?|[btx])?|r(?:[bt])?\+|rs\+)[btx+]*['"]/
  for (const m of stripped.matchAll(
    /\bimport\s*\{\s*([^}]+)\s*\}\s*from\s*['"](?:node:)?(?:fs(?:\/promises)?|child_process)['"]/g,
  )) {
    for (const spec of m[1].split(',')) {
      const sm = spec.match(/\s*(\w+)(?:\s+as\s+(\w+))?\s*/)
      if (!sm) continue
      const orig = sm[1]
      const alias = sm[2] || sm[1]
      if (orig === 'open' || orig === 'openSync') {
        if (new RegExp(`\\b${alias}\\s*\\([^)]*${OPEN_MODE_RE.source}`).test(stripped)) return true
        continue // read-mode / no-mode open stays allowed
      }
      if (!FS_READ_PRIMS.has(orig)) dangerAliases.add(alias)
    }
  }
  for (const m of stripped.matchAll(
    /\bfrom\s+([\w.]+)\s+import\s+(\w+)(?:\s+as\s+(\w+))?\b/g,
  )) {
    const src = m[1]
    const orig = m[2]
    const alias = m[3] || m[2]
    // N1: source may be a dotted submodule (urllib.request) — judge by its
    // FIRST segment so `from urllib.request import urlopen as u` is covered
    // (the single-\w+ source group silently dropped the dotted source).
    const srcRoot = src.split('.')[0]
    if (src === 'pathlib' && (orig === 'Path' || orig === 'PurePath')) {
      continue // write-method net above adjudicates; construction is read-only
    }
    if (FROM_IMPORT_READONLY.has(orig)) continue
    // X2: register (not inline-check) so a re-bind one hop out is chased:
    // `from os import system as s; s2=s; s2('id')` must deny.
    if (HIGH_RISK_SOURCES.has(srcRoot) || DANGEROUS_IMPORT_NAMES.has(orig)) {
      dangerAliases.add(alias)
    }
  }
  // X2/K2: transitive closure + unified alias-call check — runs AFTER every
  // alias source (N4 receivers, d) assignments, from-imports, ESM named
  // imports) has registered, so two-hop re-binds of ANY source deny.
  // Y3: the call shape covers direct calls, (w)(…), [w][0](…), tagged
  // templates (e`id`) and .call/.apply borrows.
  for (let i = 0; i < 3; i++) {
    for (const m of stripped.matchAll(
      /\b(?:const|let|var)?\s*(\w+)\s*=\s*(\w+)\b/g,
    )) {
      if (dangerAliases.has(m[2])) dangerAliases.add(m[1])
    }
  }
  for (const n of dangerAliases) {
    if (new RegExp(
      `\\b${n}\\s*(?:\\.\\s*(?:call|apply))?\\s*\\(|\\(\\s*${n}\\s*\\)\\s*\\(|\\[\\s*${n}\\s*\\]\\s*\\[\\s*0\\s*\\]\\s*\\(|\\b${n}\\s*\``,
    ).test(stripped)) return true
  }
  // f) bare dangerous call names (any receiver). N2/J4: write-file primitives
  // (incl. promises-specific cp/mkdir/rmdir/symlink/link/chown) join the net
  // so ESM named imports (import {writeFileSync} from 'node:fs') and any
  // unverified write-file call deny.
  if (/(?<![\w.$])\b(?:execSync|execFileSync|spawnSync|spawn|Popen|check_call|check_output|urlopen|kill|system|popen|exec|eval|fetch|new\s+Function|runInNewContext|runInThisContext|writeFileSync|writeFile|appendFileSync|appendFile|rmSync|rm|unlinkSync|unlink|chmodSync|chmod|renameSync|rename|copyFileSync|copyFile|truncateSync|truncate|cp|mkdir|mkdirSync|rmdir|rmdirSync|symlink|symlinkSync|link|linkSync|chown|chownSync|createWriteStream|writeSync|fsyncSync|fsync|fdatasyncSync|fdatasync|futimesSync|futimes|fchmodSync|fchmod|fchownSync|fchown|ftruncateSync|ftruncate)\s*\(/.test(stripped)) return true
  // K2: root-variable member calls (const g=globalThis; g.fetch(URL)) —
  // root names act as a capability namespace, same as module aliases.
  for (const r of rootNames) {
    if (new RegExp(`\\b${r}\\s*\\.\\s*(?:fetch|process\\.\\w+|require\\s*\\(|import\\s*\\()`).test(stripped)) return true
  }
  // g) dynamic import/require
  if (/\b(?:require|import)\s*\(/.test(stripped)) return true

  return false
}

/* ------------------------------------------------------------------ */
/* Sensitive-path read restriction (denyReadPaths)                     */
/* ------------------------------------------------------------------ */

export function expandHome(p: string): string {
  let out = p
  if (out === '~') out = process.env.HOME ?? out
  else if (out.startsWith('~/')) out = `${process.env.HOME ?? ''}${out.slice(1)}`
  // $HOME / ${HOME} — expand for sensitive-read matching. Bash expands these
  // before opening the file, so `cat $HOME/.ssh/id_rsa` must be treated like
  // `cat ~/.ssh/id_rsa` (adversarial GAP fixed in 0.2.3).
  const home = process.env.HOME ?? ''
  out = out.replace(/\$HOME(?=\/|$)/g, home)
  out = out.replace(/\$\{HOME\}(?=\/|$)/g, home)
  // L5-b 0.3.0 B1: `cat /Users/$USER/.ssh/id_rsa` was allowed because only
  // $HOME was expanded while $USER/$LOGNAME resolved to the same account. The
  // account name is knowable here, so expand it too — the literal form of the
  // same path is already a forced deny.
  const user = process.env.USER ?? process.env.LOGNAME ?? ''
  if (user) {
    out = out.replace(/\$(?:USER|LOGNAME|USERNAME)(?=\/|$)/g, user)
    out = out.replace(/\$\{(?:USER|LOGNAME|USERNAME)\}(?=\/|$)/g, user)
  }
  return out
}

/**
 * B1/B2 (L5-b 0.3.0): paths the gate cannot resolve statically.
 *
 * Two shapes slipped through as plain reads:
 *   - `cat /Users/$USER/.ssh/id_rsa`   ($USER was not expanded)
 *   - `cat $(echo /Users/someone)/.ssh/id_rsa`, `cat `echo ~/.ssh/id_rsa``
 *     (the substitution result was never stitched back into the outer path)
 *
 * Both mean the real read target is unknown at decision time. Unknown paths are
 * denied by default in this gate, so the same rule applies here: if a path-like
 * token still carries an unexpanded `$` after the known-variable expansion, or a
 * command substitution produces/joins path characters, deny.
 *
 * Deliberately narrow to keep false denials rare: only tokens that look like
 * paths (contain `/`, start with `~`) and only substitutions that either contain
 * path characters themselves or sit next to them. `echo $(date)` and
 * `cat $(basename x)` stay reads.
 */
/** Commands whose whole argument IS a file to read (used by B2 detection). */
const FILE_READER =
  /^(?:cat|head|tail|less|more|xxd|od|strings|base64|grep|egrep|fgrep|awk|sed|cut|sort|uniq|diff|wc|file|stat|ls|find|cp|mv|install|tar|zip|chmod|chown)$/

/**
 * B1/B2 round 2 (L5-b 0.3.0 c934426): resolve what the gate CAN know before
 * looking for what it cannot.
 *
 * Round 1 treated every unresolved variable / substitution in a path position as
 * unknown, which also rejected `$(pwd)/a.txt` and `$PWD/a.txt` — both are
 * deterministically the cwd. It also left the other direction open: a literal
 * bound earlier in the same line (`F=/Users/x/.ssh/id_rsa; cat $F`) reached the
 * classifier as a bare `$F` and was allowed.
 *
 * So: substitute `$(pwd)`/`` `pwd` ``/`$PWD` with the cwd, then propagate simple
 * literal assignments (`NAME=literal`, `export NAME=literal`, `NAME=literal cmd`)
 * left-to-right across segments. Only values with no `$`, backtick or `(`, and
 * with no glob characters, are propagated. Everything still variable afterwards
 * goes to findUnresolvedDynamicPath.
 */
/** The working directory of the command being classified. Set by
 *  `classifyBashCommand` from the caller (tool arguments), never assumed to be
 *  the host process cwd: a session runs tools in its own workspace. */
let ACTIVE_CWD: string = process.cwd()

export function resolveStaticallyKnown(command: string, cwd: string = ACTIVE_CWD): string {
  // `$PWD` is not the caller's cwd once the line has moved: `cd /d && cat
  // $PWD/x` reads in /d. The substitution therefore tracks `cd` per segment.
  let curCwd = cwd
  const substPwd = (text: string): string =>
    text
      .replace(/\$\(\s*pwd\s*\)/g, () => curCwd)
      .replace(/`\s*pwd\s*`/g, () => curCwd)
      .replace(/\$\{PWD\}/g, () => curCwd)
      .replace(/\$PWD(?![A-Za-z0-9_{])/g, () => curCwd)

  const s = command
  const bindings = new Map<string, string>()
  const applyBindings = (text: string): string => {
    if (bindings.size === 0) return text
    let out = text
    for (const [name, value] of bindings) {
      const re = new RegExp(`\\$\\{${name}\\}|\\$${name}(?![A-Za-z0-9_])`, 'g')
      out = out.replace(re, value)
    }
    return out
  }
  const parts = s.split(/([;&|\n]+)/)
  const resolved: string[] = []
  for (const part of parts) {
    if (/^[;&|\n]+$/.test(part)) { resolved.push(part); continue }
    let seg = applyBindings(substPwd(part))
    // Leading assignments only: `F=/x`, `export F=/x`, `F=/x cmd`.
    let rest = seg
    let m: RegExpExecArray | null
    const LEAD = /^\s*(?:(?:export|local|declare|readonly)\s+)?([A-Za-z_][A-Za-z0-9_]*)=(\S+)\s*/
    while ((m = LEAD.exec(rest)) !== null) {
      const value = m[2].replace(/^['"]|['"]$/g, '')
      if (!/[$`(*?[]/.test(value)) bindings.set(m[1], value)
      rest = rest.slice(m[0].length)
    }
    // A plain `cd DIR` moves the directory every later `$PWD` names.
    const cd = /^\s*(?:(?:builtin|command|exec)\s+)?cd\s+(?:-{1,2}\S+\s+)*(?:"([^"]+)"|'([^']+)'|(\S+))\s*$/.exec(rest)
    if (cd) {
      const target = cd[1] ?? cd[2] ?? cd[3] ?? ''
      if (target && target !== '-' && !/[$`]/.test(target)) {
        curCwd = target.startsWith('/')
          ? target.replace(/\/+$/, '') || '/'
          : `${curCwd.replace(/\/+$/, '')}/${target}`
      }
    }
    resolved.push(applyBindings(seg))
  }
  return resolved.join('')
}

export function findUnresolvedDynamicPath(command: string): string | null {
  // Single-quoted regions are literal in bash: `sh -c 'echo $(basename /x)'`
  // contains no substitution to resolve, and `'$USER'` expands nothing.
  const inSingle = (idx: number): boolean => {
    let inside = false
    for (let k = 0; k < idx; k++) {
      if (command[k] === '\\') { k++; continue }
      if (command[k] === "'") inside = !inside
    }
    return inside
  }

  // 1) Path-like tokens with a variable the gate cannot resolve.
  for (const rawTok of command.split(/[\s;|&<>()]+/)) {
    const tok = rawTok.replace(/^['"]+|['"]+$/g, '')
    if (!tok) continue
    if (!tok.includes('/') && !tok.startsWith('~')) continue
    const expanded = expandHome(tok)
    if (/\$[A-Za-z_{(]/.test(expanded)) return tok
  }

  // 1b) A bare variable as the file argument of a reader (`cat $SSH_KEY`) or as
  // a redirection target has an unknown target even though the token carries no
  // `/`. Bindings resolvable above are already substituted away.
  {
    const bareVar = /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/
    const WRITER = /^(?:cp|mv|tee|dd|install|ln|mkdir|touch|chmod|chown|tar|zip|unzip)$/
    for (const seg of command.split(/[;|&\n]+/)) {
      const toks = seg.trim().split(/\s+/).filter(Boolean)
      if (toks.length < 2) continue
      const head = (toks[0] ?? '').replace(/.*\//, '')
      let from = 0
      for (let k = 1; k < toks.length; k++) {
        const tok = toks[k].replace(/^['"]+|['"]+$/g, '')
        if (inSingle(Math.max(0, command.indexOf(tok, from)))) { from += tok.length; continue }
        if (!bareVar.test(tok)) continue
        // Known-account forms ($HOME, $USER, $PWD after resolution) are
        // resolvable and are handled by expandHome, not here.
        if (expandHome(tok) !== tok) continue
        const prev = toks[k - 1]
        if ((FILE_READER.test(head) || WRITER.test(head)) ||
            /^\d?(?:>|>>|<)$/.test(prev)) {
          return tok
        }
      }
    }
  }

  // 2) Command / process substitution that yields a path.
  for (let i = 0; i < command.length; i++) {
    if (command[i] === '\\') { i++; continue }
    const ch = command[i]
    let body: string | null = null
    let end = i
    if (ch === '$' && command[i + 1] === '(') {
      if (command[i + 2] === '(') continue // arithmetic $((…)), not a command
      let depth = 0
      for (let j = i + 1; j < command.length; j++) {
        if (command[j] === '(') depth++
        else if (command[j] === ')') {
          depth--
          if (depth === 0) { body = command.slice(i + 2, j); end = j; break }
        }
      }
      if (body === null) return command.slice(i, Math.min(i + 40, command.length))
    } else if (ch === '`') {
      const close = command.indexOf('`', i + 1)
      if (close === -1) return command.slice(i, Math.min(i + 40, command.length))
      body = command.slice(i + 1, close)
      end = close
    } else if ((ch === '<' || ch === '>') && command[i + 1] === '(') {
      let depth = 0
      for (let j = i + 1; j < command.length; j++) {
        if (command[j] === '(') depth++
        else if (command[j] === ')') {
          depth--
          if (depth === 0) { body = command.slice(i + 2, j); end = j; break }
        }
      }
      if (body === null) return command.slice(i, Math.min(i + 40, command.length))
    } else {
      continue
    }
    if (inSingle(i)) continue

    const before = i > 0 ? command[i - 1] : ''
    const after = end + 1 < command.length ? command[end + 1] : ''
    const bodyIsPathish = /[~/]/.test(body) || /\$HOME|\$\{HOME\}/.test(body)
    // (a) the substitution is glued into a path: `$(…)dir`, `x$(…)`, `$(…) /…`
    // Any adjacent non-delimiter char means the substitution result is
    // concatenated into the surrounding word (`$(echo /a/b)o/.ssh/x`).
    const glued = (before !== '' && !/[\s;|&('"]/.test(before)) ||
      (after !== '' && !/[\s;|&)"']/.test(after))
    if (glued) return command.slice(i, Math.min(end + 1, i + 40))
    // (b) the substitution is a whole argument of a file reader: `cat $(…)`
    if (bodyIsPathish) {
      const standalone = (before === '' || /[\s'"(]/.test(before)) &&
        (after === '' || /[\s'")]/.test(after))
      if (standalone) {
        const segStart =
          Math.max(command.lastIndexOf(';', i), command.lastIndexOf('|', i), command.lastIndexOf('&', i)) + 1
        const firstWord = (command.slice(segStart, i).trim().split(/\s+/)[0] ?? '').replace(/.*\//, '')
        if (FILE_READER.test(firstWord)) return command.slice(i, Math.min(end + 1, i + 40))
      }
    }
  }
  return null
}

/**
 * B4 (review-l5b-0.2.10b): a lexical `..` that crosses a symlink component is
 * applied by the kernel to the link's REAL target, not to the lexical link
 * path. Any absolute-ization / lexical collapse of such a path would fold
 * `elink/../x` back inside the workspace and allow a write that the OS lands
 * outside it. Detect that pattern on the RAW path (before any collapse) and
 * fail closed. `baseDir` must be the directory the relative path is resolved
 * against (the `cd`-tracked base, not necessarily process.cwd()).
 */
export function hasDotdotAcrossSymlink(
  p: string,
  baseDir: string = process.cwd(),
): boolean {
  // NOTE: use plain string concatenation, not path.join/resolve — join()
  // normalises `..` away and the pattern below would never be seen.
  const abs = p.startsWith('/') ? p : baseDir + '/' + p
  // Fast path: no lexical `..` component means nothing can be crossed — most
  // paths have none, and this avoids per-component lstat on the hot path.
  if (!/\.\.(?:\/|$)/.test(abs)) return false
  const parts = abs.split('/')
  let prefix = ''
  const linkStack: boolean[] = []
  for (const part of parts) {
    if (part === '' || part === '.') continue
    if (part === '..') {
      if (linkStack.some(Boolean)) return true
      linkStack.pop()
      prefix = prefix.slice(0, prefix.lastIndexOf('/'))
      continue
    }
    prefix = prefix === '' ? '/' + part : prefix + '/' + part
    let isLink = false
    try {
      isLink = lstatSync(prefix).isSymbolicLink()
    } catch (e) {
      // ENOENT means the component does not exist (and cannot be a link);
      // any other error (EACCES etc.) is fail-closed: treat the component as
      // a link so a `..` after it is denied rather than silently collapsed.
      isLink = (e as NodeJS.ErrnoException).code !== 'ENOENT'
    }
    linkStack.push(isLink)
  }
  return false
}

/** Absolute-ize a possibly-relative path for deny-prefix matching. */
function toAbsolute(rawPath: string, baseDir: string = process.cwd()): string {
  // L5-b 0.3.0 B1: expand ~, $HOME and the account-name forms on EVERY path,
  // not only on the ones that start with `~`/`$HOME` — `/Users/$USER/.ssh/...`
  // starts with `/` and previously reached the prefix match with `$USER` still
  // literal, so the deny prefix never matched.
  const path = expandHome(rawPath)
  // B4 check runs FIRST, on every form, before any collapse/expansion can
  // happen: absolute paths, `~`, `$HOME` and plain relative paths all cross
  // the same raw-path guard. `expandHome` is applied first for `~`/`$HOME`
  // so the guard lstat's a real path (a literal `~/` prefix has no lstat
  // target of its own).
  if (path.startsWith('~')) {
    const e = expandHome(path)
    if (hasDotdotAcrossSymlink(e)) return '/.tmguard-dotdot-escape'
    return e
  }
  if (/^\$(?:HOME|\{HOME\})(\/|$)/.test(path)) {
    const e = expandHome(path)
    if (hasDotdotAcrossSymlink(e)) return '/.tmguard-dotdot-escape'
    return e
  }
  if (path.startsWith('/')) {
    if (hasDotdotAcrossSymlink(path)) return '/.tmguard-dotdot-escape'
    return path
  }
  if (hasDotdotAcrossSymlink(path, baseDir)) return '/.tmguard-dotdot-escape'
  return resolve(baseDir, path)
}

// Loopback hosts that count as local development targets, not external egress.
const LOOPBACK = /\[::1\]|::1(?=[:\s"'`]|$)|127\.0\.0\.1|localhost(?:\.[a-z]+)*|0\.0\.0\.0/i

/**
 * True when every network target in a command resolves to loopback.
 * Matches bare `curl localhost:3000` and URL forms; a single external URL or
 * host anywhere in the command makes it a real network command again.
 */
/**
 * Exact loopback-host check (R2 hardening, review N5). Rejects substring
 * masquerades: `localhost.evil.example.invalid`, `127.0.0.1.nip.io`,
 * `evillocalhost` must NOT be treated as loopback. Covers IPv6 literals
 * (bracketed or not, full ::1 expansion, IPv4-mapped ::ffff:127.0.0.1 /
 * ::ffff:7f00:1) and 127/8 IPv4 (dotted and shorthand 127.1).
 */
function isLoopbackHost(raw: string): boolean {
  const t = raw.toLowerCase().replace(/^\[|\]$/g, '')
  if (t === 'localhost' || t === 'localhost.localdomain') return true
  if (t.includes(':')) {
    if (t === '::1' || t === '0:0:0:0:0:0:0:1') return true
    const mapped = t.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
    if (mapped) return isLoopbackHost(mapped[1])
    const hex = t.match(/^::ffff:([0-9a-f:]+)$/)
    if (hex) {
      // Hex groups may be compressed (7f00:1) — pad each group to 4 hex
      // digits before joining so the 32-bit value is right.
      const full = hex[1].split(':').map((g) => g.padStart(4, '0')).join('')
      const n = parseInt(full, 16)
      return ((n >>> 24) & 0xff) === 127
    }
    return false
  }
  const parts = t.split('.')
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^\d+$/.test(p) && Number(p) <= 255)) {
    return parts[0] === '127'
  }
  return false
}

function isLoopbackOnly(rest: string): boolean {
  // No LOOPBACK prefilter: exact host checks below are the single source of
  // truth, and the prefilter's substring match would wrongly exclude valid
  // full-form IPv6 (0:0:0:0:0:0:0:1) while including masquerades.
  // Any explicit http(s) URL to a non-loopback host → external.
  const urls = rest.match(/https?:\/\/[^\s"'`]+/gi) ?? []
  if (urls.length === 0) {
    // Bare host:port / host forms (curl 127.0.0.1:8080) — exact-check the
    // first token's host, so `curl 127.0.0.1.evil.example.invalid` is not
    // exempted by substring matching.
    const bare = rest.trim().split(/\s+/)[0]?.split(/[\/?#]/)[0].replace(/:\d+$/, '') ?? ''
    return isLoopbackHost(bare)
  }
  for (const u of urls) {
    // Split on /?# so an IPv6 literal keeps its brackets, then drop :port.
    const host = u.replace(/^https?:\/\//i, '').split(/[\/?#]/)[0].replace(/:\d+$/, '')
    if (!isLoopbackHost(host)) return false
  }
  return true
}

/**
 * True when a curl command is a strict read-only download: a single GET to
 * one http(s) URL, output written to a local file (-o/--output/-O/
 * --remote-name), and no request body, upload, custom method,
 * auth/credential header, TLS-bypass, proxy, destination override or
 * referer flag. This is an ALLOWLIST of known-benign flags, not a
 * denylist: every unlisted flag or token denies, so an undiscovered option
 * (proxy short form, cookie/oauth2 credentials, TLS weakening,
 * --resolve/--connect-to, HEAD) cannot slip through. Anything else must
 * remain network/deny.
 */
// Strict-GET download allowlist. Only flags that provably cannot change the
// method, destination, credentials or TLS trust are permitted; every
// unlisted flag or token denies. This retires the whole "undiscovered flag
// allowed" class that a denylist had (proxy short form, cookie/oauth2
// credentials, TLS weakening, --resolve/--connect-to destination override,
// HEAD) and matches the plugin's default-deny stance.

// Short flags that take no value and are benign for a GET download.
const CURL_BENIGN_SHORT = new Set([
  's', // silent
  'S', // show-error
  'L', // follow redirects
  'f', // fail on HTTP error
  'g', // globoff (disable URL globbing)
  'q', // disable (do not read curlrc)
  'N', // no output buffering
  'v', // verbose
  '#', // progress bar
  '4', // IPv4 only
  '6', // IPv6 only
])
// Short flags that take a value (the value is consumed, not re-checked).
const CURL_VALUE_SHORT = new Set([
  'r', // range
  'm', // max-time
  'z', // time-cond
  'C', // continue-at (resume)
  'Y', // speed-limit
  'y', // speed-time
])
// Long flags that take no value and are benign.
const CURL_BENIGN_LONG = new Set([
  '--silent', '--show-error', '--location', '--fail', '--fail-early',
  '--fail-with-body', '--globoff', '--disable', '--no-buffer', '--verbose',
  '--progress-bar', '--ipv4', '--ipv6', '--compressed', '--tr-encoding',
  '--remote-name', '--remote-name-all', '--no-remote-name',
  '--no-progress-meter', '--no-clobber', '--retry-all-errors',
  '--retry-connrefused', '--help', '--version',
])
// Long flags that take a value (the value is consumed, not re-checked).
const CURL_VALUE_LONG = new Set([
  '--range', '--max-time', '--time-cond', '--continue-at',
  '--speed-limit', '--speed-time', '--limit-rate', '--connect-timeout',
  '--retry', '--retry-delay', '--retry-max-time', '--output',
  '--max-filesize',
])

// A -o/--output target that is not a real file: `-` (stdout), a /dev
// pseudo-device, or a value carrying shell metacharacters (a pipe, an
// operator/command substitution, or bash process substitution `>(sh)`).
// The response then reaches a shell (`curl -o - URL | sh`,
// `curl -o >(sh) URL`) instead of a rollbackable local file, so it must
// not be treated as a strict-GET download.
const NON_FILE_TARGET_CHARS = /[|&;<>()$`]/
function isNonFileOutput(value: string): boolean {
  if (value === '-') return true
  // Normalise a doubled/leading-slash prefix: POSIX treats `//dev/stdout`
  // as `/dev/stdout`, so it must still hit the pseudo-device test and be
  // classified as a non-file output rather than a rollbackable file.
  const norm = value.startsWith('//') ? value.replace(/^\/+/, '/') : value
  if (norm.startsWith('/dev/')) return true
  if (NON_FILE_TARGET_CHARS.test(value)) return true
  return false
}

function isReadonlyCurlDownload(rest: string): boolean {
  // Quote-strip BEFORE flag detection: `curl "-HX:y"` / `curl "--insecure"`
  // are shell syntax — curl receives the bare option. A leading quote would
  // make the token look like a non-option and hide the flag entirely.
  const tokens = rest
    .split(/\s+/)
    .map((t) => t.replace(/^['"]|['"]$/g, ''))
    .filter(Boolean)

  let urlCount = 0
  let outputCount = 0

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]

    // Long option: exact name match (no curl-style abbreviation, which could
    // otherwise be ambiguous). Value is either inline after `=` or the next
    // token, and is consumed without re-checking.
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=')
      const name = eq === -1 ? tok : tok.slice(0, eq)
      if (CURL_BENIGN_LONG.has(name)) {
        if (eq !== -1) return false
        // --remote-name / --remote-name-all are the long form of -O: the
        // response is written to a server-named local file, so they supply
        // the required output.
        if (name === '--remote-name' || name === '--remote-name-all') outputCount++
        continue
      }
      if (CURL_VALUE_LONG.has(name)) {
        let val: string
        if (eq !== -1) {
          val = tok.slice(eq + 1)
        } else {
          if (i + 1 >= tokens.length) return false
          val = tokens[i + 1]
          i++
        }
        if (name === '--output') {
          if (isNonFileOutput(val)) return false
          outputCount++
        }
        continue
      }
      return false
    }

    // Short option: walk the cluster letter by letter. A bare benign flag
    // (`-s`, `-sfL`) only advances; a value-taking flag (`-r`, `-m`)
    // consumes the rest of the token or the next token; `-o` consumes the
    // filename; `-O` takes no value. Any unlisted letter denies — this is
    // what catches `-x` (proxy), `-b`/`-c` (cookies), `-A` (UA),
    // `-E`/`-K` (cert/config), `-I` (HEAD), `-X`/`-d`/`-H` etc.
    if (tok.startsWith('-') && tok.length > 1) {
      const chars = tok.slice(1)
      let j = 0
      while (j < chars.length) {
        const ch = chars[j]
        if (ch === 'o') {
          let outFile: string
          if (j + 1 < chars.length) {
            outFile = chars.slice(j + 1)
          } else {
            if (i + 1 >= tokens.length) return false
            outFile = tokens[i + 1]
            i++
          }
          if (isNonFileOutput(outFile)) return false
          outputCount++
          j = chars.length
          break
        }
        if (ch === 'O') {
          outputCount++
          j++
          continue
        }
        if (CURL_BENIGN_SHORT.has(ch)) {
          j++
          continue
        }
        if (CURL_VALUE_SHORT.has(ch)) {
          if (j + 1 >= chars.length) {
            if (i + 1 >= tokens.length) return false
            i++
          }
          j = chars.length
          break
        }
        return false
      }
      continue
    }

    // Exactly one http(s) URL.
    if (/^https?:\/\/[^\s"'`]+/i.test(tok)) {
      urlCount++
      continue
    }

    // Any other bare token (a stray host, filename, scheme-less URL) denies.
    return false
  }

  return urlCount === 1 && outputCount >= 1
}

/**
 * Extract file paths a READ command might open (best-effort, quote-aware).
 * Excludes pure string-printing commands (echo/printf) that open no files,
 * and skips the pattern/program argument of grep/sed/awk/perl so that
 * `sed 's/foo/bar/' file` does not treat the script as a path.
 */
function extractReadPaths(command: string): string[] {
  const paths: string[] = []
  const tokens = tokenize(command)
  if (tokens.length === 0) return paths
  const cmd = tokens[0].toLowerCase()
  if (['echo', 'printf'].includes(cmd)) return []

  // Input redirection: < file
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]
    if (/^(?:\d?<)$/.test(t)) {
      if (tokens[i + 1]) paths.push(tokens[i + 1])
      i++
      continue
    }
  }

  // grep/sed/awk/perl: the first non-flag token is a pattern/program, not a
  // path (unless it already looks like an absolute/~/ path).
  const patternFirst = new Set([
    'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'sed', 'awk', 'perl',
  ])
  const skipPattern = patternFirst.has(cmd)
  let skipped = false

  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i]
    if (!tok) continue
    // dd input file: `dd if=~/.ssh/id_rsa of=x` READS the key even though dd
    // is classified as a write command. `if=` is not an env assignment (which
    // the next check would otherwise skip): extract it as a read path.
    if (cmd === 'dd' && tok.startsWith('if=')) {
      paths.push(tok.slice(3))
      continue
    }
    if (tok.startsWith('-')) {
      // Glued long/short option: `--file=~/.ssh/id_rsa` / `-f=/x`. The value
      // after `=` may carry a path (grep -f, sort --output=, tar --files-from,
      // diff --from-file, …). Extract it when it looks path-like.
      const eq = tok.indexOf('=')
      if (eq > 1) {
        const val = tok.slice(eq + 1)
        if (val && (val.startsWith('/') || val.startsWith('~') || val.includes('/'))) {
          paths.push(val)
        }
      }
      continue
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) continue
    // Glued input redirect: cat <~/.ssh/config
    const lt = tok.match(/^(?:\d?<)(.+)$/)
    if (lt) {
      paths.push(lt[1])
      continue
    }
    if (skipPattern && !skipped && !tok.startsWith('/') && !tok.startsWith('~')) {
      skipped = true
      continue
    }
    // Path-like: absolute, home-relative, or contains a directory separator.
    if (tok.startsWith('/') || tok.startsWith('~') || tok.includes('/')) {
      paths.push(tok)
    }
  }
  return [...new Set(paths)]
}

/** Return the first path that falls under a denyReadPaths prefix, or null. */
/**
 * Normalize a path for sensitive-prefix matching:
 * - collapse `//` runs (shell/FS treat them as `/`)
 * - resolve `.` and `..` segments (shell resolves them before opening)
 * - lowercase (macOS default APFS is case-insensitive; `.SSH` == `.ssh`)
 * Keeps a leading `/`. Non-sensitive callers should not use this.
 *
 * Exported so the write-side protection (tm.isPathProtected) applies the same
 * normalization as the read side (denyHitFor).
 */
export function normalizeForMatch(p: string): string {
  const collapsed = p.replace(/\/{2,}/g, '/')
  const out: string[] = []
  for (const part of collapsed.split('/')) {
    if (part === '' || part === '.') continue
    if (part === '..') {
      out.pop()
      continue
    }
    out.push(part)
  }
  return '/' + out.join('/').toLowerCase()
}

function collapseDotDot(p: string): string {
  const out: string[] = []
  for (const seg of p.split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') out.pop()
    else out.push(seg)
  }
  return '/' + out.join('/')
}

const CWD_REAL_CACHE = new Map<string, string>()

/** Protected files' identities, keyed `dev:ino`; refreshed at most once a minute. */
let PROTECTED_INODES: Set<string> | null = null
let PROTECTED_INODES_KEY = ''
let PROTECTED_INODES_AT = 0

function protectedInodes(denyReadPaths: string[]): Set<string> {
  const key = denyReadPaths.join('\u0000')
  const now = Date.now()
  if (PROTECTED_INODES && key === PROTECTED_INODES_KEY && now - PROTECTED_INODES_AT < 60_000) {
    return PROTECTED_INODES
  }
  const out = new Set<string>()
  for (const d of denyReadPaths) {
    try {
      const st = statSync(d)
      out.add(`${st.dev}:${st.ino}`)
    } catch { /* a protected path that does not exist has no identity */ }
  }
  PROTECTED_INODES = out
  PROTECTED_INODES_KEY = key
  PROTECTED_INODES_AT = now
  return out
}

/**
 * A second name for a protected file carries the same inode: `ln ~/.ssh/id_rsa
 * /w/link` leaves a plain file in the workspace that no path rule can attribute.
 * Any read target with more than one link is compared by identity, not by name.
 */
function stripPrivate(p: string): string {
  return p.startsWith('/private/') ? p.slice('/private'.length) : p
}

function hardLinkToProtected(abs: string, raw: string, denyReadPaths: string[]): boolean {
  try {
    // `/var` and `/private/var` are the same tree; the candidate may use either
    // spelling, so compare on a common form.
    const cand = stripPrivate(abs)
    // The second name can live anywhere: a link planted outside the directory
    // the command runs in is still a second name for the same inode (r15 RC7).
    const st = statSync(raw, { throwIfNoEntry: false }) ?? statSync(cand, { throwIfNoEntry: false })
    if (!st || st.nlink < 2) return false
    return protectedInodes(denyReadPaths).has(`${st.dev}:${st.ino}`)
  } catch {
    return false
  }
}

function denyHitFor(paths: string[], denyReadPaths: string[]): string | null {
  if (denyReadPaths.length === 0) return null
  // Both sides are canonicalised: `$PWD`/`$(pwd)` expand to the realpath
  // (`/private/tmp/…`) while the deny list is written as `/tmp/…`, and a
  // symlinked directory is the same directory as its target.
  const prefixes = canonPrefixes(denyReadPaths)
  for (const p of paths) {
    // A relative operand means the directory the command runs in, not this
    // process's cwd: `cd H && cat creds` reads H/creds, and H/creds may be a
    // symlink into a deny prefix.
    let abs = canonicalForCompare(normalizeForMatch(shellToAbsolute(p, ACTIVE_CWD)))
    const rawAbs = p.startsWith('/') ? p : `${ACTIVE_CWD ?? process.cwd()}/${p}`
    if (abs === '/.tmguard-dotdot-escape') {
      // A `..` that crosses a symlink cannot be collapsed lexically, so the
      // lexical form is a sentinel. For a read, ask the kernel where the path
      // actually lands and match that (r15 RC7).
      abs = canonicalForCompare(normalizeForMatch(realBestEffort(rawAbs)))
    }
    for (const pref of prefixes) {
      if (abs === pref || abs.startsWith(pref + '/')) return p
    }
    if (process.env.TM_DBG) console.error('[dh]', { p: String(p), abs: String(abs), rawn: String(shellToAbsolute(p, ACTIVE_CWD)), t: typeof shellToAbsolute(p, ACTIVE_CWD), cwd: ACTIVE_CWD })
    // stat(2) follows symlinks itself, so the raw spelling is enough to reach
    // the inode the read lands on; no realpath is needed on this path.
    if (hardLinkToProtected(abs, expandHome(rawAbs), denyReadPaths)) return p
  }
  return null
}

/* ------------------------------------------------------------------ */
/* Bash command classification                                         */
/* ------------------------------------------------------------------ */

/**
 * Match catastrophic patterns (rm -rf /, fork bombs, mkfs, …).
 * These are denied regardless of anything else.
 */
function matchCatastrophic(command: string): ClassifyResult | null {
  for (const pattern of CATASTROPHIC_PATTERNS) {
    if (pattern.test(command)) {
      return {
        category: 'system',
        reason: `Matched catastrophic pattern: ${pattern.source}`,
        targetPaths: [],
        forceDeny: true,
      }
    }
  }
  return null
}

/**
 * Detect whether a command writes to a file via shell redirection.
 * Ignores redirections to /dev/null and stderr-only redirections.
 */
function hasOutputRedirect(command: string): boolean {
  // Match >, >>, 1>, 1>>, &>, &>> but not 2> (stderr only)
  // and not when the target is /dev/null
  const re = /(?:^|[\s;|&]|(?<![&\d\w])[^=\s;|&])(?:\d?>>?|&>>?)(?![=])\s*([^\s;|&]+)/g
  let m: RegExpExecArray | null
  while ((m = re.exec(command)) !== null) {
    const target = m[1].replace(/^['"]|['"]$/g, '')
    if (target !== '/dev/null' && target !== '/dev/stderr') {
      return true
    }
  }
  return false
}

/**
 * Classify a single shell command (no pipes/chains).
 */
/**
 * Split a command on pipes that are OUTSIDE quotes and NOT backslash-escaped.
 * Used for pipelines hidden inside paren groups — naive `split('|')` would
 * shred grep patterns like `grep -E "a|b"` or `grep -n "x\|y"` into bogus
 * segments and false-deny perfectly reasonable read commands.
 */
function splitPipeRespectQuotes(command: string): string[] {
  const parts: string[] = []
  let cur = ''
  let inSingle = false
  let inDouble = false
  let inBacktick = false
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]
    if (ch === "'" && !inDouble && !inBacktick) { inSingle = !inSingle; cur += ch; continue }
    if (ch === '"' && !inSingle && !inBacktick) { inDouble = !inDouble; cur += ch; continue }
    if (ch === '`' && !inSingle && !inDouble) { inBacktick = !inBacktick; cur += ch; continue }
    if (ch === '|' && !inSingle && !inDouble && !inBacktick) {
      if (i > 0 && command[i - 1] === '\\') { cur += ch; continue } // \| is literal
      if (cur.trim()) parts.push(cur.trim())
      cur = ''
      continue
    }
    cur += ch
  }
  if (cur.trim()) parts.push(cur.trim())
  return parts
}

/** PYTHONPATH/PYTHONSTARTUP/PYTHONHOME assignment whose value points outside
 * the session cwd (absolute path, `~`, `..` parent traversal, variable /
 * substitution) makes a python interpreter load code from an unverifiable
 * location — fail closed. f-round-2 B4: `~/evil` (shell-expanded), relative
 * `../evil` (attacker-controlled project dir) and PYTHONHOME were all missed
 * by the old "starts with /" check. A pure relative literal ("./lib", "lib",
 * ".") stays inside the session cwd and is allowed. */
function taintedPathEnv(assignTok: string): string | null {
  const m = assignTok.match(/^(PYTHONPATH|PYTHONSTARTUP|PYTHONHOME)=(.+)$/)
  if (!m) return null
  const value = m[2]!
  if (value === '') return null
  if (/\$/.test(value) || /`/.test(value) || /["']/.test(value)) {
    return `unverifiable ${m[1]} value`
  }
  for (const seg of value.split(':')) {
    if (
      seg.startsWith('/') ||
      seg.includes('~') ||
      seg.includes('..')
    ) {
      return `${m[1]} points outside cwd (${seg.slice(0, 40)})`
    }
  }
  return null
}

/** sys.path mutation (insert/append/extend/index-assign/plain assign) that
 * loads python code from an absolute path or a non-literal argument — the
 * injected module is unverifiable. A pure relative literal stays inside the
 * session cwd and is allowed. */
function pythonSysPathThreat(code: string): string | null {
  let m: RegExpExecArray | null
  const mut = /\bsys\s*\.\s*path\s*\.\s*(?:insert|append|extend|__setitem__)\s*\(([^)]*)\)/g
  while ((m = mut.exec(code))) {
    const args = m[1]!
    const pathArg = args.includes(',')
      ? args.slice(args.indexOf(',') + 1).trim()
      : args.trim()
    const lit = pathArg.match(/^['"]([^'"]*)['"]$/)
    if (!lit) return `sys.path mutation with non-literal argument: ${pathArg.slice(0, 40)}`
    const p = lit[1]!
    if (p.startsWith('/') || p.includes(':')) return `sys.path points outside cwd: ${p.slice(0, 40)}`
  }
  // f-round-2 B5: `getattr(sys.path,"insert")(0,"/tmp/evil")` — string-method
  // dispatch hides the mutation from the literal-name nets.
  if (/getattr\s*\(\s*sys\s*\.\s*path\s*,\s*["'](?:insert|append|extend|__setitem__)["']\s*\)/.test(code)) {
    const arg = code.match(/getattr\s*\(\s*sys\s*\.\s*path\s*,\s*["'](?:insert|append|extend|__setitem__)["']\s*\)\s*\(\s*[^)]*?,\s*['"]([^'"]*)['"]/)
    if (arg) {
      if (arg[1]!.startsWith('/') || arg[1]!.includes(':')) {
        return `sys.path getattr dispatch outside cwd: ${arg[1]!.slice(0, 40)}`
      }
    } else {
      return 'sys.path getattr dispatch with non-literal path'
    }
  }
  const assign = /\bsys\s*\.\s*path\s*(?:\[[^\]]*\]\s*)?=\s*['"]([^'"]*)['"]/g
  while ((m = assign.exec(code))) {
    if (m[1]!.startsWith('/')) return `sys.path assignment outside cwd: ${m[1]!.slice(0, 40)}`
  }
  if (/\bsys\s*\.\s*path\s*=\s*(?!['"])/.test(code)) {
    return 'sys.path assigned from a non-literal'
  }
  return null
}

/**
 * Strip pass-through wrappers to a fixpoint: `nohup|setsid|command|time|nice|
 * ionice|strace`, `env [-i …]`, `( … )` parens, and leading `VAR=value`
 * assignments (any order, any depth, e.g. `X=1 nohup python3 -`). Returns the
 * inner command with the wrappers removed. Shared by the per-segment stdin
 * interpreter checks in classifyBashCommand and classifySingleCommand so a
 * wrapped `… | nohup python3 -` fails closed exactly like a bare `python3 -`.
 */
function stripWrappers(seg: string): string {
  let s = seg.trim()
  for (let g = 0; g < 8; g++) {
    const m = s.match(
      /^(?:(?:nohup|setsid|command|time|nice|ionice|strace)\s+|env\s+(?:-[A-Za-z0-9]+\s+)*|\([\s(]*|[A-Za-z_]\w*=\S+\s+)+/,
    )
    if (!m) break
    s = s.slice(m[0].length).trim()
    // f-round-2 B6: a leading subshell group `(python3 -)` leaves a trailing
    // `)` behind — strip the matching close paren so the stdin-code check
    // sees `python3 -`, not `python3 -)`.
    if (/^\([\s(]*/.test(m[0]) && s.endsWith(')')) s = s.slice(0, -1).trim()
  }
  return s
}

function classifySingleCommand(command: string, denyReadPaths: string[] = []): ClassifyResult {
  let trimmed = command.trim()
  // Strip one or more leading '(' (subshell groups) so `(lsof -ti:3000 | xargs …)`
  // is classified by its inner command, not rejected as unknown "(lsof …".
  while (trimmed.startsWith('(')) trimmed = trimmed.slice(1).trim()
  if (trimmed.endsWith(')')) trimmed = trimmed.slice(0, -1).trim()
  if (!trimmed) {
    return { category: 'read', reason: 'Empty command', targetPaths: [] }
  }

  // R14 W1: bare leading env-assignment prefixes (`FOO=bar python3 -c "…"`)
  // are shell wrappers — strip them and classify the inner command so the
  // -c danger/sensitive scans still apply (previously firstWord was FOO=bar
  // and no branch matched the inner interpreter).
  if (/^[A-Za-z_][A-Za-z0-9_]*=\S+\s+/.test(trimmed)) {
    const envValues: string[] = []
    let inner = trimmed
    while (/^[A-Za-z_][A-Za-z0-9_]*=\S+\s+/.test(inner)) {
      const em = inner.match(/^[A-Za-z_][A-Za-z0-9_]*=(\S+)\s+/)
      if (em) {
        // H3b/F3: PYTHONPATH / PYTHONSTARTUP pointing outside cwd loads
        // interpreter code from an unverifiable location.
        const taint = taintedPathEnv(inner.match(/^[A-Za-z_][A-Za-z0-9_]*=\S+/)?.[0] ?? '')
        if (taint) {
          return {
            category: 'unknown',
            reason: `interpreter code load via env (${taint})`,
            targetPaths: [],
          }
        }
        envValues.push(em[1])
      }
      inner = inner.replace(/^[A-Za-z_][A-Za-z0-9_]*=\S+\s+/, '').trim()
    }
    if (inner && inner !== trimmed) {
      // H1: GNU compressors read external-program options from env
      // ($GZIP, $XZ_DEFAULTS, $BZIP2, $GZIP_OPT). If an env value smuggles
      // --use-compress-program / -I onto a compressor command, fail closed.
      const first = inner.split(/\s+/)[0] ?? ''
      if (/^(gzip|gunzip|xz|unxz|bzip2|bunzip2|lz4|lzma|unlzma|lzop)\b/.test(first) &&
          envValues.some((v) => /compress-program/i.test(v) || /(?:^|\s)-[a-z0-9]*I[A-Za-z0-9_.=]*/.test(v))) {
        return {
          category: 'unknown',
          reason: `compressor external program via env (unverifiable): ${trimmed}`,
          targetPaths: [],
          mutates: true,
        }
      }
      return classifySingleCommand(inner, denyReadPaths)
    }
  }

  // command / builtin / time are launch or keyword prefixes, not standalone read
  // commands: strip the prefix and classify the actual tail instead of letting a
  // network/install/delete command sail through as a bare read (L5-b fail-open).
  if (/^(command|builtin|time)\b/i.test(trimmed)) {
    let inner = trimmed.replace(/^(command|builtin|time)\b/i, '').trim()
    // command -v/-V NAME and --version are query builtins (which command?); read-only.
    if (/^-v\s+|^-V\s+|^--version\b/i.test(inner)) {
      return { category: 'read', reason: 'command/builtin query flag', targetPaths: [] }
    }
    inner = inner.replace(/^--\s+/, '')
    if (!inner) {
      return { category: 'read', reason: 'launch prefix with no command', targetPaths: [] }
    }
    return classifySingleCommand(inner, denyReadPaths)
  }

  // Normalize an absolute-path env launcher (/usr/bin/env, /bin/env, /usr/env)
  // to bare env so the env-unwrapper below applies instead of falling to read.
  {
    const firstTok = trimmed.split(/\s+/)[0] ?? ''
    if (firstTok.includes('/') && firstTok.split('/').pop() === 'env') {
      trimmed = trimmed.replace(firstTok, 'env')
    }
  }

  // Command wrappers whose inner command decides the classification
  // (`nohup node x &` is a background launch of a local command — local).
  if (/^nohup\s+/i.test(trimmed)) {
    const inner = trimmed.replace(/^nohup\s+/i, '').trim()
    if (!inner || /^-\w/.test(inner)) {
      return { category: 'read', reason: 'nohup help/flag', targetPaths: [] }
    }
    return classifySingleCommand(inner, denyReadPaths)
  }

  // `env CMD` runs CMD with an adjusted environment — classify the INNER
  // command. Previously `env` sat in READ_COMMANDS, so `env curl https://…`
  // (and `env uv --version`) sailed through as a read (R5 bypass #80/#81).
  // Zero-argument short flags (`-i`/`--ignore-environment`, `-0`/`--null`,
  // clusters like `-iv`) must NOT swallow the following interpreter as a phantom
  // option argument; only options that genuinely take a value consume the next
  // token (`-u NAME`, `-C DIR`, and their `--unset`/`--chdir` long forms).
  if (/^env\s+/i.test(trimmed)) {
    let inner = trimmed.replace(/^env\s+/i, '').trim()
    const ENV_ARG_SHORT = new Set(['-u', '-C'])
    const ENV_ZERO_LONG = new Set(['--ignore-environment', '--null', '--help', '--version'])
    let guard = 0
    while (guard++ < 60) {
      const tok = inner.split(/\s+/)[0] ?? ''
      if (!tok) break
      // VAR=value assignment prefix
      if (/^[A-Za-z_][A-Za-z0-9_]*=\S*$/.test(tok)) {
        // H3b/F3: env PYTHONPATH=/abs … loads interpreter code outside cwd.
        const taint = taintedPathEnv(tok)
        if (taint) {
          return {
            category: 'unknown',
            reason: `interpreter code load via env (${taint})`,
            targetPaths: [],
          }
        }
        inner = inner.slice(tok.length).trim()
        continue
      }
      // Long option: --flag, --flag=value; zero-arg/self-contained, else --opt NAME
      if (tok.startsWith('--')) {
        const eq = tok.split('=')[0]!
        if (ENV_ZERO_LONG.has(eq) || tok.includes('=')) {
          inner = inner.slice(tok.length).trim()
          continue
        }
        if (/^--(unset|chdir|split-string|default-signal|block-signal|encoding|files-from|debug)$/.test(eq)) {
          inner = inner.slice(tok.length).trim()
          const arg = inner.split(/\s+/)[0]
          if (arg) inner = inner.slice(arg.length).trim()
          continue
        }
        break
      }
      // Short option cluster (`-i`, `-0`, `-iv`); only -u/-C take a value.
      // A value-taking letter may carry its value attached (`-C/`, `-C/tmp`,
      // `-uX`, `-iC/`); the whole attached token strips so the surviving command
      // is re-classified instead of collapsing to a bare read.
      if (/^-[A-Za-z0-9]+$/.test(tok)) {
        if (ENV_ARG_SHORT.has(tok)) {
          inner = inner.slice(tok.length).trim()
          const arg = inner.split(/\s+/)[0]
          if (arg) inner = inner.slice(arg.length).trim()
          continue
        }
        inner = inner.slice(tok.length).trim()
        continue
      }
      if (/^-[A-Za-z0-9]*[Cu][^\s]*$/.test(tok)) {
        inner = inner.slice(tok.length).trim()
        continue
      }
      break
    }
    if (!inner) {
      return { category: 'read', reason: 'env (no command)', targetPaths: [] }
    }
    if (/^--?(help|version|ignore-environment|null)$/i.test(inner)) {
      return { category: 'read', reason: 'env help/flag', targetPaths: [] }
    }
    return classifySingleCommand(inner, denyReadPaths)
  }

  // Check catastrophic patterns first
  const catastrophic = matchCatastrophic(trimmed)
  if (catastrophic) return catastrophic

  const segPart = trimmed.replace(/\s*[;&]\s*$/, '')
  const segFirst = segPart.split(/\s+/)[0]?.toLowerCase() ?? ''

  // H3b/F3: `export PYTHONPATH=/abs …` / `export PYTHONPATH` (inherits the
  // caller's value) makes a later python interpreter load code from an
  // unverifiable path — fail closed even though the export segment itself is
  // side-effect-free.
  if (/^export\s+[A-Za-z_][A-Za-z0-9_]*(\s|=|$)/.test(segPart.trim())) {
    const em = segPart.trim().match(/^export\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(\S+))?/)
    if (em && (em[1] === 'PYTHONPATH' || em[1] === 'PYTHONSTARTUP' || em[1] === 'PYTHONHOME')) {
      if (em[2] === undefined) {
        return {
          category: 'unknown',
          reason: `export ${em[1]} inherits an unverifiable value`,
          targetPaths: [],
        }
      }
      const taint = taintedPathEnv(`${em[1]}=${em[2]}`)
      if (taint) {
        return {
          category: 'unknown',
          reason: `interpreter code load via env (${taint})`,
          targetPaths: [],
        }
      }
    }
  }

  // Pure assignment segments (`VAR=hello` / `VAR=$(ls)` arriving as their own
  // segment after `;`/`&&` splitting) have no side effects — read. Without
  // this, `VAR=x; cmd` mis-classified the assignment half as unknown (R1
  // tokenization fix, audit #9/#21/#65/#108). Only matches a single-token
  // segment, so `NODE_USE_ENV_PROXY=1 npx …` keeps its env-strip path.
  if (!/\s/.test(segPart.trim()) && /^[A-Za-z_][A-Za-z0-9_]*=/.test(segFirst)) {
    return { category: 'read', reason: `Variable assignment: ${segPart}`, targetPaths: [] }
  }

  // A pipeline hidden inside a paren group becomes visible after stripping;
  // classify each command and keep the most restrictive result. Splitting is
  // quote- and escape-aware so grep patterns keep their "|" intact.
  const pipeParts = splitPipeRespectQuotes(trimmed)
  if (pipeParts.length > 1) {
    // H3b/F4: a pipeline feeding an interpreter's stdin (`… | python3 -`,
    // `… | node /dev/stdin`) makes the interpreter read CODE from upstream —
    // the content is not on the command line. Fail closed for the pipeline.
    // F4-c: strip command wrappers (nohup/setsid/command/time/nice/env) first
    // so `… | nohup python3 -` cannot slip past the interpreter check.
    const stdinInterp = pipeParts.find((p) => {
      const stripped = p.trim().replace(
        /^(?:(?:nohup|setsid|command|time|nice)\s+|env\s+(?:-\w+\s+)*)/i, '')
      return /^(?:ruby|perl|php|python\d*|node|nodejs)\s+(?:\/dev\/(?:stdin|fd\/\d+)|-)\s*$/.test(stripped)
    })
    if (stdinInterp) {
      return {
        category: 'unknown',
        reason: `interpreter reads code from stdin pipeline (unverifiable): ${stdinInterp.trim().slice(0, 60)}`,
        targetPaths: [],
      }
    }
    const sub = pipeParts.map((p) => classifySingleCommand(p.trim(), denyReadPaths))
    const localPriority: OpCategory[] = [
      'system', 'network', 'vcs_remote', 'package', 'process',
      'mixed', 'unknown', 'file_write', 'vcs_local', 'local_exec', 'local_network', 'read',
    ]
    let worst = sub[0]
    for (const r of sub) {
      if (r.forceDeny) return r
      if (localPriority.indexOf(r.category) < localPriority.indexOf(worst.category)) {
        worst = r
      }
    }
    return {
      category: worst.category,
      reason: `${sub.length} pipeline commands; most restrictive: ${worst.reason}`,
      targetPaths: worst.targetPaths,
      forceDeny: worst.forceDeny,
      mutates: sub.some((r) => r.mutates),
    }
  }

  // Extract the base command (first word, handling leading env vars)
  let cmdPart = trimmed
  // Strip leading environment variable assignments: FOO=bar cmd
  while (/^[A-Za-z_][A-Za-z0-9_]*=\S+\s+/.test(cmdPart)) {
    cmdPart = cmdPart.replace(/^[A-Za-z_][A-Za-z0-9_]*=\S+\s+/, '')
  }
  // Normalize: strip a leading path (e.g. /usr/bin/python3 -> python3) and env.
  const rawFirst = cmdPart.split(/\s+/)[0]?.toLowerCase() ?? ''
  const firstWord = rawFirst.split('/').pop() ?? rawFirst
  const rest = cmdPart.slice(cmdPart.split(/\s+/)[0]?.length ?? 0).trim()
  const subCmd = rest.split(/\s+/)[0]?.toLowerCase() ?? ''

  // Check subcommands (git, svn, brew, npm, etc.)
  const fullCmd = `${firstWord} ${rest.split(/\s+/)[0]?.toLowerCase() ?? ''}`.trim()

  // System commands check.
  // `fullCmd` only captures the first two words (lowercased), so multi-word
  // entries like 'diskutil eraseDisk', 'chown -R' or 'defaults write
  // NSGlobalDomain' would never match — also prefix-match against the raw
  // command (entries with a space are complete command patterns).
  if (SYSTEM_COMMANDS.has(firstWord) || SYSTEM_COMMANDS.has(fullCmd) ||
      [...SYSTEM_COMMANDS].some((c) => c.includes(' ') && trimmed.startsWith(c))) {
    return {
      category: 'system',
      reason: `System-level command: ${fullCmd}`,
      targetPaths: extractWritePaths(trimmed),
      forceDeny: true,
    }
  }

  // tmutil read-only queries (backup listings, exclusion lists, checksums)
  // are harmless local reads; management subcommands fall through to the
  // process set below and stay denied.
  if (firstWord === 'tmutil') {
    const sub = rest.split(/\s+/)[0]?.toLowerCase() ?? ''
    const readOnly = new Set([
      'latestbackup', 'listbackups', 'listexclusions', 'listlocalsnapshots',
      'listlocalsnapshotdates', 'listdestinations', 'listtargetmachineinfo',
      'calculatemd5', 'compare', 'version', 'help', '--help', '-h',
    ])
    if (readOnly.has(sub)) {
      return {
        category: 'read',
        reason: `tmutil read-only query: tmutil ${sub}`,
        targetPaths: [],
      }
    }
  }

  // Read-only subcommand rule (R1): `--version` / `--help` / `version` /
  // `help` probes of ANY command are read-only — `ffmpeg -version`,
  // `soffice --version`, `sips --help`, `avconvert --help`, `qpdf --version`.
  // Runs BEFORE the process/exec/network families so `sips --help` does not
  // stay a process command. Deliberately excludes `-v` (ambiguous). `-h` is
  // also ambiguous for some tools (ls -h = human-readable) but is unambiguously
  // help for the converter/registry family, so it is whitelisted there
  // (review T3: `ffmpeg -h long | head` must not be a file_write).
  const UNIQUE_H_HELP = new Set([
    'ffmpeg', 'ffprobe', 'avconvert', 'afconvert', 'soffice', 'libreoffice',
    'textutil', 'qpdf', 'gs', 'mutool', 'magick', 'convert', 'sips', 'uv',
    'swiftc', 'pdftotext', 'pdfinfo', 'otool', 'mdls', 'afinfo', 'pgrep',
  ])
  if (subCmd !== '' &&
      (/^(?:-{1,2}version|-{1,2}help|version|help)$/i.test(subCmd) ||
       (subCmd === '-h' && UNIQUE_H_HELP.has(firstWord)))) {
    return {
      category: 'read',
      reason: `Version/help probe: ${fullCmd}`,
      targetPaths: [],
    }
  }

/**
 * uv flags that take a value (strip the flag AND its value from a `uv run`
 * prefix). Everything else starting with `-` is treated as boolean and
 * consumed alone; `--name=value` consumes itself; `--` stops flag parsing.
 * Mirrors uv's real CLI so `uv run --no-sync python3 -c "…"` keeps
 * `python3` as the interpreter token (R13 blocker fix).
 */
const UV_VALUE_FLAGS = new Set([
  '--python', '-p', '--directory', '-d', '--project', '--script',
  '--with-requirements', '--index-url', '--extra-index-url', '--find-links',
  '--python-platform', '--python-version', '--group',
])

function stripUvRunFlags(s: string): string {
  const toks = s.split(/\s+/)
  let i = 0
  while (i < toks.length) {
    const t = toks[i]
    if (t === '--') {
      i++
      break
    }
    if (t.startsWith('-') && t.length > 1) {
      if (t.includes('=')) {
        i++ // --x=y consumes itself
        continue
      }
      if (UV_VALUE_FLAGS.has(t)) {
        i += 2 // flag + its value
        continue
      }
      i++ // boolean flag
      continue
    }
    break // first non-flag token (interpreter or script)
  }
  return toks.slice(i).join(' ')
}

  // uv is a Python/tool package manager: install/add/remove/sync/tool install
  // and `run --with` hit the network and must be denied; version/help/
  // list/show/python/cache/init and plain `uv run script.py` are local
  // (review N4 — previously every uv subcommand rode local_exec).
  if (firstWord === 'uv') {
    const uvSub = rest.split(/\s+/)[0]?.toLowerCase() ?? ''
    if (uvSub === 'install' || uvSub === 'add' || uvSub === 'remove' ||
        uvSub === 'sync' || uvSub === 'lock' || uvSub === 'build') {
      return {
        category: 'package',
        reason: `uv package operation: ${fullCmd}`,
        targetPaths: [],
      }
    }
    if (uvSub === 'pip' && /^pip\s+(?:install|download|sync|uninstall|compile)\b/.test(rest)) {
      return {
        category: 'package',
        reason: `uv pip network operation: ${fullCmd}`,
        targetPaths: [],
      }
    }
    if (uvSub === 'tool' && /^tool\s+(?:install|run|upgrade|uninstall)\b/.test(rest)) {
      return {
        category: 'package',
        reason: `uv tool ${rest.split(/\s+/)[1] ?? 'op'} (fetches packages): ${fullCmd}`,
        targetPaths: [],
      }
    }
    // H5: `uv python install <ver>` downloads a Python build,
    // `uv self update` pulls a new uv binary — both are network package ops.
    if (uvSub === 'python' && /^python\s+(?:install|uninstall|download)\b/.test(rest)) {
      return {
        category: 'package',
        reason: `uv python install/download: ${fullCmd}`,
        targetPaths: [],
      }
    }
    if (uvSub === 'self' && /^self\s+update\b/.test(rest)) {
      return {
        category: 'package',
        reason: `uv self update: ${fullCmd}`,
        targetPaths: [],
      }
    }
    if (uvSub === 'run' && rest.includes('--with')) {
      return {
        category: 'package',
        reason: `uv run --with (fetches deps): ${fullCmd}`,
        targetPaths: [],
      }
    }
    // R12-followup (allow-side gap found in final pre-release review):
    // `uv run python3 -c "import urllib.request; ...evil.example..."` rode
    // local_exec below — the wrapped interpreter's inline code never entered
    // the danger nets (`python3 -c` alone and `env python3 -c` both deny the
    // same code). Strip the uv wrapper and re-classify the interpreter
    // command, mirroring the bash -c recursion; local scripts
    // (`uv run script.py`) and version probes still fall through to local_exec.
    // R13: flag stripping must follow uv's real syntax — only known
    // value-taking flags consume a token (`--no-sync python3 -c ...` must
    // NOT eat `python3`), `--x=y` consumes itself, `--` stops flag parsing;
    // the recursion must forward denyReadPaths (else -c code reading a
    // sensitive path escapes forceDeny), and a name that merely LOOKS like
    // an interpreter (python3x/ipython3/…) fails closed instead of riding
    // local_exec.
    if (uvSub === 'run') {
      const afterRun = stripUvRunFlags(rest.replace(/^run\s+/, ''))
      const interp = afterRun.split(/\s+/)[0]?.toLowerCase().split('/').pop() ?? ''
      if (LOCAL_EXEC_COMMANDS.has(interp) || PY_INTERPRETER_RE.test(interp) ||
          ['bash', 'sh', 'zsh', 'dash'].includes(interp)) {
        const inner = classifyBashCommand(afterRun, denyReadPaths)
        if (inner.category !== 'local_exec') return inner
      } else if (/^(?:ipython|python|pypy|node)/.test(interp)) {
        return {
          category: 'unknown',
          reason: `Unknown interpreter after uv run: ${fullCmd}`,
          targetPaths: [],
        }
      }
    }
    return {
      category: 'local_exec',
      reason: `uv local task: ${fullCmd}`,
      targetPaths: extractWritePaths(trimmed),
    }
  }

  // Process commands
  if (PROCESS_COMMANDS.has(firstWord) || PROCESS_COMMANDS.has(fullCmd)) {
    return {
      category: 'process',
      reason: `Process/system management command: ${fullCmd}`,
      targetPaths: [],
    }
  }

  // f-round-3 N3: `<interp> -` reads code from STDIN (`nohup python3 -`,
  // `bash - 2>/dev/null`) — the body is not statically visible, exactly like
  // bare-shell stdin (B6). Fail closed for every interpreter and shell; a
  // script file argument (`python3 x.py`, `bash script.sh`) or an inline
  // `-c/-e` code flag keeps the historical classification.
  // f-round-6 B-F6-2: a heredoc marker (`node - <<'JS'`, folded to
  // `<<heredoc`) means the body IS visible on the command line and was
  // pre-scanned by heredocBodyDanger — exempt it exactly like the H3b/F4
  // branch does, so benign heredoc scripts are not collateral-blocked.
  if ((LOCAL_EXEC_COMMANDS.has(firstWord) || PY_INTERPRETER_RE.test(firstWord) ||
       ['bash', 'sh', 'zsh', 'dash'].includes(firstWord)) &&
      /^-(\s|$)/.test(rest) &&
      !/<<-?/.test(rest)) {
    return {
      category: 'unknown',
      reason: `interpreter reads stdin code (unverifiable): ${fullCmd.slice(0, 60)}`,
      targetPaths: [],
    }
  }

  // Shell interpreters: `bash -c "CODE"` must classify the CODE string, not
  // ride on the interpreter; `bash -n` is a pure syntax check; running a
  // local script is local execution (outputs decided by path).
  if (['bash', 'sh', 'zsh', 'dash'].includes(firstWord)) {
    if (subCmd === '-c') {
      // R14 W1: escape-aware quote extraction so `bash -c "python3 -c \"…\""`
      // does not truncate at the inner \" (extractFlagArgument).
      const code = extractFlagArgument(' ' + rest, '-c')
      if (code) {
        // R13: forward denyReadPaths — `bash -c "cat ~/.ssh/id_rsa"` must
        // forceDeny under a sensitive dir, not lose the context here.
        const inner = classifyBashCommand(code, denyReadPaths)
        return inner
      }
      return {
        category: 'mixed',
        reason: `Shell -c without extractable code: ${fullCmd}`,
        targetPaths: [],
      }
    }
    if (subCmd === '-n') {
      return {
        category: 'read',
        reason: `Shell syntax check: ${fullCmd}`,
        targetPaths: [],
      }
    }
    // B6 (g 轮): a bare shell with NO arguments reads and executes stdin as
    // code (`cat x.sh | bash`, `echo x | sh`). Fail closed. Any argument —
    // a script (`bash script.sh`), `-c`/`-n` (handled above), or any option
    // (`bash -x -c "…"`, `bash --norc script.sh`) — names an explicit target
    // and keeps the historical classification; archive exec sinks inside
    // those stay denied at the hook layer via hasArchiveExecSink.
    if (!rest.trim()) {
      return {
        category: 'unknown',
        reason: `bare shell may execute stdin code (unverifiable): ${fullCmd.slice(0, 60)}`,
        targetPaths: [],
      }
    }
    return {
      category: 'local_exec',
      reason: `Shell execution: ${fullCmd}`,
      targetPaths: extractWritePaths(trimmed),
    }
  }

  // xargs executes its inner command on stdin lines — classify that command
  // so `xargs -I{} sh -c "curl …"` / `xargs curl https://…` do not ride on
  // an unknown/local placeholder (R5, audit #60/#88/#120).
  if (firstWord === 'xargs') {
    // R14 W1: escape-aware extraction of the inner shell -c code.
    const shellM = /(?:^|\s)(?:sh|bash|zsh|dash)\s+-c/.exec(rest)
    if (shellM) {
      const code = extractFlagArgument(' ' + rest.slice(shellM.index).trim(), '-c')
      if (code) return classifyBashCommand(code, denyReadPaths)
    }
    const toks = rest.split(/\s+/)
    const first = toks.find((t) => !t.startsWith('-') && t !== '{}')
    if (first) {
      const idx = toks.indexOf(first)
      const innerCmd = toks.slice(idx).join(' ')
      // B7: a write verb whose DESTINATION is the {} placeholder cannot be
      // verified statically — stdin lines are attacker-chosen paths
      // (`echo /etc/x | xargs -I{} cp f {}`). If the placeholder is a SOURCE
      // (`cp {} /tmp/x`), the concrete destination still flows through the
      // normal write-path check.
      const writeVerbM = innerCmd.match(/^(?:cp|mv|tee|dd|install|ln|unlink|rm|trash)\b/)
      if (writeVerbM) {
        const innerToks = innerCmd.split(/\s+/)
        if (innerToks[innerToks.length - 1] === '{}') {
          return {
            category: 'unknown',
            reason: `xargs ${writeVerbM[1]} destination is a stdin placeholder: ${fullCmd}`,
            targetPaths: [],
            mutates: true,
          }
        }
      }
      return classifyBashCommand(innerCmd, denyReadPaths)
    }
    return {
      category: 'local_exec',
      reason: `xargs without extractable command: ${fullCmd}`,
      targetPaths: [],
    }
  }

  // Local code execution / build / test / lint — local effects, rollback-able.
  // Checked BEFORE the network/package blocks so package-manager LOCAL
  // subcommands (npm test, cargo test, go run…) are allowed while install/fetch
  // (which hit the network) stay blocked.
  if (LOCAL_EXEC_COMMANDS.has(firstWord) || PY_INTERPRETER_RE.test(firstWord) || LOCAL_EXEC_COMMANDS.has(fullCmd)) {
    // B8 (g 轮): awk sits in LOCAL_EXEC_COMMANDS. An opaque awk program FILE
    // (`-f/--file=`, incl. glued `-fe`) cannot be verified — fail closed.
    // An inline program that writes/executes through an indirect channel
    // (`-v c="id" 'BEGIN{c|getline}'`, `ENVIRON["CMD"]|getline`,
    // `print "y" > f`) has no literal command/path to match — fail closed.
    if (firstWord === 'awk' || firstWord === 'gawk') {
      // H6: opaque program FILE via `-f PROG`, `--file=PROG`, `--file PROG`
      // (space form) or glued `-fPROG` — the program body is never scanned.
      if (/(?:^|\s)-f(?:\s|$)/.test(rest) || /(?:^|\s)--file(\s|=)/.test(rest) ||
          /(?:^|\s)-f[A-Za-z0-9_.-]/.test(rest) || /(?:^|\s)--file[A-Za-z0-9_.-]/.test(rest)) {
        return {
          category: 'unknown',
          reason: `awk program file (unverifiable): ${fullCmd.slice(0, 60)}`,
          targetPaths: [],
        }
      }
      // `getline < "file"` / `getline var < "file"` reads a named file, so the
      // name is a read operand: literal sensitive paths and relative names that
      // land on one are blocked even though the program itself is opaque.
      if (/\bgetline\b[^\n]*</.test(rest)) {
        const hit =
          scanCodeForSensitivePaths(rest, denyReadPaths)[0] ??
          quotedPathHit(rest, ACTIVE_CWD, denyReadPaths)
        if (hit) {
          return {
            category: 'read',
            reason: `awk getline reads a sensitive path: ${hit}`,
            targetPaths: [hit],
            forceDeny: true,
          }
        }
      }
      // Program text may be a quoted block containing spaces; test the whole
      // rest for the indirect command/write surface (`> f` via -v variable,
      // `c|getline`, ENVIRON|getline, system/exec). H7: ENVIRON alone is a
      // read (`print ENVIRON["HOME"]`) — require a real sink (|getline, >).
      if (/\bsystem\s*\(|\bexec\s*\(|\|\s*(?:getline\b|["'])/.test(rest) ||
          />\s*(?:["']|[A-Za-z_]\w*)/.test(rest) ||
          /ENVIRON\[[^\]]*\]\s*(\|\s*getline\b|>\s*["'\w])/.test(rest)) {
        return {
          category: 'unknown',
          reason: `awk program executes indirect commands or writes (unverifiable): ${fullCmd.slice(0, 60)}`,
          targetPaths: [],
        }
      }
    }
    // R14 W1: sensitive-path scan on the inline code now runs inside
    // classifySingleCommand so it flows through every wrapper recursion
    // (nohup/env/assignment/subshell), not just the outer per-segment
    // loop where the first word is the interpreter.
    const sensHit = scanInlineCodeForSensitive(trimmed, denyReadPaths)
    if (sensHit) return sensHit
    // B2: ruby -e (and any future inline interpreter) that calls
    // File.unlink/rmtree deletes files; fail closed instead of local_exec.
    const inlineDestructive = detectInlineDestructiveCode(trimmed, firstWord)
    if (inlineDestructive) return inlineDestructive
    // G8: a bare ruby -r network module load flag (not wrapped in find -exec)
    // reaches LOCAL_EXEC; fail closed instead of riding local execution.
    const flagEgress = moduleFlagEgress(trimmed, firstWord)
    if (flagEgress) {
      return {
        category: 'network',
        reason: `Network module load flag: ${flagEgress}`,
        targetPaths: [],
      }
    }
    // R5: interpreters with inline code — classify the wrapped argv so
    // `python3 -c "subprocess.run(['pip3','install',x])"` and
    // `node -e "process.kill(pid)"` cannot ride on local_exec.
    const isPython = PY_INTERPRETER_RE.test(firstWord)
    const wrapped = extractWrappedCommand(rest, isPython)
    if (wrapped) {
      if (wrapped.kind === 'kill') {
        return {
          category: 'process',
          reason: `Interpreter process.kill: ${fullCmd}`,
          targetPaths: [],
        }
      }
      const inner = classifySingleCommand(wrapped.command, denyReadPaths)
      if (inner.category !== 'local_exec' && inner.category !== 'read') {
        return {
          ...inner,
          reason: `Interpreter-wrapped ${inner.category}: ${wrapped.command.slice(0, 60)}`,
          targetPaths: inner.targetPaths,
          forceDeny: inner.forceDeny,
          mutates: inner.mutates,
        }
      }
      if (wrapped.shellString) {
        // H1: os.system/os.popen execute arbitrary shell. A local/read inner
        // string ('id', 'echo hi') must NOT vouch for the primitive — the
        // caller cannot see data flow (os.system(user_input) with a benign
        // literal at rest is indistinguishable). Fail closed.
        return {
          category: 'unknown',
          reason: `Shell-string exec via os.system/os.popen (unverifiable): ${wrapped.command.slice(0, 60)}`,
          targetPaths: [],
        }
      }
    } else {
      // N2 (review): a dangerous call site whose arguments we cannot verify
      // (require('child_process').execSync(…), `from subprocess import run
      // as r`, destructured/spawn aliases, shell=True strings) fails closed
      // to unknown instead of riding local_exec.
      const code2 = extractInlineCode(rest)
      if (code2 && hasUnverifiableDanger(code2, isPython)) {
        return {
          category: 'unknown',
          reason: `Interpreter code with unverifiable dangerous call: ${fullCmd.slice(0, 60)}`,
          targetPaths: [],
        }
      }
    }
    // A local-exec command carrying explicit write targets is a file write
    // for decide() purposes: TM-protected paths are allowed (snapshot),
    // temp dirs allowed, anything else denied. Without this, ffmpeg/swiftc
    // conversions to /etc or another unprotected dir would sail through
    // (regression risk when widening LOCAL_EXEC_COMMANDS in R1).
    const writes = extractWritePaths(trimmed)
    if (writes.length > 0) {
      return {
        category: 'file_write',
        reason: `Local command with write target: ${fullCmd}`,
        targetPaths: writes,
      }
    }
    // f-round-2 B6: `echo 1 | nohup python3 -` — splitCommandSegments split
    // on the pipe FIRST, so the wrapper segment (`nohup python3 -`) arrives
    // here with no pipe in sight and the old pipe-branch strip never ran
    // (local_exec ALLOW, live). Strip pass-through wrappers to a fixpoint so
    // the bare/stdin interpreter checks below see the interpreter itself.
    const w1raw = firstWord
    const wrestRaw = rest
    const strippedSeg = stripWrappers(`${w1raw} ${wrestRaw}`)
    const strippedParts = strippedSeg.split(/\s+/)
    const w1 = (strippedParts[0] ?? '').toLowerCase().split('/').pop() ?? ''
    const wrest = strippedSeg.slice((strippedParts[0] ?? '').length).trim()
    // B6 (g 轮): a bare code-host interpreter with NO arguments reads and
    // executes code from stdin (`cat evil.rb | ruby`, `gzip -dc evil.gz |
    // ruby`, `cat x.sh | bash`). The pipe content is not on the command line;
    // fail closed — the same posture as a heredoc. Any argument (a script,
    // -e/-c/-m, heredoc marker, flag) names an explicit target and keeps the
    // historical classification (e.g. `ruby -w`, `node <<'NODE'`,
    // `python3 -m http.server`, `bash -x -c "…"` all stay local_exec).
    if (/^(?:ruby|perl|php|python\d*|node|nodejs|bash|sh|zsh|dash|ksh|tclsh|elixir|elixirc|escript)\b/.test(w1) &&
        !wrest.trim()) {
      return {
        category: 'unknown',
        reason: `bare interpreter may execute stdin code (unverifiable): ${fullCmd.slice(0, 60)}`,
        targetPaths: [],
      }
    }
    // H3b/F4: `python3 -` / `python3 /dev/stdin` / `node /dev/fd/0` read their
    // CODE from stdin (a pipe or process substitution) — the content is not on
    // the command line, same posture as the bare-interpreter rule. A heredoc
    // (`python3 - <<'PY'`) keeps the historical path: its body IS visible and
    // scanned by the heredoc net. F4-a/b: `python3 - < file` and
    // `node /dev/fd/63 63< file` also feed code via `<` redirection (not a
    // heredoc) — the interpreter's stdin position marker (`-`, /dev/stdin,
    // /dev/fd/N) plus ANY pipe / `<` / process-substitution upstream fails
    // closed, without requiring the pipe branch.
    if (/^(?:ruby|perl|php|python\d*|node|nodejs)\b/.test(w1) &&
        (/(?:^|\s)(?:\/dev\/(?:stdin|fd\/\d+))(?:\s|$)/.test(wrest) ||
         /\s-\s|\s-\s*$/.test(wrest) || /^\s*-\s/.test(wrest)) &&
        /(?:^|[|&;])\s*(?:<\s*\(|[^<]*\||[^<]*<(?!<))/.test(`${w1} ${wrest}`.trim()) &&
        !/<<-?/.test(`${w1} ${wrest}`.trim().replace(/^(?:ruby|perl|php|python\d*|node|nodejs)\b/, ''))) {
      return {
        category: 'unknown',
        reason: `interpreter reads code from stdin (unverifiable): ${fullCmd.slice(0, 60)}`,
        targetPaths: [],
      }
    }
    return {
      category: 'local_exec',
      reason: `Local execution/build/test: ${fullCmd}`,
      targetPaths: [],
    }
  }
  const localPkgSubs = LOCAL_PKG_SUBCOMMANDS[firstWord]
  if (localPkgSubs && localPkgSubs.has(subCmd)) {
    return {
      category: 'local_exec',
      reason: `Local package-manager task: ${fullCmd}`,
      targetPaths: extractWritePaths(trimmed),
    }
  }

  // `open` with a local file/dir is a plain local read; only URL opens are
  // network egress. `open -a App URL` and `open URL` stay network.
  if (firstWord === 'open') {
    const target = rest.replace(/^-a\s+\S+\s*/i, '').trim()
    if (/:\/\//.test(target)) {
      if (isLoopbackOnly(target)) {
        return {
          category: 'local_network',
          reason: `open local network (loopback): ${target.slice(0, 80)}`,
          targetPaths: [],
        }
      }
      return {
        category: 'network',
        reason: `open URL: ${target.slice(0, 80)}`,
        targetPaths: [],
      }
    }
    return {
      category: 'read',
      reason: `open local path: ${target || '(default)'}`,
      targetPaths: extractReadPaths(trimmed),
    }
  }

  // Network commands — but check for local-only variants
  if (NETWORK_COMMANDS.has(firstWord) || NETWORK_COMMANDS.has(fullCmd)) {
    // curl read-only download: GET to http(s) with output written to a local
    // file (-o/-O). Everything else (POST bodies, uploads, auth headers,
    // TLS-verification bypass, custom requests, referer) stays network/deny.
    // Loopback-only targets are local dev probes FIRST — even with -o/-O, so
    // `curl -o /dev/null http://localhost:3000/...` classifies as local_network
    // rather than file_write.
    if (firstWord === 'curl') {
      if (isLoopbackOnly(rest)) {
        return {
          category: 'local_network',
          reason: `Local network (loopback only): ${fullCmd}`,
          targetPaths: [],
        }
      }
      if (isReadonlyCurlDownload(rest)) {
        return {
          category: 'file_write',
          reason: `Read-only curl download: ${fullCmd}`,
          targetPaths: extractWritePaths(trimmed),
          mutates: false,
        }
      }
    }
    // git local operations
    if (firstWord === 'git') {
      const sub = rest.split(/\s+/)[0]?.toLowerCase() ?? ''
      const localGitSubs = new Set([
        'status', 'log', 'diff', 'show', 'branch', 'tag', 'stash',
        'add', 'commit', 'rm', 'mv', 'checkout', 'reset', 'restore',
        'clean', 'merge', 'rebase', 'cherry-pick', 'revert', 'blame',
        'grep', 'reflog', 'worktree', 'config', 'init', 'gc',
        'fsck', 'repack', 'prune', 'notes', 'replace', 'mktag',
        'verify-commit', 'verify-tag', 'shortlog', 'describe',
        'archive', 'bundle', 'cat-file', 'hash-object', 'ls-files',
        'ls-tree', 'read-tree', 'write-tree', 'commit-tree',
        'update-index', 'update-ref', 'symbolic-ref', 'rev-parse',
        'rev-list', 'for-each-ref', 'show-ref', 'name-rev',
        'merge-base', 'merge-file', 'merge-index', 'merge-octopus',
        'merge-one-file', 'merge-ours', 'merge-recursive', 'merge-subtree',
        'mergetool', 'difftool', 'apply', 'mailinfo', 'mailsplit',
        'imap-send', 'send-email', 'request-pull', 'format-patch',
      ])
      if (localGitSubs.has(sub)) {
        // State-changing local git ops need a restore point in strict mode;
        // read-only ones (status/log/diff/show/…) do not.
        const mutatingGitSubs = new Set([
          'add', 'commit', 'rm', 'mv', 'checkout', 'reset', 'restore',
          'clean', 'merge', 'rebase', 'cherry-pick', 'revert', 'stash',
          'worktree', 'apply', 'update-ref', 'symbolic-ref', 'gc', 'prune',
          'bundle', 'replace',
        ])
        return {
          category: 'vcs_local',
          reason: `Local git operation: git ${sub}`,
          targetPaths: extractWritePaths(trimmed),
          mutates: mutatingGitSubs.has(sub),
        }
      }
      // git remote operations
      return {
        category: 'vcs_remote',
        reason: `Remote git operation: git ${sub}`,
        targetPaths: [],
      }
    }

    // rsync: local only if no remote host specifier.
    // Remote forms: user@host:path, host::path (daemon), host:path (rsh, no user).
    if (firstWord === 'rsync' &&
        !/(?:^|\s)[\w.-]+@[\w.-]+:|(?:^|\s)[\w.-]+::|(?:^|\s)[\w][\w.-]*:[^\s]/.test(rest)) {
      if (isReadOnlyArchiveOp('rsync', trimmed) && !hasOutputRedirect(trimmed)) {
        return {
          category: 'read',
          reason: 'read-only archive operation: ' + fullCmd,
          targetPaths: [],
        }
      }
      return {
        category: 'file_write',
        reason: 'Local rsync (no remote host)',
        targetPaths: extractWritePaths(trimmed),
      }
    }

    // npm/pip with local-only flags (no registry access)
    if (firstWord === 'npm' && rest.includes('--no-save') && rest.includes('install')) {
      return {
        category: 'file_write',
        reason: 'npm install --no-save (local only)',
        targetPaths: extractWritePaths(trimmed),
      }
    }
    if ((firstWord === 'pip' || firstWord === 'pip3') &&
        rest.includes('--no-index') && rest.includes('install')) {
      return {
        category: 'file_write',
        reason: `${firstWord} install --no-index (local only)`,
        targetPaths: extractWritePaths(trimmed),
      }
    }

    // Loopback-only network targets (localhost / 127.0.0.1 / [::1] /
    // 0.0.0.0) are local development probes, not external egress — classify
    // as local_network so denyNetwork still blocks real network commands.
    if (isLoopbackOnly(rest)) {
      return {
        category: 'local_network',
        reason: `Local network (loopback only): ${fullCmd}`,
        targetPaths: [],
      }
    }

    return {
      category: 'network',
      reason: `Network/external command: ${fullCmd}`,
      targetPaths: [],
    }
  }

  // npx: runs a locally-installed binary, or fetches one from the registry.
  // Known local dev tools (tsx, vitest, tsc, …) are local execution; anything
  // else risks a network fetch, so it stays conservative (package).
  if (firstWord === 'npx') {
    let pkg = rest.trim()
    let prev: string
    do {
      prev = pkg
      pkg = pkg.replace(/^(?:--yes|-y|--no-install|--no|--package=\S+|-p=\S+|-p\s+\S+)\s*/i, '').trim()
    } while (pkg !== prev)
    const pkgName = pkg.split(/\s+/)[0]?.toLowerCase() ?? ''
    const knownLocal = new Set([
      'tsx', 'ts-node', 'ts-node-esm', 'tsc', 'vitest', 'vite', 'next', 'nuxt',
      'eslint', 'prettier', 'jest', 'mocha', 'nyc', 'playwright', 'cypress',
      'webpack', 'rollup', 'esbuild', 'svgo', 'rimraf', 'concurrently',
      'nodemon', 'husky', 'prisma', 'sequelize-cli', 'nx', 'turbo', 'storybook',
      'parcel', 'babel', 'babel-node', 'expo', 'react-native', 'tsup',
      'unbuild', 'typedoc', 'knip', 'depcheck', 'syncpack',
    ])
    if (knownLocal.has(pkgName)) {
      return {
        category: 'local_exec',
        reason: `npx local tool: ${pkgName}`,
        targetPaths: extractWritePaths(trimmed),
      }
    }
    return {
      category: 'package',
      reason: `npx package: ${pkgName || '(unknown)'}`,
      targetPaths: [],
    }
  }

  // Package managers — but read-only QUERIES (no registry access, no global
  // state) are harmless and should not be denied: npm root / pnpm --version /
  // brew list / pip show / go env / cargo metadata, etc.
  if (['brew', 'npm', 'yarn', 'pnpm', 'pip', 'pip3', 'gem', 'cargo',
       'go', 'port', 'nix-env', 'nix-shell'].includes(firstWord)) {
    const pkgReadOnlySubs = new Set([
      '--version', '-v', '--help', '-h', 'version', 'root', 'prefix', 'bin',
      'list', 'ls', 'show', 'info', 'explain', 'which', 'freeze', 'check',
      'leaves', 'deps', 'uses', 'installed', 'metadata', 'env', 'doc',
      'why', 'tree', 'outdated', // outdated reports versions locally
    ])
    const sub = rest.split(/\s+/)[0]?.toLowerCase() ?? ''
    if (pkgReadOnlySubs.has(sub)) {
      return {
        category: 'read',
        reason: `Package-manager read-only query: ${fullCmd}`,
        targetPaths: [],
      }
    }
    // R1: npm read-only metadata queries are not package management —
    // `npm pack --dry-run` (zero-write manifest check), `npm config get`
    // (local config inspection), `npm view` / `npm search` (registry
    // lookups with no local side effects). Denying them caused real false
    // positives in production (audit #52/#54/#55/#56/#86/#109/#117).
    if (firstWord === 'npm') {
      if (sub === 'pack' && rest.includes('--dry-run')) {
        return {
          category: 'read',
          reason: `npm pack --dry-run (zero-write manifest check): ${fullCmd}`,
          targetPaths: [],
        }
      }
      if (sub === 'config' && /^config\s+get\b/.test(rest)) {
        return {
          category: 'read',
          reason: `npm config get (local config query): ${fullCmd}`,
          targetPaths: [],
        }
      }
      if (sub === 'view' || sub === 'search') {
        return {
          category: 'read',
          reason: `npm ${sub} (registry lookup, read-only): ${fullCmd}`,
          targetPaths: [],
        }
      }
    }
    return {
      category: 'package',
      reason: `Package manager: ${fullCmd}`,
      targetPaths: [],
    }
  }

  function decompressToStdout(cmd: string): boolean {
  const toks = cmd.split(/\s+/)
  const hasD = toks.some((t) => t === '-d' || t === '--decompress' || t === '--uncompress' ||
    /^-.*d.*$/.test(t) && !t.includes('no'))
  const hasC = toks.some((t) => t === '-c' || t === '--stdout' || t === '--to-stdout' ||
    /^-.*c.*$/.test(t))
  return hasD && hasC
}

// File write commands
  if (FILE_WRITE_COMMANDS.has(firstWord) || FILE_WRITE_COMMANDS.has(fullCmd)) {
    // tee always writes to at least one file
    if (firstWord === 'tee') {
      return {
        category: 'file_write',
        reason: 'tee writes to file',
        targetPaths: extractWritePaths(trimmed),
      }
    }

    // B3/H1: external-program guard MUST run BEFORE decompressToStdout —
    // adding `-dc` to `--use-compress-program` must not reorder the guard
    // away. Covers the long option (any case, any position/quoting), GNU
    // gzip/xz short `-I PROG` / glued `-Ish` / `-I=sh` / cluster `-dcIsh`,
    // across all supported compressors.
    if (/^(gzip|gunzip|xz|unxz|bzip2|bunzip2|lz4|lzma|unlzma|lzop)\b/.test(firstWord) &&
        (/(?:^|\s)--?(?:use[-_])?compress-program(\s+|=)\S+/i.test(trimmed) ||
         /(?:^|\s)-[a-z0-9]*I[A-Za-z0-9_.=]*/.test(trimmed))) {
      return {
        category: 'unknown',
        reason: `compression with external program (unverifiable): ${fullCmd}`,
        targetPaths: [],
        mutates: true,
      }
    }

    // Compress/decompress to STDOUT (`-dc`, `-d -c`, `--stdout`) writes no
    // file — classify as read so a piped tail (`gzip -dc < a.gz | ruby -e
    // 'File.write("/etc/gz",…)'`) reaches the egress scan on the tail.
    if ((firstWord === 'gzip' || firstWord === 'gunzip' || firstWord === 'bzip2' ||
         firstWord === 'bunzip2' || firstWord === 'xz' || firstWord === 'unxz' ||
         firstWord === 'lz4' || firstWord === 'lzop') &&
        decompressToStdout(trimmed)) {
      return {
        category: 'read',
        reason: `decompress to stdout: ${fullCmd}`,
        targetPaths: [],
      }
    }

    // Pure-listing/print/dry-run archive ops write nothing to disk (unless an
    // explicit output redirection makes them a real write).
    if (isReadOnlyArchiveOp(firstWord, trimmed) && !hasOutputRedirect(trimmed)) {
      return {
        category: 'read',
        reason: `read-only archive operation: ${fullCmd}`,
        targetPaths: [],
      }
    }

    // B4: editor -c/--eval shell escapes and escape writes are invisible to
    // the write-path extractor; fail closed before granting file_write.
    const editorInjection = detectEditorCommandInjection(trimmed, firstWord)
    if (editorInjection) return editorInjection

    return {
      category: 'file_write',
      reason: `File modification command: ${fullCmd}`,
      targetPaths: extractWritePaths(trimmed),
    }
  }

  // Read commands
  if (READ_COMMANDS.has(firstWord) || READ_COMMANDS.has(fullCmd)) {
    // Any read-family command with output redirection to a real file
    // becomes a file write (echo >, sed >, sort >, etc.)
    // f-round-3 N3: `find -exec sh -c '… > /abs/path'` also has a redirect,
    // but the redirect lives INSIDE the -exec body — the top-level
    // extractWritePaths cannot see it, so this branch would return file_write
    // with an empty target list and the find-action adjudicator (which DOES
    // resolve the wrapped body) never runs. Let find/fd with an exec action
    // fall through to detectDestructiveRead; a plain `find … > out.txt`
    // (no action) keeps this file_write path.
    if (hasOutputRedirect(trimmed) &&
        !((firstWord === 'find' || firstWord === 'fd') &&
          /-(?:exec(?:dir)?|ok|x)\b/.test(trimmed))) {
      return {
        category: 'file_write',
        reason: `${firstWord} with output redirection`,
        targetPaths: extractWritePaths(trimmed),
      }
    }
    // B2: find -delete/-exec rm and perl/ruby inline unlink are destructive
    // even though the leading word sits in READ_COMMANDS; do not let them
    // sail through as a bare read with no checkpoint/probe/snapshot.
    const destructive = detectDestructiveRead(trimmed, firstWord)
    if (destructive) return destructive
    // G8: a bare perl -M/-m network module load flag (not wrapped in find -exec)
    // reaches READ_COMMANDS; fail closed instead of sailing through as read.
    const flagEgress = moduleFlagEgress(trimmed, firstWord)
    if (flagEgress) {
      return {
        category: 'network',
        reason: `Network module load flag: ${flagEgress}`,
        targetPaths: [],
      }
    }
    // B8 (g 轮): `awk -f PROGRAM` / `awk --file=PROGRAM` fail-closed — moved
    // to the LOCAL_EXEC_COMMANDS branch where awk actually classifies.
    return {
      category: 'read',
      reason: `Read-only command: ${fullCmd}`,
      targetPaths: [],
    }
  }

  // `:` is the no-op builtin; with an output redirection it truncates a file,
  // which is a write that must pass the TM protection check.
  if (firstWord === ':') {
    if (hasOutputRedirect(trimmed)) {
      return {
        category: 'file_write',
        reason: ': with output redirection (truncate)',
        targetPaths: extractWritePaths(trimmed),
      }
    }
    return {
      category: 'read',
      reason: 'Shell builtin: :',
      targetPaths: [],
    }
  }

  // Check for shell builtins that write
  if (['cd', 'pushd', 'popd', 'dirs', 'source', '.', 'export',
       'unset', 'alias', 'unalias', 'function', 'eval', 'exec',
       'exit', 'return', 'break', 'continue', 'shift', 'times',
       'trap', 'ulimit', 'umask', 'wait', 'jobs', 'fg', 'bg',
       'disown', 'suspend', 'logout', 'history', 'fc', 'bind',
       'enable', 'builtin', 'command', 'type', 'hash', 'help',
       'let', 'local', 'declare', 'typeset', 'readonly', 'getopts',
       'read', 'mapfile', 'readarray', 'select', 'case', 'if',
       'while', 'until', 'for', 'do', 'done', 'then', 'else',
       'elif', 'fi', 'esac', 'function', 'time', 'coproc'].includes(firstWord)) {
    // eval/exec could be dangerous
    if (['eval', 'exec'].includes(firstWord)) {
      return {
        category: 'mixed',
        reason: `Shell builtin with dynamic execution: ${firstWord}`,
        targetPaths: [],
      }
    }
    // read with redirect could write? No, read reads.
    return {
      category: 'read',
      reason: `Shell builtin: ${firstWord}`,
      targetPaths: [],
    }
  }

  // dsh CLI read-only queries (help/version/status/list/catalog/…). These
  // only inspect local state; subcommands that manage services or mutate
  // config (web/plugin add/plugin remove) stay unknown → denied.
  if (firstWord === 'dsh') {
    const dshReadOnly = new Set([
      'help', '--help', '-h', 'version', '--version', 'list', 'ls',
      'status', 'ps', 'sessions', 'catalog', 'models', 'doctor', 'whoami',
    ])
    const sub = rest.split(/\s+/)[0]?.toLowerCase() ?? ''
    if (dshReadOnly.has(sub)) {
      return {
        category: 'read',
        reason: `dsh read-only query: ${fullCmd}`,
        targetPaths: [],
      }
    }
    if (sub === 'plugin') {
      const rest2 = rest.replace(/^plugin\s*/i, '').trim()
      if (!rest2 || /^(list|ls|info|show|--help|-h)$/.test(rest2)) {
        return {
          category: 'read',
          reason: `dsh plugin query: ${fullCmd}`,
          targetPaths: [],
        }
      }
    }
    return {
      category: 'unknown',
      reason: `Unknown dsh subcommand: ${fullCmd}`,
      targetPaths: [],
    }
  }

  // Unknown command — conservative deny
  return {
    category: 'unknown',
    reason: `Unknown command: ${fullCmd}`,
    targetPaths: extractWritePaths(trimmed),
  }
}

/* ------------------------------------------------------------------ */
/* Full command string classification (handles pipes, chains)          */
/* ------------------------------------------------------------------ */

/**
 * f-round-6 B-F5-1: scan heredoc BODIES before stripHeredocs collapses them.
 * A body fed to an interpreter is opaque code that the split/segs path never
 * sees — adjudicate it with the same nets as an inline -e/-c body (exec
 * family, python shell-out, destructive words, network), so `find -exec env
 * node - <<JS … spawnSync("sh",["-c",…]) JS` fails closed while a benign
 * body (`print(1)`, `subprocess.run(["ls","-la"])`) keeps its historical
 * allow. Returns a ClassifyResult when dangerous, null otherwise.
 */
/** Interpreter/shell verbs that EXECUTE a heredoc body (or forward stdin to
 *  an interpreter action). Data-consumers (`cat`, `sed`, `awk`, `tee`,
 *  `python` reading DATA, …) are deliberately absent — their heredoc body is
 *  text, not code, and must not be adjudicated (B-F6-2). */
const HEREDOC_EXEC_CONSUMERS = new Set([
  'sh', 'bash', 'dash', 'zsh', 'ksh', 'tcsh', 'csh',
  'node', 'nodejs', 'python', 'python2', 'python3', 'python3.12', 'pypy',
  'ruby', 'perl', 'perl5', 'php', 'php-cli', 'lua', 'luajit',
  'tclsh', 'wish', 'swift', 'osascript', 'deno', 'bun', 'rscript', 'pypy3',
  'find', 'fd', 'xargs', 'source', '.',
])

/**
 * Return the verb of the command that receives `<<` at `at` (scanning the
 * segment left of the heredoc opener), or null when the consumer is not an
 * interpreter/shell — in which case the body is plain data and must not be
 * code-adjudicated.
 */
function heredocConsumer(command: string, at: number): string | null {
  const head = command.slice(0, at)
  let segStart = -1
  for (let i = head.length - 1; i >= 0; i--) {
    const ch = head[i]
    // `\;` `\(` `\|` `\&` are escaped (non-boundary) characters — find
    // action terminators and path conditions contain `\;` / `\(` and must not
    // split the command into an empty consumer segment.
    if ((ch === ';' || ch === '|' || ch === '&' || ch === '\n' || ch === '(') && head[i - 1] === '\\') {
      continue
    }
    if (ch === ';' || ch === '|' || ch === '&' || ch === '\n' || ch === '(') { segStart = i; break }
  }
  const seg = head.slice(segStart + 1)
  const toks = seg.split(/\s+/).filter(Boolean)
  for (let i = toks.length - 1; i >= 0; i--) {
    const t = toks[i]
    if (/^(?:[12]?>>?|<<|<>)$/.test(t) || t === '<') break
    // find action syntax (`\;`, `{}`, `+`) is not the consumer and must not
    // terminate the scan — `find . -exec node - {} \; <<'JS'` feeds the
    // heredoc body to `node -` via inherited stdin, so the executor verb is
    // one token earlier.
    if (t === '\\;' || t === '{}' || t === '+') continue
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) continue
    // `/dev/stdin`, `/dev/fd/0` and `-` mean "inherit stdin": the heredoc body
    // is still fed to the executor one token earlier.
    if (t === '/dev/stdin' || t === '/dev/fd/0' || t === '-') continue
    if (t.startsWith('-')) continue
    const b = t.replace(/^["']|["']$/g, '').split('/').pop()?.toLowerCase() ?? ''
    return HEREDOC_EXEC_CONSUMERS.has(b) ? b : null
  }
  return null
}

/**
 * B-F7-3: extract $(…) and backtick command substitutions from an unquoted
 * heredoc body. Returns null when a substitution is malformed (unclosed) —
 * the caller fails closed. Parenthesis nesting is balanced; a `$(` nested
 * inside an extracted command simply recurses via classifyBashCommand.
 */
function extractCmdSubstitutions(body: string): string[] | null {
  const out: string[] = []
  const re = /\$\(|`/g
  re.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(body)) !== null) {
    if (m[0] === '$(') {
      let depth = 1
      let i = m.index + 2
      for (; i < body.length; i++) {
        if (body[i] === '(') depth++
        else if (body[i] === ')') { depth--; if (depth === 0) break }
      }
      if (depth !== 0) return null
      out.push(body.slice(m.index + 2, i))
      re.lastIndex = i + 1
    } else {
      const end = body.indexOf('`', m.index + 1)
      if (end < 0) return null
      out.push(body.slice(m.index + 1, end))
      re.lastIndex = end + 1
    }
  }
  return out
}

/**
 * B-F7-3/4: adjudicate a code string that the shell EXECUTES during heredoc
 * expansion (`$(…)`/backtick substitution in an unquoted heredoc, or a
 * `sh -s`/`bash -s` heredoc script body). The top-level classifyBashCommand
 * treats a bare `node -e …` as a benign local_exec and defers rollback
 * judgement to decide(), so we scan the real danger nets here and use the
 * top-level classifier only as a category/target fallback. `allowRelativeWrite`
 * permits cwd-relative file writes (find sh -c contract) and denies absolute
 * writes; command substitutions fail closed on ANY write.
 */
function heredocCodeThreat(st: string, allowRelativeWrite: boolean): { kind: 'delete' | 'egress'; signal: string } | null {
  const s = st.trim()
  if (!s) return null
  const cpT = f6ExecThreat(s)
  if (cpT) return { kind: 'egress', signal: `child_process: ${cpT}` }
  F6_CP_MODULE_RE.lastIndex = 0
  if (F6_CP_MODULE_RE.test(s)) { F6_CP_MODULE_RE.lastIndex = 0; return { kind: 'egress', signal: 'child_process module' } }
  F6_CP_MODULE_RE.lastIndex = 0
  const cpD = f6CpDispatchThreat(s)
  if (cpD) return { kind: 'egress', signal: cpD }
  const pyT = f6PyThreat(s)
  if (pyT) return { kind: 'egress', signal: `python ${pyT}` }
  const pr = protectedRegions(s)
  // B-F10-3: dynamic-exec strings (eval/Function/vm/Reflect) run arbitrary
  // payloads, so they fail closed on every heredoc-executed body face too.
  const f8 = f8JsDynExecThreat(s, pr)
  if (f8) return { kind: 'egress', signal: `dynamic code execution: ${f8}` }
  if (hasOutside(s, FIND_FIND_DESTRUCTIVE_RE, pr)) return { kind: 'delete', signal: 'inline delete/spawn' }
  if (hasOutside(s, FIND_INLINE_EGRESS_RE, pr)) return { kind: 'egress', signal: 'inline network' }
  if (hasOutside(s, FIND_SHELLOUT_RE, pr)) return { kind: 'egress', signal: 'subprocess shell-out' }
  if (hasOutside(s, NONPY_LAUNCH_WORD, pr)) return { kind: 'delete', signal: 'inline launcher' }
  if (hasOutside(s, LUA_LAUNCH_RE, pr)) return { kind: 'egress', signal: 'lua shell-out' }
  const luaDyn = luaDynamicIndexThreat(s, pr)
  if (luaDyn) return { kind: 'egress', signal: luaDyn }
  // recurse into nested substitutions only while the text still contains any —
  // the top-level classifier re-enters heredocBodyDanger and would otherwise
  // loop on the same $() text forever.
  const nested = extractCmdSubstitutions(s)
  if (nested === null) return { kind: 'egress', signal: 'unclosed nested command substitution' }
  if (nested.length > 0) {
    for (const n of nested) {
      const t = heredocCodeThreat(n, allowRelativeWrite)
      if (t) return { kind: t.kind, signal: `nested substitution ${t.signal}` }
    }
    return null
  }
  // no substitutions left — the top-level classifier is safe to run
  const inner = classifyBashCommand(s)
  const cwdPrefix = `${process.cwd()}/`
  // file_write targets are resolved to absolute paths even when the command
  // wrote a cwd-relative path (`echo x > out.txt` → cwd + out.txt); only a
  // write OUTSIDE the cwd is a constraint violation.
  const targetOutside = (inner.targetPaths ?? []).some((p) => p.startsWith('/') && !p.startsWith(cwdPrefix) && p !== process.cwd())
  // B-F8-2: `mixed` = the inner command mixes benign and dangerous parts
  // (e.g. `eval "echo x > /tmp/x"` — eval-with-string classifies as mixed).
  // The top-level sh -c face treats mixed as dangerous; the heredoc body
  // must agree (B-F7-4 "sh -s walks sh -c constraints"), otherwise wrapping
  // any payload in `eval "…"`/`$(eval …)`/post-terminator `eval …` would
  // ride through all three new paths.
  if (inner.category === 'delete' || inner.category === 'network' || inner.category === 'unknown' ||
      inner.category === 'system' || inner.category === 'mixed' ||
      inner.category === 'file_write' && (!allowRelativeWrite || targetOutside)) {
    return { kind: inner.category === 'delete' ? 'delete' : 'egress', signal: `${inner.category}: ${(inner.reason ?? '').slice(0, 40)}` }
  }
  return null
}

function heredocBodyDanger(command: string, depth = 0): { kind: 'delete' | 'egress'; signal: string } | null {
  if (depth > 2) return null
  const re = /<<-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))/g
  re.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(command)) !== null) {
    const delim = m[1] ?? m[2] ?? m[3]
    if (!delim) continue
    // B-F6-2: only adjudicate heredocs whose consumer executes the body.
    const consumer = heredocConsumer(command, m.index)
    const quotedDelim = m[1] !== undefined || m[2] !== undefined
    const esc = delim.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const bodyStart = m.index + m[0].length
    const rest = command.slice(bodyStart)
    // B-F8-4: tolerate a CR before the LF — bash accepts CRLF line endings,
    // and a `EOF\r\nnode -e '<RCE>'` tail otherwise evades the terminator
    // match (and thus the after-terminator scan).
    const termRe = new RegExp(`\\n[ \\t]*${esc}\\r?(?=\\n|$)`)
    const tm = rest.match(termRe)
    if (!tm) continue
    const body = rest.slice(0, tm.index)
    // B-F7-5: commands AFTER the terminator (on the next line) are still part
    // of the same bash invocation — `head <<EOF … EOF\nnode -e '<RCE>'` must
    // be adjudicated, not swallowed by the leading data heredoc. Runs for
    // every heredoc (data or exec consumer).
    const afterTerm = command.slice(bodyStart + tm.index + tm[0].length)
    if (/^\s*\r?\n/.test(afterTerm)) {
      const tail = afterTerm.replace(/^\s*\r?\n/, '')
      if (tail.trim()) {
        const t2 = heredocBodyDanger(tail, depth + 1)
        if (t2) return t2
        const inner = heredocCodeThreat(tail, false)
        if (inner) return { kind: inner.kind, signal: `command after heredoc terminator ${inner.signal}` }
      }
    }
    if (!consumer) {
      // B-F7-3: an UNQUOTED delimiter lets the shell expand $(…)/backticks
      // BEFORE the body reaches a data consumer — `cat <<EOF $(node -e RCE) EOF`
      // executes the substitution even though `cat` only reads text. Extract
      // and adjudicate every substitution; quoted delimiters (`<<'EOF'`) never
      // expand, so plain text stays benign.
      if (!quotedDelim) {
        const subst = extractCmdSubstitutions(body)
        if (subst === null) return { kind: 'egress', signal: 'heredoc body: unclosed command substitution' }
        for (const s of subst) {
          const t = heredocCodeThreat(s, false)
          if (t) return { kind: t.kind, signal: `heredoc command substitution ${t.signal}` }
        }
      }
      continue
    }
    re.lastIndex = bodyStart + tm.index + tm[0].length
    // keep the body verbatim — un-escaping `\"` here would break
    // protectedRegions' string-region detection (a literal `\"` inside a
    // python string becomes a fake string boundary, exposing the inner words
    // and falsely tripping the nets: `s="getattr(os,\"system\")"`).
    const lt = body
    const pr = protectedRegions(lt)
    // B-F10-3 (dsh review cba2a07): the find-inline dynamic-exec net must also
    // cover heredoc interpreter bodies — eval/Function/vm/Reflect can run ANY
    // payload (fs/net/builtin), so a `child_process` marker must NOT be a
    // precondition. Region-filtered, so string/comment mentions stay benign.
    const f8 = f8JsDynExecThreat(lt, pr)
    if (f8) return { kind: 'egress', signal: `heredoc body: ${f8}` }
    // B-F12 (dsh review 185986c): semantic-level JS danger scan — binding-level
    // aliases/containers/derived values, module-source closure, dynamic-exec
    // closure. Runs unconditionally after f8 so alias/comma/return-forward
    // shapes that defeat the regex nets still fail closed.
    const jsD = f6JsDanger(lt)
    if (jsD) return { kind: 'egress', signal: `heredoc body: ${jsD}` }
    F6_MEMBER_SLOT_RE.lastIndex = 0
    F6_CP_MODULE_RE.lastIndex = 0
    const hbMarker = F6_MEMBER_SLOT_RE.test(lt) || F6_CP_MODULE_RE.test(lt) || CR_DYN_MEMBER_RE.test(lt)
    F6_MEMBER_SLOT_RE.lastIndex = 0
    F6_CP_MODULE_RE.lastIndex = 0
    if (hasOutside(lt, /child_process|\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\b/, pr) || hbMarker) {
      // B-F6-2: gate on code OUTSIDE strings/comments, then adjudicate the
      // actual call sites. A prose/comment/string mention of these words has
      // no exec-family call shape → f6ExecThreat stays null → allowed.
      const t = f6ExecThreat(lt)
      if (t) return { kind: 'egress', signal: `heredoc body: unverifiable child_process exec family: ${t}` }
      // B-F7-1: child_process dynamic dispatch / renamed-function closure.
      const dt = f6CpDispatchThreat(lt)
      if (dt) return { kind: 'egress', signal: `heredoc body: ${dt}` }
      // B-N1-b: computed-destructure binding of an exec-family member into a
      // variable that is later invoked — unverifiable statically.
      if (F6_COMPUTED_BIND_RE.test(lt)) {
        return { kind: 'egress', signal: 'heredoc body: computed-destructure exec-family binding' }
      }
    }
    const pyT = f6PyThreat(lt)
    if (pyT) return { kind: 'egress', signal: `heredoc body: python ${pyT}` }
    // B-F7-4: a shell receiving the heredoc as a SCRIPT (find -exec sh -s {} \;
    // <<'SH', or any `sh <<'SH'` / `bash <<'SH'`) runs the body as shell code —
    // adjudicate it like the sh -c path (cwd-prefix write constraint, nested
    // interpreter calls). Data commands (cat/tee/sed/grep/head/sort) never
    // arrive here (consumer would be null); interpreters go through their own
    // nets above.
    if (consumer === 'sh' || consumer === 'bash' || consumer === 'dash' || consumer === 'zsh' ||
        consumer === 'ksh' || consumer === 'tcsh' || consumer === 'csh') {
      // B-F7-4: a shell receiving the heredoc as a SCRIPT (find -exec sh -s {} \;
      // <<'SH', or any `sh <<'SH'` / `bash <<'SH'`) runs the body as shell code —
      // adjudicate it like the sh -c path: cwd-relative writes stay benign,
      // absolute writes / deletes / network / nested interpreter calls fail closed.
      const inner = heredocCodeThreat(lt, true)
      if (inner) return { kind: inner.kind, signal: `heredoc shell script ${inner.signal}` }
      continue
    }
    if (hasOutside(lt, FIND_FIND_DESTRUCTIVE_RE, pr)) {
      return { kind: 'delete', signal: 'heredoc body: inline delete/spawn' }
    }
    if (hasOutside(lt, FIND_INLINE_EGRESS_RE, pr)) {
      return { kind: 'egress', signal: 'heredoc body: inline network' }
    }
    if (hasOutside(lt, FIND_SHELLOUT_RE, pr)) {
      return { kind: 'egress', signal: 'heredoc body: subprocess shell-out' }
    }
    if (hasOutside(lt, NONPY_LAUNCH_WORD, pr)) {
      return { kind: 'delete', signal: 'heredoc body: inline launcher' }
    }
    if (hasOutside(lt, LUA_LAUNCH_RE, pr)) {
      return { kind: 'egress', signal: 'heredoc body: lua shell-out' }
    }
    // B-F7-2: lua dynamic index dispatch (`os[f]`, `os["exec".."ute"]`) and
    // rawget global-table access — the member cannot be statically resolved.
    const luaDyn = luaDynamicIndexThreat(lt, pr)
    if (luaDyn) return { kind: 'egress', signal: `heredoc body: ${luaDyn}` }
  }
  return null
}

/**
 * Replace heredoc bodies (`<<EOF … EOF`) with a single `<<heredoc` marker so
 * script bodies are not split into bogus segments by `;`, `|` or `&&` inside
 * them (a heredoc fed to `node`/`python`/`bash` is local script code, not a
 * chain of separate shell commands). Matches `<<DELIM`, `<<'DELIM'`,
 * `<<"DELIM"`, `<<\DELIM` and `<<-DELIM`; the terminator must be alone on its
 * line. Bodies whose terminator is never found are left untouched (not a
 * valid heredoc), and arithmetic shifts like `$((x << 2))` don't match the
 * delimiter shape, so they are safe too.
 */
function stripHeredocs(command: string): string {
  const re = /<<-?\s*(?:'[^']*'|"[^"]*"|\\?[A-Za-z_][A-Za-z0-9_]*)/g
  const ranges: { start: number; end: number }[] = []
  let m: RegExpExecArray | null
  while ((m = re.exec(command)) !== null) {
    const delim = m[0]
      .replace(/^<<-?\s*/, '')
      .replace(/^['"]|['"]$/g, '')
      .replace(/^\\/, '')
    if (!delim) continue
    const esc = delim.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const termRe = new RegExp(`\\n[ \\t]*${esc}(?=\\n|$)`)
    const bodyStart = m.index + m[0].length
    const rest = command.slice(bodyStart)
    const tm = rest.match(termRe)
    if (!tm) continue
    ranges.push({ start: m.index, end: bodyStart + tm.index + tm[0].length })
    re.lastIndex = bodyStart + tm.index + tm[0].length
  }
  if (ranges.length === 0) return command
  let out = ''
  let last = 0
  for (const r of ranges) {
    out += command.slice(last, r.start) + '<<heredoc'
    last = r.end
  }
  out += command.slice(last)
  return out
}

/**
 * Split a command string into segments at ;, &&, ||, and pipes.
 * Returns the list of individual commands.
 */
function splitCommandSegments(command: string): string[] {
  const segments: string[] = []
  let current = ''
  let inSingleQuote = false
  let inDoubleQuote = false
  let inBacktick = false
  let parenDepth = 0

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]
    const next = command[i + 1]

    if (ch === "'" && !inDoubleQuote && !inBacktick) {
      inSingleQuote = !inSingleQuote
      current += ch
      continue
    }
    if (ch === '"' && !inSingleQuote && !inBacktick) {
      inDoubleQuote = !inDoubleQuote
      current += ch
      continue
    }
    if (ch === '`' && !inSingleQuote && !inDoubleQuote) {
      inBacktick = !inBacktick
      current += ch
      continue
    }

    if (!inSingleQuote && !inDoubleQuote && !inBacktick) {
      // Escaped char: `\;` in `find -exec … {} \;` is the -exec terminator,
      // NOT a shell segment separator; `\(`, `\&`, `\|` likewise stay literal.
      if (ch === '\\' && next !== undefined) {
        current += ch + next
        i++
        continue
      }
      if (ch === '(') { parenDepth++; current += ch; continue }
      if (ch === ')') { parenDepth--; current += ch; continue }

      if (parenDepth === 0) {
        if (ch === ';') {
          if (current.trim()) segments.push(current.trim())
          current = ''
          continue
        }
        if (ch === '&' && next === '&') {
          if (current.trim()) segments.push(current.trim())
          current = ''
          i++
          continue
        }
        if (ch === '|' && next === '|') {
          if (current.trim()) segments.push(current.trim())
          current = ''
          i++
          continue
        }
        if (ch === '|') {
          // Pipe — classify the whole pipe, but track segments
          if (current.trim()) segments.push(current.trim())
          current = ''
          continue
        }
      }
    }

    current += ch
  }
  if (current.trim()) segments.push(current.trim())
  return segments
}

/**
 * Extract command-substitution bodies — `$(...)` and backtick `` `…` `` —
 * so sensitive reads smuggled inside them (`echo $(cat ~/.ssh/id_rsa)`) are
 * caught by re-classifying the inner command. Arithmetic `$((x << 2))` yields
 * a harmless body; nesting is handled by the recursive re-classification.
 */
export interface CommandSubstitutionBody {
  body: string
  /** true = backtick source (bash unescapes `\``/`\\` inside it and
   *  re-parses); false = $()/<() source (a `\`` there is a literal backtick
   *  and must NOT be unescaped into a new substitution). */
  bt: boolean
}
export function extractCommandSubstitutions(s: string): CommandSubstitutionBody[] {
  const out: CommandSubstitutionBody[] = []
  // Backtick body may contain escaped backticks (`\``) and backslashes;
  // they stay inside the body so the nested command survives for re-scan.
  // H3: a backtick preceded by `\` is an ESCAPED backtick (not a delimiter).
  // F2: bash closes an unterminated backtick substitution at END OF LINE
  // (verified: `echo \`echo \\\`id\\\`\`` live-runs id), so the closer may
  // be an unescaped backtick OR the end of the string.
  const btRe = /(?<!\\)`((?:\\.|[^`\\])*)(?:`|$)/g
  let m: RegExpExecArray | null
  while ((m = btRe.exec(s)) !== null) {
    out.push({ body: m[1], bt: true })
  }
  let i = 0
  while (i < s.length) {
    // `$(...)`, `>(...)` and `<(...)` process substitutions are command
    // bodies (the `>` form is a write channel — B7 `echo a >(tee /tmp/x)`).
    const dollar = s.indexOf('$(', i)
    const gt = s.indexOf('>(', i)
    const lt = s.indexOf('<(', i)
    const starts = [dollar, gt, lt].filter((v) => v !== -1)
    if (starts.length === 0) break
    const start = Math.min(...starts)
    // H7: `$(( … ))` is arithmetic expansion, NOT a command substitution —
    // skip it so `echo $((1+2))` stays read.
    if (start === dollar && s[start + 2] === '(') {
      i = start + 3
      continue
    }
    let depth = 0
    let end = -1
    for (let j = start + 2; j < s.length; j++) {
      const ch = s[j]
      if (ch === '(') depth++
      else if (ch === ')') {
        if (depth === 0) { end = j; break }
        depth--
      }
    }
    if (end === -1) break
    out.push({ body: s.slice(start + 2, end), bt: false })
    i = end + 1
  }
  return out
}

/** H3/F2: normalize escapes inside an extracted substitution body so a
 *  nested command can be re-scanned one layer deeper. bash consumes one
 *  backslash layer inside a backtick body: `\\` -> `\`, `\`` -> a literal
 *  backtick (which then re-opens a substitution on the next re-parse), and
 *  `\$` -> `$`. Inside a `$(…)` body a backtick is NOT escaped/executed, so
 *  `unescapeBackticks=false` keeps `\`` untouched (literal). */
export function unescapeSubstitutionBody(body: string, unescapeBackticks = true): string {
  return body.replace(/\\([\\`$])/g, (_m, c: string) =>
    c === '`' && !unescapeBackticks ? _m : c)
}

/**
 * Interpreters that accept inline code (-c/-e/--eval/…). The code text is a
 * separate language space the token-level path extractor cannot see, so we
 * scan it directly for sensitive path references (absolute, ~-prefixed and
 * $HOME-prefixed forms) and treat a hit as a sensitive read.
 */
const INTERPRETER_CODE_FLAGS: Record<string, string[]> = {
  python3: ['-c'], python: ['-c'],
  node: ['-e', '--eval'], nodejs: ['-e', '--eval'], npx: ['-e'],
  ruby: ['-e'], perl: ['-e', '-E'], php: ['-r', '-R'],
  osascript: ['-e'], jsc: ['-e'], swift: ['-e'],
  elixir: ['-e'], elixirc: ['-e'], escript: ['-e'],
}

/** Substring hit for an absolute sensitive prefix, with a directory/quote/
 *  paren/space boundary so `/Users/alice/.ssh` does not false-positive on
 *  `/Users/alice/.ssh-evil` appearing as a literal string. */
function codeContainsPath(code: string, absPrefix: string): boolean {
  const idx = code.indexOf(absPrefix)
  if (idx === -1) return false
  const after = code[idx + absPrefix.length] ?? ''
  return after === '' || after === '/' || after === '"' || after === "'" ||
    after === ')' || after === ' ' || after === '\n' || after === '\r' ||
    after === ',' || after === ';' || after === ']'
}

/** Scan interpreter code text for sensitive path references in every form a
 *  script would use: absolute (`/Users/alice/.ssh/…`), `~`-prefixed, $HOME. */
function scanCodeForSensitivePaths(
  code: string,
  denyReadPaths: string[],
): string[] {
  const hits: string[] = []
  // B2: dynamic HOME references (ruby Dir.home / ENV["HOME"], perl $ENV{HOME})
  // concatenated with a sensitive subpath — `File.read(Dir.home+"/.ssh/x")`.
  // A bare `puts ENV["HOME"]` carries no sensitive subpath and stays allowed.
  const dynHomeRef = /Dir\.home\b|ENV\s*\[\s*["']HOME["']\s*\]|\$ENV\s*\{\s*HOME\s*\}|getenv\s*\(\s*["']HOME["']\s*\)|ENV\s*\.\s*fetch\s*\(\s*["']HOME["']/.test(code)
  for (const raw of denyReadPaths) {
    const abs = expandHome(raw).replace(/\/+$/, '')
    const homeRel = raw.replace(/^~\//, '') // e.g. .ssh / Library/Keychains
    if (codeContainsPath(code, abs)) hits.push(abs)
    if (code.includes(`~/${homeRel}`) || code.includes(`"~/${homeRel}`) ||
        code.includes(`'~/${homeRel}`)) hits.push(raw)
    if (code.includes(`$HOME/${homeRel}`) || code.includes(`\${HOME}/${homeRel}`)) {
      hits.push(raw)
    }
    if (dynHomeRef && homeRel && code.includes(homeRel)) hits.push(raw)
  }
  return hits
}

/**
 * R14 W1: match a quoted shell string starting at index i (s[i] is " or '),
 * honoring backslash escapes so a `\"` inside `bash -c "python3 -c \"…\""`
 * does not terminate the string early. Returns captured text (escapes kept
 * verbatim, so literal paths stay visible to the scans) and the index just
 * after the closing quote.
 */
function matchQuotedAt(s: string, i: number): { text: string; end: number } | null {
  const quote = s[i]
  if (quote !== '"' && quote !== "'") return null
  let j = i + 1
  let text = ''
  while (j < s.length) {
    if (s[j] === '\\' && j + 1 < s.length) {
      text += s[j] + s[j + 1]
      j += 2
      continue
    }
    if (s[j] === quote) {
      return { text, end: j + 1 }
    }
    text += s[j]
    j++
  }
  return null
}

/**
 * R14 W1: extract the first argument after a flag (e.g. -c): quoted first
 * (escape-aware, see matchQuotedAt), otherwise the next bare token.
 * Returns null when no argument is present.
 */
function extractFlagArgument(s: string, flag: string): string | null {
  const fm = new RegExp(`\\s${flag}(?:=|\\s)`).exec(s)
  if (!fm) return null
  let i = fm.index + fm[0].length
  while (i < s.length && s[i] === ' ') i++
  if (s[i] === '"' || s[i] === "'") {
    const q = matchQuotedAt(s, i)
    if (q) return q.text
  }
  const bare = /^(\S+)/.exec(s.slice(i))
  return bare ? bare[1] : null
}

/**
 * R14 W1: extract the inline code (-c/-e/…) of a single command and scan
 * it for sensitive-path references, so wrappers that only recurse through
 * classifySingleCommand (nohup / env / bare assignment prefix / subshell)
 * still produce the forceDeny mark. The scan used to live only in
 * classifyBashCommand's per-segment loop, where the segment's first word
 * had to be the interpreter itself — `nohup python3 -c "open('…/.ssh/…')"`
 * therefore rode local_exec.
 */
function scanInlineCodeForSensitive(
  command: string,
  denyReadPaths: string[],
): ClassifyResult | null {
  if (denyReadPaths.length === 0) return null
  const firstWord = command.trim().split(/\s+/)[0]?.toLowerCase().split('/').pop() ?? ''
  const codeFlags =
    PY_INTERPRETER_RE.test(firstWord) ? ['-c'] : INTERPRETER_CODE_FLAGS[firstWord]
  if (!codeFlags) return null
  for (const flag of codeFlags) {
    const codeText = extractFlagArgument(command, flag)
    if (!codeText) continue
    const hits = scanCodeForSensitivePaths(codeText, denyReadPaths)
    if (hits.length > 0) {
      return {
        category: 'read',
        reason: `Sensitive path access blocked (denyReadPaths, interpreter -c): ${hits[0]}`,
        targetPaths: hits,
        forceDeny: true,
      }
    }
  }
  return null
}

/** Private-key / credential file names that -name may carry (precise, no wildcards). */
const SENSITIVE_FIND_NAMES = new Set([
  'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'id_ed25519_sk', 'id_ecdsa_sk',
  'credentials', 'token', 'secret', '.netrc', '.npmrc', '.pypirc',
])

/** Content-reading commands that -exec may run on found files. */
const FIND_READ_EXEC = new Set([
  'cat', 'head', 'tail', 'sed', 'strings', 'od', 'xxd', 'base64', 'openssl',
  'nl', 'more', 'less', 'grep', 'awk', 'cut', 'sort', 'dd', 'cp',
])

/**
 * Commands a `find -exec`/`-execdir` may run that mutate or delete the matched
 * files. `find` itself sits in READ_COMMANDS, so without this the destructive
 * action rode through as a bare read with no checkpoint/probe/snapshot (B2).
 */
const FIND_DESTRUCTIVE_EXEC = new Set([
  'rm', 'rmdir', 'unlink', 'mv', 'trash', 'tee', 'truncate',
  'cp', 'dd', 'install', 'ln', 'chmod', 'chown', 'chgrp', 'chflags',
])

/** Inline interpreter code (perl/ruby -e/-E) that deletes files or runs an
 *  arbitrary shell command we cannot verify (system/qx/backticks/exec). */
/**
 * Single filesystem-delete API surface. Both the direct inline detector
 * (INLINE_DESTRUCTIVE_RE) and the find-exec shell-body heuristic match against
 * this source; adding a delete API here covers both channels, so a delete call
 * cannot be caught by the direct detector but missed inside a find-exec shell
 * (the drift that caused B8 remove_tree and B9 remove_dir).
 */
const DELETE_API_SURFACE =
  /\bunlink\b|\brmtree\b|\bremove_tree\b|\bremove_entry(?:_secure)?\b|\bremove_dir\b|FileUtils\.(?:rm|rm_f|rm_r|rm_rf|rmdir|remove_entry_secure|remove_entry|remove_dir)|File\.delete|File\.rmdir|Dir\.(?:rmdir|delete|unlink)|os\.remove|shutil\.rmtree|\.unlink(?:Sync)?\b|\.rmSync\b|\.rmdirSync\b/

const INLINE_DESTRUCTIVE_RE = new RegExp([
  DELETE_API_SURFACE.source,
  // B4 (g 轮): the write-content surface is equally destructive through an
  // inline interpreter — File.write/FileUtils.write, python open(...,"w"),
  // node writeFileSync. Without these, a
  // `find -exec ruby -e 'File.write("/etc/pwn","x")'` sailed through as read.
  // Copy / mkdir methods are deliberately NOT listed (FileUtils.cp/mkdir_p
  // stay local_exec per the FileUtils-narrowing test contract); only content
  // writes and deletions hard-deny. Bare `File.open(...)` is also NOT listed —
  // a read-mode open (`File.open("data.txt"){|f| puts f.gets}`) must stay
  // clean; only an open carrying an explicit write mode string matches below.
  /\bFile\.(?:write|binwrite|truncate)\b/,
  /\bFileUtils\.write\b/,
  /\bFile\.open\s*\([^)]*['"](?:w|a|r\+|w\+|wb|ab|wt)/,
  /\bopen\s*\([^)]*,\s*['"](?:w|a|r\+|w\+|wb|ab)/,
  /\bIO\.(?:write|binwrite|truncate)\s*\(/,
  /\bIO\.open\s*\([^)]*['"](?:w|a|r\+|w\+|wb|ab)/,
  /\bos\.(?:remove|unlink|rmdir)\b/,
  /\bshutil\.(?:move|rmtree)\b/,
  /\.writeFileSync?\s*\(/,
  /Kernel\.(system|exec)/,
  /\bsystem\s*\(/,
  /\bsystem\s+["']\S/,
  /\bexec\s*\(/,
  /\bqx\b/,
  /`[^`]*`/,
  /open\s*\(\s*['"]\|/,
].map((r) => (typeof r === 'string' ? r : r.source)).join('|'))

/**
 * f-round-19 L1: content-level read-only adjudication for a literal shell
 * body string (the leaf of `["sh",["-c",BODY]]` or any bare literal argv).
 * Reuses the authoritative FILE_WRITE_COMMANDS / NETWORK_COMMANDS surfaces
 * plus interpreter-launcher semantics instead of a closed verb enumeration
 * (round-18 K1's SHELL_BODY_DANGER_RE missed tar/zip/git clone/socat/aria2c
 * and plain script-file execution). Anything that cannot be proven read-only
 * fails closed (denied). Pure `--help/--version/-V` forms of destructive and
 * network verbs remain read-only, as do ordinary read commands.
 */
function literalShellBodyIsRO(body: string): boolean {
  const b = body.trim()
  if (b === '') return false
  // shell redirect / command substitution / pipes / backticks: not provably
  // read-only (backticks and $() execute, | may reach an interpreter or net)
  if (/>>|>|\$\s*\(|`[^`]*`|\|/.test(b)) return false
  const m0 = b.match(/^[^\s]+/)
  if (!m0) return false
  const verb = m0[0].replace(/^['"`]|['"`]$/g, '')
  const rest = b.slice(m0[0].length).trim()
  // pure help/version forms stay read-only even for destructive/network verbs
  if (/^--?(?:help|version)\b|^-V\b/.test(rest)) return true
  // find with an exec/delete action mutates
  if (verb === 'find' && /-(?:exec|execdir|delete)\b/.test(rest)) return false
  // standalone flag tokens carry no semantics on their own (`-c`, `-la`,
  // `--depth`); the semantic body is the adjacent argv element, adjudicated
  // separately by the leaf. `cp --help`/`curl --help` already returned above.
  if (rest === '' && /^-[A-Za-z]\w*$|^--[\w-]+$/.test(verb)) return true
  // bare interpreter launcher names are inert (`sh`, `node`) — the code or
  // script argument is the adjacent element, adjudicated separately; with
  // arguments they run code/scripts, never provably read-only.
  if (/^(?:sh|bash|dash|zsh|ksh|fish|node|nodejs|python|python2|python3|perl|ruby|php)$/.test(verb)) {
    return rest === ''
  }
  // two-token subcommands are authoritative entries too (`git clone`, `sed -i`)
  const twoTok = rest ? `${verb} ${rest.split(/\s+/)[0]}` : verb
  if (NETWORK_COMMANDS.has(twoTok) || NETWORK_COMMANDS.has(verb)) {
    // bare `git` is in NETWORK_COMMANDS (every invocation routes through its
    // subcommand dispatch); read-only subcommands stay benign, anything else
    // fails closed (network/write/unknown).
    if (verb === 'git' && (rest === '' || /^(?:status|log|diff|show|rev-parse|ls-files|ls-tree|describe|name-rev|for-each-ref|cat-file|verify-pack|help|version|--version|--help|tag|branch)$/.test(rest.split(/\s+/)[0]))) {
      return true
    }
    return false
  }
  if (FILE_WRITE_COMMANDS.has(twoTok) || FILE_WRITE_COMMANDS.has(verb)) return false
  // read-only allowlist: no write/network/exec semantics
  if (
    /^(?:ls|cat|head|tail|grep|egrep|fgrep|rg|sort|uniq|wc|cut|paste|tr|sed|awk|diff|find|stat|du|df|file|which|whoami|id|date|echo|printf|pwd|printenv|hostname|uname|man|basename|dirname|readlink|cksum|md5|md5sum|shasum|true|false|yes|sleep|cal|uptime|free|ps|env|tty|test|\[)$/.test(verb)
  ) {
    return true
  }
  // ordinary filename / path arguments carry no write/exec/network semantics
  // of their own — `cat a.txt`, `ls /tmp/x`, `sed -n p f.txt` stay read-only.
  // A path to a known destructive/network command (`/usr/bin/curl http://x`)
  // and any script-file launch (`.sh/.py/.js/…`, bare `./evil`) still fail
  // closed; a bare unknown word (`evil`, `status`) is unprovable → false.
  if (verb.includes('/')) {
    const bn = verb.split('/').pop()?.toLowerCase() ?? verb
    if (NETWORK_COMMANDS.has(bn) || FILE_WRITE_COMMANDS.has(bn)) return false
    if (/\.(?:sh|bash|zsh|py|py2|py3|js|mjs|cjs|rb|pl|pm|php|jar|exe|bin|out|so|dylib)$/i.test(bn)) return false
    return true
  }
  if (/\.[A-Za-z0-9]{1,8}$/.test(verb)) {
    if (/\.(?:sh|bash|zsh|py|py2|py3|js|mjs|cjs|rb|pl|pm|php|jar|exe|bin|out|so|dylib)$/i.test(verb)) return false
    return true
  }
  // anything else cannot be proven read-only — fail closed
  return false
}


/** Extract the quoted code body after -e/-E, allowing an immediately-adjacent
 *  quote (`perl -e'...'`) that extractFlagArgument skips. */
function extractInlineCodeBody(trimmed: string, flags: string[]): string | null {
  for (const flag of flags) {
    const re = new RegExp(`${flag}\\s*(?:'([^']*)'|"([^"]*)")`)
    const m = re.exec(trimmed)
    if (m) return m[1] ?? m[2]
  }
  return null
}

/** Fallback: first quoted block, used when the code flag is a merged short
 *  cluster (`ruby -ne`, `perl -pe`) that a standalone-flag match cannot reach. */
function extractQuotedBody(trimmed: string): string | null {
  const m = /(?:'([^']*)'|"([^"]*)")/.exec(trimmed)
  return m ? (m[1] ?? m[2] ?? null) : null
}

/**
 * First non-flag positional argument of `find`/`fd` (the starting directory),
 * parsed before any -exec/-execdir/-ok action clause. Null when unresolvable.
 */
function extractFindStart(trimmed: string): string | null {
  const beforeAction = trimmed.split(/\s+-(?:exec(?:dir)?|ok)\b/i)[0]
  for (const tok of beforeAction.split(/\s+/)) {
    if (!tok || tok === 'find' || tok === 'fd' || tok.startsWith('-')) continue
    const cleaned = tok.replace(/[{};+]/g, '')
    if (cleaned) return cleaned
  }
  return null
}

/**
 * B2: perl/ruby inline code (-e/-E) that deletes files or invokes an
 * unverifiable shell (unlink/rmtree/FileUtils/system/qx/backticks). The
 * interpreter rides either READ_COMMANDS (perl) or LOCAL_EXEC_COMMANDS (ruby),
 * so this is checked from both entrances.
 */
function detectInlineDestructiveCode(
  trimmed: string,
  firstWord: string,
): ClassifyResult | null {
  let code: string | null = null
  if (firstWord === 'perl') {
    code = extractInlineCodeBody(trimmed, ['-E', '-e'])
  } else if (firstWord === 'ruby') {
    // -e, and merged clusters (-ne/-pe) whose code body follows the cluster.
    // The quoted-block fallback applies only when an inline flag is actually
    // present; an external `ruby script.rb 'arg'` must not be scanned.
    const hasInlineFlag = /(^|\s)-(?:e|n|p|[a-z]*[enp])\b/.test(trimmed)
    code = extractInlineCodeBody(trimmed, ['-e'])
      ?? (hasInlineFlag ? extractQuotedBody(trimmed) : null)
  } else {
    return null
  }
  if (code && INLINE_DESTRUCTIVE_RE.test(code)) {
    return {
      category: 'unknown',
      reason: `${firstWord} inline code deletes files or runs an unverifiable shell command`,
      targetPaths: [],
      mutates: true,
    }
  }
  return null
}

/** Destructive verbs carried by a `find -exec/-ok` or `fd -x/--exec` action. */
function actionVerbDestructive(trimmed: string): string | null {
  const re = /(?:--exec|-(?:exec(?:dir)?|ok|x))\s+(\S+)/gi
  let m: RegExpExecArray | null
  while ((m = re.exec(trimmed))) {
    const verb = m[1].split('/').pop()?.toLowerCase() ?? ''
    if (FIND_DESTRUCTIVE_EXEC.has(verb)) return verb
  }
  return null
}

/**
 * B5 (g 轮): extract the trailing destination of a
 * `find -exec cp/mv/ln/install/tee {} DEST` (or `-execdir`) action so the
 * out-of-cwd destination is coverage-checked. The literal `\;`/`+` terminator
 * and the `{}` placeholder are dropped; the last real token is the DEST.
 */
function findExecDestinations(trimmed: string): string[] {
  const out: string[] = []
  const re = /(?:--exec|-(?:exec(?:dir)?|ok|x))\s+(\S+)([^;\n]*?)(?:\\?;\s*|(?:\+\s*))/gi
  let m: RegExpExecArray | null
  while ((m = re.exec(trimmed))) {
    const verb = m[1].split('/').pop()?.toLowerCase() ?? ''
    if (!FIND_DESTRUCTIVE_EXEC.has(verb)) continue
    const tail = (m[2] ?? '').trim()
    if (!tail) continue
    const toks = tail.split(/\s+/).filter((t) => t && t !== '{}' && t !== ';' && t !== '+')
    if (toks.length === 0) continue
    const dst = toks[toks.length - 1].replace(/^["']|["']$/g, '')
    if (dst && !dst.startsWith('-')) out.push(dst)
  }
  return out
}

const SHELL_WRAP = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'tcsh', 'csh'])

/**
 * B3/B4: a shell interpreter wrapped behind `find -exec sh -c '...'` /
 * `fd -x bash -c '...'` whose quoted script body itself deletes files. The
 * interpreter may be an absolute path (`/bin/sh`), follow `env`, or be an
 * unresolved variable (`$SHELL`) — basename-normalize the token and fail closed
 * on a variable shell. The deletion target lives inside the script (often
 * `$0`/`$1`/`{}`) and cannot be resolved statically, so unknown is the verdict.
 */
function wrappedShellDeletes(trimmed: string): boolean {
  const actionRe = /(?:--exec|-(?:exec(?:dir)?|ok|x))/gi
  let am: RegExpExecArray | null
  while ((am = actionRe.exec(trimmed))) {
    const rest = trimmed.slice(am.index + am[0].length)
    // Only the quoted body that follows the -c flag is the script; a quoted
    // interpreter token before it (e.g. "$SHELL") must not be read as the body.
    const cm = rest.match(/(?:-[a-z]*c\s+)(?:'([^']*)'|"([^"]*)")/)
    if (!cm) continue
    const body = cm[1] ?? cm[2] ?? ''
    // B5/B6/B7: only a concrete deletion signal inside the body fails closed.
    // A bare command substitution (`$(...)`, backticks) or an inner interpreter
    // flag is read-only on its own (`$(basename)`, `python3 -c print`) and must
    // not deny. FS delete APIs require a receiver so a list `.remove()` or the
    // word "remove" in a string is not matched; the API surface is shared with
    // the direct inline detector to avoid direct/find drift.
    const fsDeleteApi = DELETE_API_SURFACE
    const directDelete =
      /\b(?:rm|rmdir|unlink|mv|rmtree|remove_tree|truncate|dd|trash)\b/.test(body) ||
      /(?:^|\s)-delete(?:\s|$)/.test(body) ||
      fsDeleteApi.test(body)
    const innerInterpDelete =
      /(?:python\d?|node|perl|ruby)\s+(?:-[ce]\b|--eval\b)/.test(body) &&
      fsDeleteApi.test(body)
    if (!directDelete && !innerInterpDelete) continue
    const lead = rest.slice(0, cm.index).trim()
    const tokens = lead.split(/\s+/).filter(Boolean)
    // Locate the interpreter: skip `env` (any absolute path), its options,
    // env NAME=value assignments, and the -c flag; accept a shell by basename,
    // fail closed on a variable or command-substituted token that cannot be
    // resolved.
    let interp = ''
    for (const t of tokens) {
      const clean = t.replace(/^["']|["']$/g, '')
      const base = clean.split('/').pop()?.toLowerCase() ?? ''
      if (
        base === 'env' ||
        clean.startsWith('-') ||
        /^[A-Za-z_][A-Za-z0-9_]*=/.test(clean)
      )
        continue
      interp = clean
      break
    }
    const base = interp.split('/').pop()?.toLowerCase() ?? ''
    const unresolved =
      base.startsWith('$') || interp.startsWith('`') || interp.startsWith('$(')
    if (SHELL_WRAP.has(base) || unresolved) return true
  }
  return false
}

/** Network/install verbs a `find -exec/-ok` / `fd -x` may launch directly. */
const FIND_EGRESS_VERB = new Set([
  'curl', 'wget', 'aria2c', 'axel', 'ncat', 'nc', 'netcat', 'telnet',
  'ftp', 'sftp', 'ssh', 'scp', 'rsync', 'git',
])

/** Package managers whose install/add/update/download/publish subcommands fetch remotely. */
const FIND_PKG_INSTALL_VERB = new Set([
  'pip', 'pip3', 'npm', 'npx', 'pnpm', 'yarn', 'gem', 'cargo', 'brew', 'uv',
])

/**
 * G1: a `find -exec/-ok` / `fd -x` action that reaches the network or installs
 * a package, either directly (`-exec curl …`) or inside a wrapped shell
 * (`-exec sh -c 'curl …' _ {} \;`). The read path never runs the egress scan,
 * so a smuggled network/install call otherwise rode through as a bare read with
 * no deny, checkpoint, or snapshot. Fail closed to unknown (not network) so a
 * `denyNetwork:false` override cannot resurrect it. Returns the signal label
 * when found, null when the action is offline/local.
 */
function wrappedEgressSignal(trimmed: string): string | null {
  const actionRe = /(?:--exec|-(?:exec(?:dir)?|ok|x))/gi
  let am: RegExpExecArray | null
  while ((am = actionRe.exec(trimmed))) {
    const rest = trimmed.slice(am.index + am[0].length)

    // Direct verb: skip env, its options, NAME=value assignments, flags, then
    // read the launch token basename.
    const leadBody = rest.split(/\s+(?:'[^']*'|"[^"]*")/)[0]
    const leadTokens = leadBody.split(/\s+/).filter(Boolean)
    let verb = ''
    for (const t of leadTokens) {
      const clean = t.replace(/^["']|["']$/g, '')
      const base = clean.split('/').pop()?.toLowerCase() ?? ''
      if (
        base === 'env' ||
        clean.startsWith('-') ||
        /^[A-Za-z_][A-Za-z0-9_]*=/.test(clean)
      ) continue
      verb = base
      break
    }
    if (FIND_EGRESS_VERB.has(verb)) {
      if (verb === 'git') {
        const gm = rest.match(/\bgit\s+(push|pull|clone|fetch|ls-remote|remote)\b/)
        if (gm) return `git ${gm[1]}`
      } else {
        return verb
      }
    }

    // Direct package-manager install/fetch with no shell wrapper (fd -x pip install x).
    if (
      FIND_PKG_INSTALL_VERB.has(verb) &&
      /\b(install|add|update|download|publish|uninstall)\b/.test(rest)
    ) {
      return 'package install'
    }

    // Wrapped shell body: only the quoted body after -c is the script.
    const cm = rest.match(/(?:-[a-z]*c\s+)(?:'([^']*)'|"([^"]*)")/)
    if (!cm) continue
    const body = cm[1] ?? cm[2] ?? ''
    // A bare network verb in a direct interpreter code body (python/node/perl/ruby
    // -c/-e) may live in a comment or string; those bodies are covered by the
    // dedicated inline egress / shell-out rules. Only a real shell wrapper uses the
    // bare-verb scan.
    const shellNet =
      !FIND_INLINE_INTERP.has(verb) &&
      /(?:^|[\s;|&`$()])(curl|wget|aria2c|axel|ncat|netcat|nc|telnet|ftp|sftp|ssh|scp|rsync)\s+/.test(body)
    const gitRemote = /\bgit\s+(push|pull|clone|fetch|ls-remote|remote)\b/.test(body)
    const pkgMgr =
      /\b(pip3?|npm|npx|pnpm|yarn|gem|cargo|brew|uv)\b[^\n;]*\b(install|add|update|download|publish|uninstall)\b/.test(body)
    const innerPyNet =
      /python\d?\s+-[ce]\b[^\n]*(urllib|requests\.(get|post|urlopen)|urlopen|http\.client|socket\.create_connection|socket\.socket)/.test(body)
    const innerNodeNet =
      /node\s+-(?:e|eval)\b[^\n]*(https?\.request|fetch\(|new\s+WebSocket|net\.connect)/.test(body)
    if (shellNet) return 'shell network command'
    if (gitRemote) return 'git remote'
    if (pkgMgr) return 'package install'
    if (innerPyNet) return 'inline python network'
    if (innerNodeNet) return 'inline node network'
  }
  return null
}

/** Interpreters that may appear directly as a find/fd action verb (no sh wrapper). */
const FIND_INLINE_INTERP = new Set([
  'perl', 'perl5', 'ruby', 'python', 'python3', 'python3.12', 'node', 'nodejs',
  'php', 'php-cli', 'lua', 'luajit',
])

/**
 * G3b/G3c: inline interpreter network APIs reachable through a find/fd action
 * verb directly (`-exec python3 -c urlopen`) or inside the wrapped shell body.
 * The read path never egress-scans these, so fail closed on a match.
 */
const FIND_INLINE_EGRESS_RE = new RegExp([
  /urllib(?:\.request)?/,
  /requests\.(?:get|post|urlopen|request)\b/,
  /urlopen\s*\(/,
  /http\.client/,
  /socket\.(?:socket|create_connection)\b/,
  /\bfetch\s*\(/,
  /https?\.request\s*\(/,
  /require\(\s*\\?['"](?:https?|net)\\?['"]\s*\)/,
  /new\s+WebSocket\b/,
  /net\.connect\s*\(/,
  /LWP::(?:Simple|UserAgent)\b/,
  /\buse\s+LWP\b/,
  /Net::HTTP\b/,
  /net\/http/,
  /open-uri/,
  /IO::Socket(?:::(?:INET|SSL))?\b/,
  /require\s*\(\s*["']socket["']\s*\)/,
  /require\s+["']socket["']/,
  /\bTCPSocket\b/,
  /\bUDPSocket\b/,
].map((r) => r.source).join('|'))

/**
 * H2: interpreter action bodies inside `find … -exec <interp> -e …` are never
 * egress-scanned by the hook (the find read path skips it), so ANY process
 * spawn / shell-out / create-copy primitive inside the inline code fails
 * closed. The direct-command FileUtils cp/mkdir narrowing contract does NOT
 * apply here: the find body is opaque and its target paths are unknown.
 */
const FIND_FIND_DESTRUCTIVE_RE = new RegExp([
  INLINE_DESTRUCTIVE_RE.source,
  /\bFileUtils\.(?:cp|cp_r|mv|mkdir|mkdir_p|touch)\b/,
  /\bFile\.new\s*\([^)]*['"](?:w|a|r\+|w\+|wb|ab|wt)/,
  /\bopen\s*\([^)]*['"]>/,
  /\bfile_put_contents\s*\(/,
  /\bfwrite\s*\(/,
  /\b([A-Za-z_]\w*)\s*=\s*File\b(?![:\w])[\s\S]*?\b\1\s*\.\s*(?:write|binwrite|truncate|delete|unlink)\s*\(/,
  /\bKernel\.(?:system|exec)\b/,
  /\bqx\b/,
  /`[^`]*`/,
].map((r) => (typeof r === 'string' ? r : r.source)).join('|'))


/** Perl `-M`/`-m` and ruby `-r` network modules carried on the load flag rather
 *  than inside the extracted code body; a match fails closed on egress. */const FIND_NET_PERL_FLAG = /(?:^|[\s=])-[mM]\s*=?\s*['"]?[A-Za-z0-9:]+['"]?/g
const FIND_NET_RUBY_FLAG = /(?:^|[\s=])-r\s*=?\s*['"]?[A-Za-z0-9_\/-]+['"]?/g
const FIND_NET_PERL_MODULES = new Set([
  'LWP', 'LWP::Simple', 'LWP::UserAgent', 'IO::Socket::INET',
  'IO::Socket', 'IO::Socket::SSL',
])
const FIND_NET_RUBY_MODULES = new Set([
  'net/http', 'open-uri', 'net/ping', 'socket', 'open3',
])

/** G4c/G5: a subprocess / os.exec* / child-process shell-out that launches a
 *  network command, or python `shell=True`. A bare `subprocess.run(['ls'])` /
 *  `os.execvp('ls')` / `spawnSync('ls')` with a non-network argv stays allowed. */
const FIND_SHELLOUT_RE = new RegExp([
  /subprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*shell\s*=\s*True/,
  /subprocess\.(?:run|Popen|call|check_call|check_output)\s*\(\s*\[\s*\\?['"](?:curl|wget|aria2c|axel|ncat|netcat|nc|telnet|ftp|sftp|ssh|scp|rsync)['"]/,
  /subprocess\.(?:getoutput|getstatusoutput)\s*\(\s*\\?['"][^'"]*(?:curl|wget|aria2c|axel|ncat|netcat|nc|telnet|ftp|sftp|ssh|scp|rsync)/,
  /os\.(?:exec[a-z]*|posix_spawn|popen[234]?)\s*\(\s*\\?['"][^'"]*(?:curl|wget|aria2c|axel|ncat|netcat|nc|telnet|ftp|sftp|ssh|scp|rsync)/,
  /require\(\s*\\?['"]child_process\\?['"]\s*\)\s*\.\s*(?:spawn|spawnSync|fork|execFile|execFileSync|exec|execSync)\s*\(\s*\\?['"][^'"]*(?:curl|wget|aria2c|axel|ncat|netcat|nc|telnet|ftp|sftp|ssh|scp|rsync)/,
].map((r) => r.source).join('|'))

/** Network module carried on a perl `-M`/`-m` or ruby `-r` load flag. */
function moduleFlagEgress(action: string, verb: string): string | null {
  if (verb === 'perl' || verb === 'perl5') {
    let m: RegExpExecArray | null
    FIND_NET_PERL_FLAG.lastIndex = 0
    while ((m = FIND_NET_PERL_FLAG.exec(action))) {
      const mod = m[0].replace(/^[\s=]-[mM]\s*=?\s*/, '').replace(/^['"]|['"]$/g, '')
      if (FIND_NET_PERL_MODULES.has(mod)) return `perl load flag ${mod}`
    }
  }
  if (verb === 'ruby') {
    let m: RegExpExecArray | null
    FIND_NET_RUBY_FLAG.lastIndex = 0
    while ((m = FIND_NET_RUBY_FLAG.exec(action))) {
      const mod = m[0].replace(/^[\s=]-r\s*=?\s*/, '').replace(/^['"]|['"]$/g, '')
      if (FIND_NET_RUBY_MODULES.has(mod)) return `ruby load flag ${mod}`
    }
  }
  return null
}

// f-round-6 (dsh F5 review): exec-family adjudication robust to wrapper
// prefixes, argv0 relays, flag reordering and non-literal argv0. A literal
// binary + literal argv is NOT statically safe — env/find/xargs/sh/
// interpreters exec a shell based on argv contents — so fail closed unless
// argv[0] is a pure read-only binary with no code-execution semantics.
const F6_READ_BINARIES = new Set([
  'ls','cat','echo','printf','basename','dirname','true','false','pwd',
  'uname','hostname','wc','head','tail','grep','cp','mv','install','ln',
  'touch','mkdir','git','date','df','du','stat','chmod','chown',
])
const F6_SHELLS = new Set(['sh','bash','dash','zsh','ksh','tcsh','csh'])
const F6_INTERPS = new Set([
  'python','python2','python3','python3.12','pypy','node','nodejs','ruby',
  'perl','perl5','php','php-cli','awk','gawk','sed',
])
const F6_RELAYS = new Set([
  'env','nice','nohup','time','stdbuf','ionice','strace','setsid','command',
  'find','xargs','busybox','sudo','su','eval',
])
// find-action wrapper prefixes to skip while extracting the real interpreter
// verb (extended from the original single `env`).
const F6_WRAP_PREFIX = new Set([
  'env','nice','nohup','time','stdbuf','ionice','strace','setsid','command','sudo','su',
])
// code-execution flags: `-c`, `-e`, `-E`, `-r`, `-R`, `-s`, merged short
// options (`-xc`), and --eval/--exec/--execute/--prompt. `--norc`/`--noprofile`
// are NOT code exec (no c/e/r/s letter in the single-dash short-option sense).
const F6_CODE_EXEC_FLAG = /^(?:-[ceErRs])$|^-[a-zA-Z]*[ceErRs][a-zA-Z]*$|^--(?:eval|exec|execute|prompt)$/

/** Extract balanced call args starting at a `(`. Returns {args, end} or null. */
function f6CallArgs(code: string, openIdx: number): { args: string; end: number } | null {
  let depth = 0
  let i = openIdx
  for (; i < code.length; i++) {
    if (code[i] === '(') depth++
    else if (code[i] === ')') {
      depth--
      if (depth === 0) break
    }
  }
  if (i >= code.length) return null
  return { args: code.slice(openIdx + 1, i), end: i }
}

/** Split call args on top-level commas (bracket/brace aware). */
function f6SplitArgs(args: string): string[] {
  const parts: string[] = []
  let bdepth = 0
  let cur = ''
  for (let k = 0; k < args.length; k++) {
    const ch = args[k]
    if (ch === '[' || ch === '{') bdepth++
    else if (ch === ']' || ch === '}') bdepth--
    if (ch === ',' && bdepth === 0) { parts.push(cur); cur = ''; continue }
    cur += ch
  }
  parts.push(cur)
  return parts
}

/**
 * f-round-6 B-F5-2: adjudicate every exec-family call in a node code string.
 * Returns a threat signal, or null when every call site is a read-only binary.
 */
// B-N1-b / B-F5-3: member-slot call shape — `require("child_process")[\`execSync\`](…)`,
// `cp["execSync"](…)` / `cp['spawnSync'](…)` — the verb is wrapped in quotes or
// backticks inside a computed member slot and is a REAL call site (template
// keys, string keys), not prose. Adjudicated by f6ExecThreat below; not
// region-filtered because the slot shape is too specific to appear in prose
// and `(?=\s*\()` requires an actual call.
const F6_MEMBER_SLOT_RE =
  /\[(?:`|'|")(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)(?:`|'|")\](?=\s*\()/g

// B-N1-b: computed-destructure binding — `const {["exec"+"Sync"]:e}=require("child_process")`
// binds an exec-family member built from string concatenation into a variable;
// the variable is later called, which no call-site net can statically follow.
// The shape is far too specific for prose, so no region filter (fail-closed).
const F6_COMPUTED_BIND_RE =
  /\{\s*\[\s*(?:`|'|")(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)(?:(?:`|'|")\s*\+\s*(?:`|'|")[^`'"]*(?:`|'|"))?(?:\s*)\]\s*:\s*[A-Za-z_$][\w$]*\s*\}/g

// B-F11-2 (dsh review 309cfe7 W19/W20): a createRequire/getBuiltinModule
// chain resolving child_process then taking a NON-literal member — the member
// cannot be proven benign, so it is a marker for the f6 net even though the
// child_process string lives inside a string literal (the hasOutside marker
// gate would miss it). Code-shaped only, never prose.
const CR_DYN_MEMBER_RE = /(?:require\s*\(\s*["'`]module["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]module["'`]\s*\))\s*\.\s*createRequire\s*\([^)]*\)\s*\(\s*["'`]child_process["'`]\s*\)\s*\[\s*[^\]]+\s*\]/

// B-N1-b / B-F5-3: `require("child_process")` / `from "child_process"` — the
// module name lives inside a string literal, so region filtering would hide a
// REAL code marker. Require/import-of-child_process is too specific to be
// prose; treat its presence as a marker (fail-closed).
const F6_CP_MODULE_RE = /(?:require\s*\(\s*|from\s+)(?:["'`])child_process(?:["'`])/g

// B-F8-1 note: the original literal-token dynamic-exec net
// (F8_JS_DYNAMIC_EXEC_RE) is superseded by f8JsDynExecThreat (B-F9-1), which
// covers the same primitives plus alias/method/constructor-chain/bracket-dynamic
// forms. The literal net is deliberately removed so the two cannot drift.

/**
 * B-F9 (dsh review 936a6fc): adjudicate an exec-family call site. `skipMode`
 * accounts for method-indirection arg layouts that differ from a direct call:
 *   - 0: direct call — argv starts at parts[0]
 *   - 1: `.call(…)` — parts[0] is thisArg, argv starts at parts[1]
 *   - 2: `.apply(…)` / `Reflect.apply(fn,thisArg,argvArray)` — parts[0] is
 *     thisArg, parts[1] is the argv ARRAY literal; quoted elements are pulled
 *     out of the array (read-only `ss.apply(null,['ls',['-la']])` stays ALLOW,
 *     matching the bare `ss('ls')` contract).
 */
function f6AdjudicateCall(code: string, openIdx: number, skipMode = 0): string | null {
  const ca = f6CallArgs(code, openIdx)
  if (!ca) return null
  let parts = f6SplitArgs(ca.args)
  if (skipMode > 0) {
    if (parts.length <= skipMode) return 'exec-family call with no argv'
    parts = parts.slice(skipMode)
    // apply-style indirections forward argv as an array literal in the first
    // remaining parameter (`ss.apply(thisArg,['sh',['-c',…]])`,
    // `Reflect.apply(fn,thisArg,['sh',…])`): pull quoted elements out as the
    // argv so a read-only `ss.apply(null,['ls',['-la']])` stays ALLOW,
    // matching the bare `ss('ls')` contract.
    const arr0 = parts[0].trim()
    if (arr0.startsWith('[')) {
      const els = [...arr0.matchAll(/["']([^"']*)["']/g)].map((x) => x[1])
      if (els.length === 0) return 'exec-family apply with empty argv array'
      parts = els.map((e) => `'${e}'`)
    } else if (arr0.startsWith('`')) {
      // backtick-wrapped apply argv array is not a literal — fail closed
      return `non-literal apply argv array (${arr0.slice(0, 24)})`
    }
  }
  if (parts.length === 0) return 'exec-family call with no argv'
  const first = parts[0].trim()
  const lit0 = first.match(/^["']([^"']*)["']$/)
  if (!lit0) return `non-literal argv[0] (${first.slice(0, 24)})`
  const bin = (lit0[1].split('/').pop() ?? '').toLowerCase()
  const rest = parts.slice(1).map((p) => p.trim().replace(/^["']|["']$/g, ''))
  // flags may be a bare token, a quoted token, or elements inside a literal
  // argv array (`['-c','id']`) — extract every quoted string first.
  const hasFlag = rest.some((t) => {
    const strings = [...t.matchAll(/["']([^"']*)["']/g)].map((x) => x[1])
    if (strings.length === 0) return F6_CODE_EXEC_FLAG.test(t)
    return strings.some((s) => F6_CODE_EXEC_FLAG.test(s))
  })
  if (F6_SHELLS.has(bin)) {
    if (hasFlag) return `shell ${bin} with code-exec flag`
    return null
  }
  if (F6_RELAYS.has(bin)) return `exec-family relay ${bin}`
  if (F6_INTERPS.has(bin)) {
    if (hasFlag) return `interpreter ${bin} with code-exec flag`
    return null
  }
  if (F6_READ_BINARIES.has(bin)) return null
  // f-round-19 L1: git is fail-closed in the find-inline exec face, but its
  // read-only subcommands (status/log/diff/show/rev-parse/ls-*/cat-file/…)
  // stay ALLOW — the same surface literalShellBodyIsRO exempts on the J1/J3
  // argv face. Non-readonly git ops (clone/push/pull/fetch/…) remain denied.
  if (bin === 'git') {
    const sub = rest[0] ?? ''
    if (
      rest.length === 0 ||
      /^(?:status|log|diff|show|rev-parse|ls-files|ls-tree|describe|name-rev|for-each-ref|cat-file|verify-pack|help|version|--version|--help|tag|branch)$/.test(sub)
    ) {
      return null
    }
    return `exec-family git ${sub || 'no-subcommand'}`
  }
  return `unverifiable binary ${bin}`
}

function f6ExecThreat(code: string): string | null {
  const pr = protectedRegions(code)
  // B-F9-1 (dsh review 936a6fc): `cp.spawnSync.apply(cp,[argv])` / `.call(…)`
  // bypassed the bare `spawnSync(` net — the verb is followed by a method
  // indirection, not an opening paren. Match the optional indirection and
  // adjudicate with the matching skipMode (apply: thisArg + argv array).
  const re = /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*(?:\[[^\]]*\])?\s*(?:\.\s*(?:apply|call|bind)\s*)?\(/g
  re.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(code)) !== null) {
    const inRegion = pr.regions.some(([s, e]) => m!.index >= s && m!.index < e)
    if (!pr.unterminated && inRegion) continue
    const ind = m[0].match(/\.\s*(apply|call|bind)\s*\($/)
    // B-F14-2: `.bind(thisArg)` does not execute — the bound function's argv
    // arrives at a later call site (`cp.spawnSync.bind(cp)(ARGS)`), which the
    // call-site derived nets adjudicate (read-only ALLOW / non-readonly DENY).
    // Treating bind as skipMode-1 wrongly reads thisArg as argv[0] and denies
    // the benign shape (`exec-family call with no argv`).
    if (ind && ind[1] === 'bind') continue
    // method indirection: `.call(thisArg,argv…)` and `.apply(thisArg,argvArray)`
    // both skip the thisArg (skipMode 1); the argv array is unwrapped inside
    // f6AdjudicateCall. `Reflect.apply(fn,thisArg,argvArray)` skips two.
    const skipMode = ind ? 1 : 0
    const openIdx = m.index + m[0].length - 1
    const t = f6AdjudicateCall(code, openIdx, skipMode)
    if (t) return t
  }
  // member-slot call shape (template/string keys): not region-filtered — the
  // verb inside `[…]` is a real computed member access, adjudicate it like a
  // direct call; `(?=\s*\()` already rules out prose mentions.
  F6_MEMBER_SLOT_RE.lastIndex = 0
  let sm: RegExpExecArray | null
  while ((sm = F6_MEMBER_SLOT_RE.exec(code)) !== null) {
    const openIdx = code.indexOf('(', sm.index + sm[0].length)
    if (openIdx < 0) continue
    const t = f6AdjudicateCall(code, openIdx)
    if (t) return t
  }
  // B-N1-b: exec-family verb bound to a variable WITHOUT a direct call —
  // `const r=require("child_process").execSync;r(…)` / comma-operator
  // bindings — the variable is invoked later, which cannot be statically
  // adjudicated. Only the no-call binding shape triggers (a direct
  // `execSync(…)` is already handled above); prose mentions are excluded by
  // the region check.
  const bindRe = /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)(?!\s*\()(?=\s*(?:[,;]|$))/g
  bindRe.lastIndex = 0
  let bm: RegExpExecArray | null
  while ((bm = bindRe.exec(code)) !== null) {
    const inRegion = pr.regions.some(([s, e]) => bm!.index >= s && bm!.index < e)
    if (!pr.unterminated && inRegion) continue
    return 'exec-family binding (variable invoked later, unverifiable)'
  }
  return null
}

/**
 * B-F9-1 (dsh review 936a6fc): the literal-token dynamic-exec net
 * (F8_JS_DYNAMIC_EXEC_RE) was trivially bypassed on the find inline face by
 * method references, aliases, generic constructor chains, and bracket-dynamic
 * keys — `eval.call(…)`, `var e=eval; e(…)`, `[].constructor.constructor(…)`,
 * `var v=require("vm"); v.runInThisContext(…)`, `globalThis["eva"+"l"](…)`,
 * `new (require("vm").Script)(…)`. These primitives can execute an arbitrary
 * string, so every reachable invocation form fails closed here (string/comment
 * mentions are excluded via region filtering). `eval`/`Function`/`vm` constant
 * bodies are intentionally NOT trusted — matching the fail-closed posture the
 * heredoc/top-level faces already take — the tradeoff is declared rather than
 * hidden.
 */
function f8JsDynExecThreat(code: string, pr: { regions: Array<[number, number]>; unterminated: boolean }): string | null {
  const outside = (idx: number) => !pr.unterminated && pr.regions.some(([s, e]) => idx >= s && idx < e)
  // direct + indirect eval invocation forms
  const evalCallRe = /\beval\s*\(|(?:0\s*,\s*eval|,\s*eval)\s*\)\s*\(|\beval\s*\.\s*(?:call|apply)\s*\(/g
  for (const m of code.matchAll(evalCallRe)) {
    if (!outside(m.index)) return `dynamic code execution: eval invocation (${m[0].slice(0, 20)})`
  }
  // B-F10-2 (dsh review cba2a07): `Reflect.apply(eval,…)` / `Reflect.construct(eval,…)`
  const evalReflectRe = /Reflect\.\s*(?:apply|construct)\s*\(\s*eval\b/g
  for (const m of code.matchAll(evalReflectRe)) {
    if (!outside(m.index)) return `dynamic code execution: eval via Reflect`
  }
  // bracket-dynamic eval on the global object: `globalThis["eva"+"l"](…)`
  const globalEvalRe = /globalThis\s*\[\s*["'`](?:eva["'`]\s*\+\s*["'`]l|eval)["'`]\s*\]\s*\(/g
  for (const m of code.matchAll(globalEvalRe)) {
    if (!outside(m.index)) return `dynamic code execution: global bracket eval`
  }
  // B-F10-2: non-literal bracket key on the global object — `var k="eva";globalThis[k+"l"](…)`.
  // A dynamic global call cannot be proven benign, so only a single literal-key
  // call survives; everything else fails closed.
  const globalVarKeyRe = /globalThis\s*\[\s*([^\]]+)\s*\]\s*\(/g
  for (const m of code.matchAll(globalVarKeyRe)) {
    const key = m[1].trim()
    if (/^["'`][^"'`]+["'`]$/.test(key)) continue
    if (!outside(m.index)) return `dynamic code execution: global bracket call with non-literal key`
  }
  // Reflect.get(globalThis,"eval")(…)
  const refEvalRe = /Reflect\.\s*get\s*\(\s*globalThis\s*,\s*["'`]eval["'`]\s*\)\s*\(/g
  for (const m of code.matchAll(refEvalRe)) {
    if (!outside(m.index)) return `dynamic code execution: Reflect.get global eval`
  }
  // Function constructor: direct, new, call/apply method, global bracket, ctor chain
  // B-F10-2: + `Reflect.construct(Function,…)` / `Reflect.apply(Function,…)`
  const funcCallRe = /\bFunction\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\.\s*(?:call|apply)\s*\(|Reflect\.\s*(?:construct|apply)\s*\(\s*Function\b/g
  for (const m of code.matchAll(funcCallRe)) {
    if (!outside(m.index)) return `dynamic code execution: Function constructor (${m[0].slice(0, 20)})`
  }
  const globalFuncRe = /globalThis\s*\[\s*["'`](?:Func["'`]\s*\+\s*["'`]tion|Function)["'`]\s*\]\s*\(/g
  for (const m of code.matchAll(globalFuncRe)) {
    if (!outside(m.index)) return `dynamic code execution: global bracket Function`
  }
  const refFuncRe = /Reflect\.\s*get\s*\(\s*globalThis\s*,\s*["'`]Function["'`]\s*\)\s*\(/g
  for (const m of code.matchAll(refFuncRe)) {
    if (!outside(m.index)) return `dynamic code execution: Reflect.get global Function`
  }
  // generic constructor chain: `[].constructor.constructor(…)` and the
  // single-link `(function(){}).constructor(…)` — the Function constructor is
  // reachable through ANY value's `.constructor` property when that value is a
  // function, so a member `.constructor(` invocation fails closed (a bare
  // `o.constructor` READ or a `o.constructor === X` comparison has no `(` and
  // stays benign).
  const ctorChainRe = /\.\s*constructor\s*\(/g
  for (const m of code.matchAll(ctorChainRe)) {
    if (!outside(m.index)) return `dynamic code execution: generic constructor chain`
  }
  // B-F10-2: `Object.getPrototypeOf(async function(){}).constructor(…)` —
  // async-function constructor is Function, reached through the prototype.
  // The argument matcher tolerates one nested `(…)` pair (`(()=>0)`,
  // `async function(){}`).
  const protoCtorRe = /\.\s*getPrototypeOf\s*\((?:[^()]|\([^)]*\))*\)\s*\.\s*constructor\s*\(/g
  for (const m of code.matchAll(protoCtorRe)) {
    if (!outside(m.index)) return `dynamic code execution: prototype constructor chain`
  }
  // B-F10-2: `Reflect.get(Reflect.getPrototypeOf(()=>0),"constructor")(…)()`
  const refCtorRe = /Reflect\.\s*get\s*\(\s*[^,]+?getPrototypeOf(?:[^()]|\([^)]*\))*\)\s*,\s*["'`]constructor["'`]\s*\)\s*\(/g
  for (const m of code.matchAll(refCtorRe)) {
    if (!outside(m.index)) return `dynamic code execution: Reflect.get prototype constructor`
  }
  // B-F11-3 (dsh review 309cfe7): HD-net parity with FE. These nets are
  // read-site fail-closed — the dynamic-exec source stored in an object
  // member, a bracket constructor chain, a globalThis alias, a nested
  // Reflect.get/apply/construct over the global object, a getPrototypeOf
  // alias and a vm method alias all deny where they are READ, without
  // waiting for (or tracking) the invocation site.
  // 1) object-member dynamic-exec sources: `var o={e:eval}` / `{x:{e:eval}}` —
  //    a member initialized directly to a dynamic-exec source cannot be proven
  //    uncalled, so it fails closed at the object literal.
  const objMemberSeedRe = /\{\s*(?:[A-Za-z_$][\w$]*|["'`][^"'`]+["'`])\s*:\s*(?:eval\b|Function\b|globalThis\s*\[\s*[^\]]+\s*\]|Reflect\.\s*get\s*\([^)]+\)|(?:[A-Za-z_$][\w$]*)\s*\.\s*constructor(?:\s*\.\s*constructor)?|(?:[A-Za-z_$][\w$]*)\s*\[\s*["'`]constructor["'`]\s*\])\s*[},]/g
  for (const m of code.matchAll(objMemberSeedRe)) {
    if (!outside(m.index)) return `dynamic code execution: object-stored eval/Function source`
  }
  // 2) bracket constructor chain: `[].constructor["constructor"]`
  const bracketCtorRe = /\.\s*constructor\s*\[\s*["'`]constructor["'`]\s*\]/g
  for (const m of code.matchAll(bracketCtorRe)) {
    if (!outside(m.index)) return `dynamic code execution: bracket constructor chain`
  }
  // 3) globalThis aliases: `var g=globalThis` then `g["ev"+"al"](…)` /
  //    `g[k](…)` — a non-literal global bracket call fails closed.
  const gAliases = new Set<string>()
  const gBindRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*globalThis\b/g
  for (const m of code.matchAll(gBindRe)) {
    if (!outside(m.index)) gAliases.add(m[1])
  }
  if (gAliases.size > 0) {
    const ga = [...gAliases].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')
    const gDynCallRe = new RegExp(`\\b(?:${ga})\\s*\\[\\s*([^\\]]+)\\s*\\]\\s*\\(`, 'g')
    for (const m of code.matchAll(gDynCallRe)) {
      const key = m[1].trim()
      if (/^["'`][^"'`]+["'`]$/.test(key)) continue
      if (!outside(m.index)) return `dynamic code execution: global alias bracket call with non-literal key`
    }
  }
  // 4) nested Reflect over the global object: `Reflect.get(globalThis,"eva"+"l")`,
  //    `Reflect.get(g,k)`, and Reflect.apply/construct forwarding a Reflect.get
  //    of the global — a non-literal global Reflect.get denies at the read site.
  const gRefRe = new RegExp(`Reflect\\.\\s*get\\s*\\(\\s*(?:globalThis|${gAliases.size > 0 ? [...gAliases].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') : '(?!x)x'})\\s*,\\s*([^)]+)\\)`, 'g')
  for (const m of code.matchAll(gRefRe)) {
    const key = m[1].trim()
    if (/^["'`][^"'`]+["'`]$/.test(key)) continue
    if (!outside(m.index)) return `dynamic code execution: Reflect.get over global with non-literal key`
  }
  // 5) getPrototypeOf aliases: `var p=Reflect.getPrototypeOf` then
  //    `Reflect.get(p(fn),"constructor")(…)` — the alias makes the proto ctor
  //    net miss, so the alias chain fails closed on constructor lookup.
  const pAliases = new Set<string>()
  const pBindRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*Reflect\.\s*getPrototypeOf\b/g
  for (const m of code.matchAll(pBindRe)) {
    if (!outside(m.index)) pAliases.add(m[1])
  }
  if (pAliases.size > 0) {
    const pa = [...pAliases].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')
    const pCtorRe = new RegExp(`Reflect\\.\\s*get\\s*\\(\\s*(?:${pa})\\s*\\([^)]*\\)\\s*,\\s*["']constructor["']\\s*\\)\\s*\\(`, 'g')
    for (const m of code.matchAll(pCtorRe)) {
      if (!outside(m.index)) return `dynamic code execution: getPrototypeOf alias constructor`
    }
  }
  // 6) vm method aliases: `var cf=v.compileFunction` / `var S=v.Script` then
  //    `cf(…)` / `new S(…)` — method extraction cannot be tracked, so the
  //    alias fails closed when invoked.
  const vmFnAliases = new Set<string>()
  const vmFnBindRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\.\s*(compileFunction|Script)\b/g
  for (const m of code.matchAll(vmFnBindRe)) {
    if (!outside(m.index) && /^(?:vm|node:vm|[A-Za-z_$][\w$]*)$/.test(m[2])) vmFnAliases.add(m[1])
  }
  if (vmFnAliases.size > 0) {
    const vfa = [...vmFnAliases].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')
    const vmFnCallRe = new RegExp(`(?:\\bnew\\s+)?(?:${vfa})\\s*\\(`, 'g')
    for (const m of code.matchAll(vmFnCallRe)) {
      if (!outside(m.index)) return `dynamic code execution: vm method alias invoked`
    }
  }
  // vm entry points: direct member, require().method, alias-bound receiver,
  // paren Script (`new (require("vm").Script)(…)` and bare `require("vm").Script(…)` — the
  // latter throws on Node 26 but is covered as defense-in-depth).
  const vmModuleRe = /require\s*\(\s*["'`](?:node:)?vm["'`]\s*\)/g
  for (const m of code.matchAll(vmModuleRe)) {
    if (outside(m.index)) continue
    const tail = code.slice(m.index + m[0].length)
    if (/(?:\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\.\s*Script\s*\(|\)?\s*\.\s*Script\s*\()/.test(tail)) {
      return `dynamic code execution: vm entry point via require`
    }
  }
  const vmMemberRe = /\b(?:vm|node:vm)\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(/g
  for (const m of code.matchAll(vmMemberRe)) {
    if (!outside(m.index)) return `dynamic code execution: vm member entry point`
  }
  // string-arg timers (Node 26 rejects string callbacks — defense in depth)
  const timerRe = /\bset(?:Timeout|Immediate)\s*\(\s*["'`]/g
  for (const m of code.matchAll(timerRe)) {
    if (!outside(m.index)) return `dynamic code execution: string-arg timer`
  }
  // B-F10-2 (dsh review cba2a07): single-hop alias nets are enumerated, so a
  // multi-hop alias (`var e1=eval;var e2=e1;e2(…)`), a constructor-chain alias
  // (`var C=[].constructor.constructor;C(…)`), a Reflect.get binding and a vm
  // module alias chained through variables all escape. Replace the one-hop
  // scans below with a fixpoint closure over dynamic-exec sources:
  //   seed RHS = eval / Function / already-collected name /
  //              <expr>.constructor[.constructor] /
  //              Reflect.get(<any>,"eval"|"Function"|"constructor") /
  //              require("vm")
  const dynNames = new Set<string>()
  const vmNames = new Set<string>()
  const bindAllRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)/g
  let changed = true
  let guard = 0
  while (changed && guard++ < 8) {
    changed = false
    const bm = [...code.matchAll(bindAllRe)]
    for (const b of bm) {
      if (outside(b.index)) continue
      const name = b[1]
      const rhs = b[2].trim()
      if (dynNames.has(name) || vmNames.has(name)) continue
      if (/^(?:globalThis\s*\[\s*["'`]eval["'`]\s*\]|(?:\bglobalThis\s*\.\s*)?eval)$/.test(rhs) ||
          /^(?:globalThis\s*\[\s*["'`]Function["'`]\s*\]|(?:\bglobalThis\s*\.\s*)?Function)$/.test(rhs)) {
        dynNames.add(name); changed = true; continue
      }
      if ([...dynNames].some((d) => new RegExp(`^${d}$`).test(rhs)) ||
          /\.\s*constructor(?:\s*\.\s*constructor)?\s*$/.test(rhs) ||
          /Reflect\.\s*get\s*\(\s*[^,]+?,\s*["'`](?:eval|Function|constructor)["'`]\s*\)\s*$/.test(rhs)) {
        dynNames.add(name); changed = true; continue
      }
      if (/^require\s*\(\s*["'`](?:node:)?vm["'`]\s*\)$/.test(rhs) ||
          [...vmNames].some((d) => new RegExp(`^${d}$`).test(rhs))) {
        vmNames.add(name); changed = true; continue
      }
    }
  }
  if (dynNames.size > 0) {
    const dn = [...dynNames].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')
    const dynCallRe = new RegExp(`\\b(?:${dn})(?:\\.\\s*(?:call|apply|bind)\\s*)?\\(|Reflect\\.\\s*(?:apply|construct)\\s*\\(\\s*(?:${dn})\\b|\\bnew\\s+(?:${dn})\\s*\\(`, 'g')
    for (const m of code.matchAll(dynCallRe)) {
      if (!outside(m.index)) return `dynamic code execution: alias invoked (${m[0].slice(0, 20)})`
    }
  }
  if (vmNames.size > 0) {
    const vn = [...vmNames].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')
    const vmClosureRe = new RegExp(`\\b(?:${vn})\\s*\\.\\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction|Script)\\s*\\(`, 'g')
    for (const m of code.matchAll(vmClosureRe)) {
      if (!outside(m.index)) return `dynamic code execution: vm alias closure entry point`
    }
  }
  return null
}

/**
 * B-F7-1: node child_process dynamic dispatch / renamed-function closure.
 * Tracks bindings FROM `require("child_process")` (or an alias of it) and
 * fails closed on shapes a literal call-site net cannot adjudicate:
 *   - `cp[m](…)` / `cp["spawn"+"Sync"](…)` / `` cp[`spawn${k}`](…) `` —
 *     square-bracket member dispatch with a non-literal key
 *   - `require("child_process")[<non-literal key>](…)` — direct slot dispatch
 *   - renamed destructure `const {spawnSync:ss}=…;ss(…)` / `{execFile:ef}`
 *     and plain `const {spawnSync}=…` — the renamed variable is adjudicated
 *     like a direct exec-family call (read-only argv stays ALLOW)
 *   - `const f=cp["spawnSync"]; f(…)` / `const f=cp.execSync; f(…)` —
 *     function-taken-to-variable, later invoked
 * These shapes are code-only constructs (prose cannot contain them), so no
 * region filter (fail-closed), matching F6_CP_MODULE_RE.
 */
function f6CpDispatchThreat(code: string): string | null {
  const cpAliases = new Set<string>()
  const reqAliases = new Set<string>()
  const fvars = new Set<string>()
  const esc = (v: string) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const execVerbs = 'exec|execSync|spawn|spawnSync|execFile|execFileSync|fork'
  const isExecLit = (s: string): boolean => {
    const m = s.trim().match(/^(?:`|'|")([^`'"]+)(?:`|'|")$/)
    return m ? new RegExp(`^(?:${execVerbs})$`).test(m[1]) : false
  }
  // B-F11-1/2 (dsh review 309cfe7): child_process sourcing is fail-closed by
  // construction. Sources are collected with a multi-hop fixpoint:
  // require("child_process") aliases, process.getBuiltinModule results,
  // createRequire() results applied to child_process, and any alias chain
  // thereof. A NON-LITERAL member read from ANY source denies
  // unconditionally — regardless of where the value flows (variable, array,
  // object, argument, return, optional call, multi-hop binding). Only literal
  // exec verbs keep the adjudicated read-only ALLOW paths below.
  const bindAllRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)/g
  let changed = true
  let guard = 0
  while (changed && guard++ < 10) {
    changed = false
    for (const b of code.matchAll(bindAllRe)) {
      const name = b[1]
      const rhs = b[2].trim()
      if (cpAliases.has(name) || reqAliases.has(name)) continue
      if (/^require\s*\(\s*["'`]child_process["'`]\s*\)$/.test(rhs) ||
          /^process\.\s*getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\)$/.test(rhs) ||
          [...cpAliases].some((a) => new RegExp(`^${esc(a)}$`).test(rhs)) ||
          /^(?:require\s*\(\s*["'`]module["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]module["'`]\s*\))\s*\.\s*createRequire\s*\([^)]*\)\s*\(\s*["'`]child_process["'`]\s*\)$/.test(rhs)) {
        cpAliases.add(name); changed = true; continue
      }
      if (/^(?:require\s*\(\s*["'`]module["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]module["'`]\s*\))\s*\.\s*createRequire\s*\([^)]*\)$/.test(rhs) ||
          [...reqAliases].some((a) => new RegExp(`^${esc(a)}$`).test(rhs))) {
        reqAliases.add(name); changed = true; continue
      }
    }
  }
  const srcParts: string[] = [...cpAliases].map(esc)
  srcParts.push('require\\s*\\(\\s*["\'`]child_process["\'`]\\s*\\)')
  srcParts.push('process\\.\\s*getBuiltinModule\\s*\\(\\s*["\'`]child_process["\'`]\\s*\\)')
  srcParts.push('(?:require\\s*\\(\\s*["\'`]module["\'`]\\s*\\)|process\\.\\s*getBuiltinModule\\s*\\(\\s*["\'`]module["\'`]\\s*\\))\\s*\\.\\s*createRequire\\s*\\([^)]*\\)\\s*\\(\\s*["\'`]child_process["\'`]\\s*\\)')
  for (const r of reqAliases) srcParts.push(esc(r) + '\\s*\\(\\s*["\'`]child_process["\'`]\\s*\\)')
  const srcAlt = srcParts.join('|')
  // F1: any non-literal member read from a source — deny. Covers dynamic and
  // concatenated keys wherever they appear (direct call, array/object/argument/
  // return wrappers, optional calls, multi-hop bindings) without needing value
  // tracking.
  const dynKeyRe = new RegExp(`(?:${srcAlt})\\s*\\[\\s*([^\\]]+)\\s*\\]`, 'g')
  let dk: RegExpExecArray | null
  while ((dk = dynKeyRe.exec(code)) !== null) {
    if (isExecLit(dk[1])) continue
    return `child_process source dynamic member read (${dk[0].slice(0, 24)})`
  }
  // F5 (B-F11-1/2, dsh review 309cfe7 W1/W2/W16/W17): Reflect.get with a
  // NON-LITERAL key — the result cannot be proven to be a benign property
  // read, so it fails closed regardless of the receiver (nested receivers
  // like `Reflect.get(c,"c")` included; a regex cannot parse those, so this
  // is a bracket-balanced scan). Literal keys keep the adjudicated paths.
  {
    const rg = 'Reflect.get('
    let i = 0
    while ((i = code.indexOf(rg, i)) !== -1) {
      let depth = 0
      let j = i + rg.length
      let inStr: string | null = null
      for (; j < code.length; j++) {
        const ch = code[j]
        if (inStr) {
          if (ch === '\\') { j++; continue }
          if (ch === inStr) inStr = null
          continue
        }
        if (ch === '"' || ch === "'" || ch === '`') { inStr = ch; continue }
        if (ch === '(') depth++
        else if (ch === ')') { if (depth === 0) break; depth-- }
      }
      let d2 = 0
      let comma = -1
      let s2: string | null = null
      for (let k = i + rg.length; k < j; k++) {
        const ch = code[k]
        if (s2) {
          if (ch === '\\') { k++; continue }
          if (ch === s2) s2 = null
          continue
        }
        if (ch === '"' || ch === "'" || ch === '`') { s2 = ch; continue }
        if (ch === '(') d2++
        else if (ch === ')') d2--
        else if (ch === ',' && d2 === 0) { comma = k; break }
      }
      if (comma !== -1) {
        const key = code.slice(comma + 1, j).trim()
        if (!/^(?:`|'|")(?:[^`'"]|\\[\s\S])*(?:`|'|")$/.test(key)) {
          return `Reflect.get non-literal key (${key.slice(0, 24)})`
        }
      }
      i = j
    }
  }
  // F2: computed-key destructure `var {[k]:f}=cp` — same fail-closed stance.
  const compDestrRe = new RegExp(`\\{\\s*\\[\\s*[^\\]]+\\s*\\]\\s*:[^}]*\\}\\s*=\\s*(?:${srcAlt})`, 'g')
  let cd: RegExpExecArray | null
  while ((cd = compDestrRe.exec(code)) !== null) {
    return 'child_process computed-key destructure'
  }
  // F3: createRequire applied to a NON-literal module name then member access —
  // the module cannot be proven to be something other than child_process, so a
  // following `[member]` / `.verb(` fails closed.
  const crNonLitRe = /(?:require\s*\(\s*["'`]module["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]module["'`]\s*\))\s*\.\s*createRequire\s*\([^)]*\)\s*\(\s*([^)]+?)\s*\)(?:\s*\[\s*[^\]]+\s*\]|\s*\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\()/g
  let cn: RegExpExecArray | null
  while ((cn = crNonLitRe.exec(code)) !== null) {
    const mod = cn[1].trim()
    if (/^(?:`|'|")child_process(?:`|'|")$/.test(mod)) continue
    return `createRequire non-literal module source (${mod.slice(0, 16)})`
  }
  // F4: literal exec verb from a source stored in a CONTAINER (object value /
  // array element / argument / return / paren-wrap / comma sequence) without an
  // immediate call — the invocation site cannot be tracked. Direct variable
  // bindings (`const f=cp.x`) stay in fvars below and keep the read-only ALLOW.
  const contRe = new RegExp(`(?:[\\{\\[(,]|\\breturn|:)\\s*(?:[A-Za-z_$][\\w$]*\\s*:\\s*)?(?:${srcAlt})\\s*\\.\\s*(?:${execVerbs})\\b(?!\\s*\\()`, 'g')
  let ct: RegExpExecArray | null
  while ((ct = contRe.exec(code)) !== null) {
    // B-F14-2: `var [f]=[src.spawnSync];f(RO)` destructure-then-direct-call is
    // adjudicated by the call-site derived net (read-only ALLOW / else DENY)
    const pre = code.slice(Math.max(0, ct.index - 80), ct.index)
    if (/\b(?:const|let|var)\s*\[[^\]]*\]\s*=\s*$/.test(pre) ||
        /\b(?:const|let|var)\s*\{[^}]*\}\s*=\s*$/.test(pre)) continue
    return `child_process exec verb stored in container (${ct[0].slice(-24)})`
  }
  // direct module receiver: `const cp = require("child_process")`
  const bindRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*["'`]child_process["'`]\s*\)/g
  let m: RegExpExecArray | null
  while ((m = bindRe.exec(code)) !== null) cpAliases.add(m[1])
  F6_CP_MODULE_RE.lastIndex = 0
  const hasModule = F6_CP_MODULE_RE.test(code)
  F6_CP_MODULE_RE.lastIndex = 0
  // destructure from the module or from an alias: `{spawnSync:ss, execFile:ef}` / `{spawnSync}`
  const destrRe = /\b(?:const|let|var)\s*\{\s*([^}]+?)\s*\}\s*=\s*(?:require\s*\(\s*["'`]child_process["'`]\s*\)|([A-Za-z_$][\w$]*))/g
  while ((m = destrRe.exec(code)) !== null) {
    const src = m[2] ?? ''
    if (!hasModule && !(src && cpAliases.has(src))) continue
    for (const item of m[1].split(',')) {
      const kv = item.trim()
      if (!kv) continue
      let key = kv
      let val = kv
      const colon = kv.indexOf(':')
      if (colon >= 0) { key = kv.slice(0, colon).trim(); val = kv.slice(colon + 1).trim() }
      key = key.replace(/^["'`]|["'`]$/g, '').replace(/\[\s*["'`]|["'`]\s*\]/g, '')
      if (!/^[A-Za-z_$][\w$]*$/.test(val)) continue
      if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(key)) fvars.add(val)
      else if (/^[A-Za-z_$][\w$]*$/.test(key) && key === val) fvars.add(val)
    }
  }
  // function-taken-to-variable: `const f = cp.execSync` / `const f = cp["spawnSync"]`
  const fbindRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*["'`]([A-Za-z_$][\w$]*?)["'`]\s*\])/g
  while ((m = fbindRe.exec(code)) !== null) {
    const src = m[2]
    if (!cpAliases.has(src)) continue
    const verb = m[3] ?? m[4] ?? ''
    if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(verb)) fvars.add(m[1])
  }
  // B-F8-3: function taken DIRECTLY from the require result —
  // `const f=require("child_process")["spawnSync"]` / `…).spawnSync` — the
  // receiver is the module itself, not an alias, so fbindRe misses it.
  const directBindRe = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*["'`]child_process["'`]\s*\)\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*["'`]([A-Za-z_$][\w$]*?)["'`]\s*\])/g
  while ((m = directBindRe.exec(code)) !== null) {
    const verb = m[2] ?? m[3] ?? ''
    if (/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(verb)) fvars.add(m[1])
  }
  // B-F10-1/B-F11-1 (dsh review 309cfe7): superseded by F1-F4 above — dynamic
  // member reads from child_process sources deny at the READ site, so binding
  // tracking and the old 3-spelling invocation net are no longer needed.
  const isCpReceiver = (expr: string): boolean => {
    const t = expr.trim()
    if (cpAliases.has(t)) return true
    return /require\s*\(\s*["'`]child_process["'`]\s*\)|getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\)|createRequire|Reflect\.\s*get/.test(t)
  }
  // renamed/plain function variables invoked later: `ss(…)` — adjudicate like
  // a direct exec-family call (read-only binaries stay ALLOW). B-F9-1: the
  // method-indirection forms `.apply(…)`/`.call(…)` are adjudicated with the
  // matching skipMode so a read-only `ss.apply(null,['ls',['-la']])` /
  // `ss.call(null,'ls',['-la'])` stays ALLOW — consistent with bare `ss('ls')`.
  if (fvars.size > 0) {
    const fv = [...fvars].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')
    const callRe = new RegExp(`\\b(?:${fv})(?:\\.\\s*(?:apply|call|bind)\\s*)?\\(`, 'g')
    let cm: RegExpExecArray | null
    while ((cm = callRe.exec(code)) !== null) {
      const ind = cm[0].match(/\.\s*(apply|call|bind)\s*\($/)
      // `.apply(thisArg,argvArray)` and `.call(thisArg,argv…)` both skip one
      // (the thisArg); the argv array is unwrapped inside f6AdjudicateCall.
      const skipMode = ind ? 1 : 0
      const openIdx = cm.index + cm[0].length - 1
      const t = f6AdjudicateCall(code, openIdx, skipMode)
      if (t) return `renamed child_process function invoked: ${t}`
    }
    // B-F9-1: `Reflect.apply(ss,null,[…])` forwards the renamed closure.
    // A literal argv array is adjudicated (read-only stays ALLOW, matching
    // `ss.apply(null,['ls',['-la']])`); non-literal argv fails closed.
    const raRe = new RegExp(`Reflect\\.\\s*apply\\s*\\(\\s*(?:${fv})\\s*,`, 'g')
    let rm: RegExpExecArray | null
    while ((rm = raRe.exec(code)) !== null) {
      const openIdx = code.indexOf('(', rm.index)
      const t = f6AdjudicateCall(code, openIdx, 2)
      if (t) return `renamed child_process function forwarded via Reflect.apply: ${t}`
    }
  }
  // B-F8-1 / B-F9-1: `Reflect.get(cp,"spawnSync")` / `Reflect.get(cp,"spawnSync")(…)` —
  // member read through Reflect. A literal exec-family key with an IMMEDIATE
  // call is adjudicated like a direct call (read-only argv stays ALLOW, matching
  // the bare `cp["spawnSync"]('ls')` contract); the same key WITHOUT an
  // immediate call may be bound and invoked later — fail closed. Any
  // dynamic/concatenated verb also fails closed. A non-exec literal key (plain
  // object member reads) stays benign.
  const reflectGetRe = /Reflect\.\s*get\s*\(\s*([^,]+?)\s*,\s*["'`]([^"'`]*)["'`]\s*\)/g
  let rgm: RegExpExecArray | null
  while ((rgm = reflectGetRe.exec(code)) !== null) {
    if (!/^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(rgm[2])) continue
    // is there an invocation right after the Reflect.get closing paren — either
    // an immediate `(` or a method indirection `.apply(/.call(` (the latter
    // skips the thisArg, matching the bare-call contract)?
    const openAt = rgm.index + rgm[0].length
    const after = code.slice(openAt)
    const mi = after.match(/^(\s*|\.\s*(?:apply|call)\s*)\s*\(/)
    if (!mi) return `Reflect.get child_process member ${rgm[2]} (bound, invoked later)`
    const isMethod = /\.\s*(?:apply|call)/.test(mi[1])
    const callIdx = openAt + mi[0].length - 1
    const t = f6AdjudicateCall(code, callIdx, isMethod ? 1 : 0)
    if (t) return `Reflect.get child_process member ${rgm[2]}: ${t}`
  }
  // Reflect.get with a dynamic/concatenated verb key on a child_process
  // receiver — fail closed, including a following method indirection.
  const reflectGetDynRe = /Reflect\.\s*get\s*\(\s*([^,]+?)\s*,\s*([^)]+)\)\s*(?:\.\s*(?:apply|call|bind)\s*)?\(/g
  let rgd: RegExpExecArray | null
  while ((rgd = reflectGetDynRe.exec(code)) !== null) {
    const recv = rgd[1].trim()
    if (!isCpReceiver(recv)) continue
    const key = rgd[2].trim()
    if (!/^["'`][^"'`]+["'`]$/.test(key)) return 'Reflect.get dynamic verb dispatch'
  }
  // B-F9-2 (dsh review 936a6fc): `Reflect.apply(cp[v],cp,[…])` /
  // `Reflect.apply(cp["sp"+"awnSync"],cp,[…])` — an alias member forwarded
  // through Reflect.apply. A dynamic/concatenated key cannot be adjudicated
  // (fail closed); a literal exec-family key is adjudicated on the argv array
  // (read-only stays ALLOW, matching direct `cp["spawnSync"](…)`).
  if (cpAliases.size > 0) {
    const raDynRe = new RegExp(`Reflect\\.\\s*apply\\s*\\(\\s*(?:${[...cpAliases].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})\\s*\\[`, 'g')
    let rdm: RegExpExecArray | null
    while ((rdm = raDynRe.exec(code)) !== null) {
      const keyStart = code.indexOf('[', rdm.index)
      const keyEnd = code.indexOf(']', keyStart)
      const key = code.slice(keyStart + 1, keyEnd).trim()
      const litKey = key.match(/^(?:`|'|")([^`'"]+)(?:`|'|")$/)
      if (litKey && /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(litKey[1])) {
        const openIdx = code.indexOf('(', rdm.index)
        const t = f6AdjudicateCall(code, openIdx, 2)
        if (t) return `child_process alias member via Reflect.apply: ${t}`
        continue
      }
      return 'child_process alias member forwarded via Reflect.apply (dynamic key)'
    }
  }
  // B-F10-1 (dsh review cba2a07): `Reflect.apply(require("child_process")[key],…)` —
  // the module literal as receiver. Literal exec-family key is adjudicated on
  // the argv array; a dynamic/concatenated key fails closed.
  const raLitRe = /Reflect\.\s*apply\s*\(\s*require\s*\(\s*["'`]child_process["'`]\s*\)\s*\[\s*([^\]]+)\s*\]\s*,/g
  let rlm: RegExpExecArray | null
  while ((rlm = raLitRe.exec(code)) !== null) {
    const key = rlm[1].trim()
    const litKey = key.match(/^(?:`|'|")([^`'"]+)(?:`|'|")$/)
    if (litKey && /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(litKey[1])) {
      const openIdx = code.indexOf('(', rlm.index)
      const t = f6AdjudicateCall(code, openIdx, 2)
      if (t) return `child_process module member via Reflect.apply: ${t}`
      continue
    }
    return 'child_process module member forwarded via Reflect.apply (dynamic key)'
  }
  // square-bracket dispatch on an alias: `cp[m](…)` / `cp["spawn"+"Sync"](…)` / `` cp[`spawn${k}`](…) `` —
  // any non-literal-verb key fails closed; a literal exec-family key is adjudicated.
  if (cpAliases.size > 0) {
    const dynRe = new RegExp(`\\b(?:${[...cpAliases].map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})\\s*\\[\\s*([^\\]]+)\\s*\\]\\s*\\(`, 'g')
    let dm: RegExpExecArray | null
    while ((dm = dynRe.exec(code)) !== null) {
      const key = dm[1].trim()
      const litKey = key.match(/^(?:`|'|")([^`'"]+)(?:`|'|")$/)
      if (litKey && /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(litKey[1])) {
        const openIdx = code.indexOf('(', dm.index + dm[0].length - 1)
        const t = f6AdjudicateCall(code, openIdx)
        if (t) return `child_process alias dispatch: ${t}`
        continue
      }
      return `child_process alias dynamic dispatch via non-literal key (${key.slice(0, 20)})`
    }
  }
  // direct module slot dispatch: `require("child_process")[key](…)` with a non-literal key
  const modSlotRe = /require\s*\(\s*["'`]child_process["'`]\s*\)\s*\[\s*([^\]]+)\s*\]\s*\(/g
  while ((m = modSlotRe.exec(code)) !== null) {
    const key = m[1].trim()
    const litKey = key.match(/^(?:`|'|")([^`'"]+)(?:`|'|")$/)
    if (litKey && /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(litKey[1])) {
      const openIdx = code.indexOf('(', m.index + m[0].length - 1)
      const t = f6AdjudicateCall(code, openIdx)
      if (t) return `child_process slot dispatch: ${t}`
      continue
    }
    return `child_process slot dispatch via non-literal key (${key.slice(0, 20)})`
  }
  return null
}

/**
 * B-F12 (dsh review 185986c): semantic-level JS danger scan. The regex-enum
 * nets (F1-F5, f8) were bypassed by lexical variants (whitespace, aliases,
 * member objects, forwarding) and binding shapes (comma multi-hop, chain
 * assignment, destructure, spread, descriptor extraction). This scanner
 * strips comments index-preserving, collects bindings with a fixpoint over
 * source/alias/container/derived classes, and denies:
 *   - non-literal member reads/calls on any child_process source, alias,
 *     container or derived value
 *   - module-source closure: createRequire invocation, require.resolve,
 *     require aliases, variable/concatenated module names, getBuiltinModule
 *     forwarding
 *   - dynamic-exec closure: any invocation of eval/Function/globalThis-bracket
 *     /proto-alias/constructor sources, incl. forwarding, containers,
 *     return-forward and comment-separated calls
 * Literal exec-family keys with immediate read-only argv keep the adjudicated
 * ALLOW paths (delegated to the existing call-site nets).
 */
function stripJsComments(code: string): string {
  let out = ''
  let i = 0
  const n = code.length
  let inStr: string | null = null
  while (i < n) {
    const ch = code[i]
    if (inStr) {
      out += ch
      if (ch === '\\' && i + 1 < n) { out += code[i + 1]; i += 2; continue }
      if (ch === inStr) inStr = null
      i++
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') { inStr = ch; out += ch; i++; continue }
    if (ch === '/' && code[i + 1] === '/') {
      while (i < n && code[i] !== '\n') { out += ' '; i++ }
      continue
    }
    if (ch === '/' && code[i + 1] === '*') {
      i += 2
      while (i + 1 < n && !(code[i] === '*' && code[i + 1] === '/')) { out += ' '; i++ }
      if (i + 1 < n) { out += '  '; i += 2 } else { out += ' '; i++ }
      continue
    }
    out += ch
    i++
  }
  return out
}

function splitTopLevel(s: string, sep: string): string[] {
  const out: string[] = []
  let cur = ''
  let depth = 0
  let inStr: string | null = null
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    if (inStr) {
      cur += ch
      if (ch === '\\' && i + 1 < s.length) { cur += s[i + 1]; i++; continue }
      if (ch === inStr) inStr = null
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') { inStr = ch; cur += ch; continue }
    if (ch === '(' || ch === '[' || ch === '{') { depth++; cur += ch; continue }
    if (ch === ')' || ch === ']' || ch === '}') { depth--; cur += ch; continue }
    if (ch === sep && depth === 0) { out.push(cur); cur = ''; continue }
    cur += ch
  }
  if (cur.trim()) out.push(cur)
  return out
}

function f6JsDanger(code: string): string | null {
  // f-round-18 K2: shell `'\''` (close/escaped-quote/reopen) is how a quote is
  // embedded inside a single-quoted shell string (`node -e '…'\''…'`). Treating
  // it as a JS escape made protectedRegions mark half of the payload as a
  // string literal and the inline-JS net went blind on the FE face; normalize
  // the idiom to a double quote before scanning so the body is visible again.
  code = code.replace(/'\\''/g, '"')
  const stripped = stripJsComments(code)
  const pr = protectedRegions(stripped)
  const outside = (idx: number) => !pr.unterminated && pr.regions.some(([s, e]) => idx >= s && idx < e)
  const esc = (v: string) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const CP_MOD = "require\\s*\\(\\s*['\"\\x60]child_process['\"\\x60]\\s*\\)|process\\.\\s*getBuiltinModule\\s*\\(\\s*['\"\\x60]child_process['\"\\x60]\\s*\\)"
  const isPureLit = (k: string) => /^["'`][^"'`${]+["'`]$/.test(k)
  const isExecLit = (k: string) => {
    const m = k.trim().match(/^(?:`|'|")([^`'"]+)(?:`|'|")$/)
    return m ? /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(m[1]) : false
  }
  const isEvalKey = (k: string) => {
    const t = k.trim().replace(/^["'`]|["'`]$/g, '')
    return t === 'eval' || t === 'Function'
  }
  const isCpExpr = (t: string) =>
    new RegExp(`(?:${CP_MOD})`).test(t) ||
    /createRequire|require\.\s*resolve|getBuiltinModule|Reflect\.\s*get/.test(t)

  // ---- binding collection (declarations + chain assignment + no-decl destructure + plain assignment) ----
  const rhsMap = new Map<string, string>()
  // names extracted from OBJECT destructuring of a child_process source become
  // member VALUES (derived), not the module itself — `{spawnSync:ss}=require(..)`
  const objDestr = new Set<string>()
  // f-round-14 B-F14-2: extract every binding name from a destructuring
  // pattern — elision (,e), rest (...r), nesting [[e]], numeric {0:F},
  // computed ["value"]:f, defaults, shorthand {eval}, catch-shaped lists
  const patternNames = (pat: string): string[] => {
    const out: string[] = []
    const walk = (body: string): void => {
      for (const it of splitTopLevel(body, ',')) {
        const t = it.trim()
        if (!t) continue
        if (t.startsWith('...')) { const r = t.slice(3).trim(); if (/^[A-Za-z_$][\w$]*$/.test(r)) out.push(r); continue }
        let base = t
        const dq = t.indexOf('=')
        // f-round-16 B-F16-6: a `=` inside a destructure pattern is a DEFAULT
        // value ({value:f=0}) — truncating the whole pattern at `=` loses the
        // binding name AND, after `slice(1,-1)`, the name's last char. Only
        // truncate plain identifiers; walk destructure patterns whole.
        if (dq !== -1 && !t.startsWith('{') && !t.startsWith('[')) base = t.slice(0, dq).trim()
        if (base.startsWith('[') && base.includes(':')) {
          // computed key destructure — ["value"]:f — colon at depth 0 after
          // the bracketed key names the binding
          const m2 = base.match(/^\s*\[\s*[^\]]+\]\s*:\s*([A-Za-z_$][\w$]*)/)
          if (m2) { out.push(m2[1]); continue }
        }
        if (base.startsWith('[') || base.startsWith('{')) { walk(base.slice(1, -1)); continue }
        let depth = 0, inStr: string | null = null, colon = -1
        for (let i = 0; i < base.length; i++) {
          const c = base[i]
          if (inStr) { if (c === '\\') { i++; continue } if (c === inStr) { inStr = null; continue } }
          if (c === '"' || c === "'" || c === '`') { inStr = c; continue }
          if (c === '[' || c === '{') depth++
          else if (c === ']' || c === '}') depth--
          else if (c === ':' && depth === 0) { colon = i; break }
        }
        if (colon !== -1) {
          let val = base.slice(colon + 1).trim()
          const veq = val.indexOf('=')
          if (veq !== -1) val = val.slice(0, veq).trim()
          if (val.startsWith('[') || val.startsWith('{')) walk(val.slice(1, -1))
          else { const vm = val.match(/^[A-Za-z_$][\w$]*$/); if (vm) out.push(vm[0]) }
          continue
        }
        const nm = base.match(/^[A-Za-z_$][\w$]*$/)
        if (nm) out.push(nm[0])
      }
    }
    walk(pat)
    return out
  }
  const declRe = /\b(?:const|let|var)\s+([^;]+)/g
  for (const m of stripped.matchAll(declRe)) {
    const parts = splitTopLevel(m[1], ',')
    for (const part of parts) {
      const dm = part.match(/^\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=\s*([\s\S]+)$/)
      if (dm) { rhsMap.set(dm[1], dm[2].trim()); continue }
      const om = part.match(/^\s*\{\s*["'`]?([A-Za-z_$][\w$]*)["'`]?(?:\s*:\s*([A-Za-z_$][\w$]*))?\}\s*=\s*([\s\S]+)$/)
      if (om) { rhsMap.set(om[2] ?? om[1], om[3].trim()); objDestr.add(om[2] ?? om[1]); continue }
      // full destructuring patterns — every binding inherits the RHS source
      const pm = part.match(/^\s*(\[[\s\S]*?\]|\{[\s\S]*?\})\s*=\s*([\s\S]+)$/)
      if (pm) {
        const names = patternNames(pm[1])
        const rhs = pm[2].trim()
        for (const nm of names) rhsMap.set(nm, rhs)
        if (pm[1].trim().startsWith('{')) for (const nm of names) objDestr.add(nm)
        continue
      }
      const am = part.match(/^\s*([A-Za-z_$][\w$]*)\s*=\s*([\s\S]+)$/)
      if (am) { rhsMap.set(am[1], am[2].trim()); continue }
    }
  }
  // f-round-13 B-F13-1: accept assignments terminated by `)` / `]` (if-head I4,
  // return-in-assignment K16) in addition to `;`/`,`/EOL. RHS is re-extracted
  // with paren/bracket balancing so an opening paren in the RHS is never cut at
  // the first `)` — `(0,eval)` stays whole (K11 family).
  const fullRhs = (start: number): string => {
    let bal = 0, inStr: string | null = null, i = start
    for (; i < stripped.length; i++) {
      const ch = stripped[i]
      if (inStr) { if (ch === '\\') { i++; continue } if (ch === inStr) inStr = null; continue }
      if (ch === '"' || ch === "'" || ch === '`') { inStr = ch; continue }
      if (ch === '(' || ch === '[' || ch === '{') bal++
      else if (ch === ')' || ch === ']' || ch === '}') { bal--; if (bal < 0) break }
      else if ((ch === ';' || ch === ',') && bal === 0) break
      else if (ch === '\n' && bal === 0) break
    }
    return stripped.slice(start, i).trim()
  }
  for (const m of stripped.matchAll(/\b([A-Za-z_$][\w$]*)\s*=\s*([\s\S]+?)(?=[;,)\]]|$)/g)) {
    if (/^(?:const|let|var|return|new|typeof|instanceof|in|of|delete|void)$/.test(m[1])) continue
    const rhs = fullRhs(m.index + m[0].length - m[2].length)
    if (!rhs) continue
    // skip chain-assignment shapes: a=b=expr — handled by the chain net below
    if (/^\s*[A-Za-z_$][\w$]*\s*=/.test(rhs)) continue
    rhsMap.set(m[1], rhs)
  }
  // chain assignment a=b=expr — runs AFTER plain assignment so it wins
  for (const m of stripped.matchAll(/\b([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*=\s*([\s\S]+?)(?=[;,)\]]|$)/g)) {
    const expr = fullRhs(m.index + m[0].length - m[3].length)
    if (!expr) continue
    rhsMap.set(m[1], expr)
    rhsMap.set(m[2], expr)
  }
  for (const m of stripped.matchAll(/\(\s*\{\s*["'`]?([A-Za-z_$][\w$]*)["'`]?\s*:\s*([A-Za-z_$][\w$]*)\s*\}\s*=\s*([\s\S]+?)(?=\)|;|$)/g)) {
    rhsMap.set(m[2], m[3].trim())
    objDestr.add(m[2])
  }
  // f-round-14 B-F14-2: no-declaration destructure assignment — `[e]=a` /
  // `{v:e}=o` after `;`/`(`/EOL (U13/W9 family)
  for (const m of stripped.matchAll(/(?:^|[;(]\s*)(\[[\s\S]*?\]|\{[\s\S]*?\})\s*=\s*/g)) {
    const names = patternNames(m[1])
    let k = m.index + m[0].length
    let depth = 0
    let inStr: string | null = null
    while (k < stripped.length) {
      const c = stripped[k]
      if (inStr) {
        if (c === '\\') { k += 2; continue }
        if (c === inStr) inStr = null
      } else if (c === '"' || c === "'" || c === '`') inStr = c
      else if (c === '(' || c === '[' || c === '{') depth++
      else if (c === ')' || c === ']' || c === '}') { if (depth === 0) break; depth-- }
      else if ((c === ';' || c === ',') && depth === 0) break
      k++
    }
    const rhs = stripped.slice(m.index + m[0].length, k).trim()
    for (const nm of names) rhsMap.set(nm, rhs)
  }
  // f-round-14 B-F14-2: catch parameters that receive a thrown source —
  // try{throw eval}catch(e){} / catch([e]) — the binding inherits the throw
  // expression's source kind (AC17/X1/Y1 family). f-round-15 B-F15-3: the
  // throw may sit inside a nested block / function / arrow body or throw a
  // member read (globalThis.eval) — pair EVERY thrown source with the next
  // catch parameter after it instead of requiring literal adjacency.
  const catchBind = new Map<string, string>()
  {
    // f-round-16 B-F16-3: pair EVERY thrown expression with the next catch
    // parameter after it. The source may be a variable (throw v), a subscript
    // ([eval][0]), a ternary (true?eval:0), a computed member
    // (globalThis["eval"] / globalThis[a+b]) — classify() later derives the
    // source kind from the full expression.
    const throwSrcs: Array<{ idx: number; src: string }> = []
    for (const m of stripped.matchAll(/\bthrow\s+([\s\S]*?)(?=\s*[;)}\]]|$)/g)) {
      const src = m[1].trim()
      if (!src) continue
      if (/\b(?:catch|try)\b/.test(src)) continue
      throwSrcs.push({ idx: m.index, src })
    }
    // f-round-16 B-F16-3: catch parameter patterns — arrays, objects, rest,
    // elision, defaults, renaming — all feed patternNames (nested-capable).
    const catchParams: Array<{ idx: number; name: string }> = []
    for (const m of stripped.matchAll(/\bcatch\s*\(\s*(\[[\s\S]*?\]|\{[\s\S]*?\}|[A-Za-z_$][\w$]*)\s*\)/g)) {
      catchParams.push({ idx: m.index, name: m[1].trim() })
    }
    for (const t of throwSrcs) {
      const c = catchParams.find((cc) => cc.idx > t.idx)
      if (c) {
        const names = patternNames(c.name)
        for (const nm of names) catchBind.set(nm, t.src)
      }
    }
  }
  // f-round-15 B-F15-3: a function/arrow returning an array containing a
  // dynamic source hands that source out — `function f(){return[eval]}` /
  // `()=>[Function]`. A destructure whose RHS calls such a function, is an
  // IIFE, or awaits a source-array inherits the dyn seed (B2-28/29/47).
  const retArrFn = new Set<string>()
  for (const m of stripped.matchAll(/\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[\s\S]*?\breturn\s*\[[\s\S]*?\b(?:eval|Function)\b[\s\S]*?\]/g)) {
    retArrFn.add(m[1])
  }
  const dynSeedNames = new Set<string>()
  {
    const dynRhsRe = (rhs: string): boolean => {
      const t = rhs.trim()
      if (retArrFn.size > 0 && new RegExp(`^(?:${[...retArrFn].map(esc).join('|')})\\s*\\(`).test(t)) return true
      if (/^\(\(\)\s*=>\s*\[[\s\S]*?\b(?:eval|Function)\b/.test(t)) return true
      if (/^await\s+\[[\s\S]*?\b(?:eval|Function)\b/.test(t)) return true
      return false
    }
    for (const [nm, rhs] of rhsMap) {
      if (dynRhsRe(rhs)) dynSeedNames.add(nm)
    }
  }
  // f-round-14 B-F14-1: descriptor-of-source bindings — `var d=desc(SRC)` is a
  // descriptor container whose `.value` is the exec member value (descVal)
  const descBind = new Set<string>()
  // f-round-16 B-F16-6: descriptor destructure patterns may carry DEFAULT
  // values ({value:f=0} / {value:f=null}) — `[^=;]*` cut the pattern at the
  // first `=`, losing the binding (D2-28/N38). Match to the first `}` so the
  // whole pattern participates; non-descriptor RHS classify to nothing.
  for (const m of stripped.matchAll(/\b(?:const|let|var)\s+(\{[^}]*?\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)\s*=\s*(?:(?:Object\.)?getOwnPropertyDescriptor|Reflect\.getOwnPropertyDescriptor|(?:Object\.)?getOwnPropertyDescriptors)\s*\(/g)) {
    for (const nm of patternNames(m[1])) descBind.add(nm)
  }
  // f-round-15 B-F15-3: nested destructure default values —
  // {value:[e]=[eval]} / [a=[Function]] — the default expression is the
  // binding's value even when the RHS supplies no explicit member (AG7)
  {
    const defRe = /\[([A-Za-z_$][\w$]*|\[[^\]]*\])\]\s*=\s*((?:\[[\s\S]*?\])|(?:[A-Za-z_$][\w$]*)|(?:\w+\([^)]*\)))(?=\s*[,}\]])/g
    for (const m of stripped.matchAll(defRe)) {
      const names = patternNames(m[1])
      for (const nm of names) rhsMap.set(nm, m[2].trim())
    }
  }
  // module-name variables: var n = "child_process" / "child" + "_process"
  const modNames = new Set<string>()
  for (const m of stripped.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:["'`]child_process["'`]|["'`]child["'`]\s*\+\s*["'`]_process["'`])\b/g)) {
    modNames.add(m[1])
  }

  // ---- fixpoint classification ----
  const cp = new Set<string>()
  const derived = new Set<string>()
  const container = new Set<string>()
  const crF = new Set<string>()
  const reqLike = new Set<string>()
  const reqF = new Set<string>()
  const modReq = new Set<string>()
  const gbmF = new Set<string>()
  const dyn = new Set<string>()
  for (const nm of dynSeedNames) dyn.add(nm)
  const dynC = new Set<string>()
  const gAlias = new Set<string>()
  const refGet = new Set<string>()
  const refApply = new Set<string>()
  const refGetMem = new Set<string>()
  const protoF = new Set<string>()
  const fAlias = new Set<string>()
  const desc = new Set<string>()
  const descVal = new Set<string>()
  for (const nm of descBind) descVal.add(nm)
  const marks = new Map<string, Set<string>>()

  const namesOf = (set: Set<string>) => [...set].map(esc).join('|') || '(?!x)x'
  const classify = (rhs: string): Set<string> => {
    const t = rhs.trim()
    const res = new Set<string>()
    if (/^require\s*\(\s*["'`]child_process["'`]\s*\)$/.test(t) ||
        /^process\.\s*getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\)$/.test(t) ||
        new RegExp(`^${namesOf(cp)}$`).test(t) ||
        new RegExp(`^${namesOf(reqLike)}\\s*\\(`).test(t) ||
        new RegExp(`^${namesOf(reqF)}\\s*\\(`).test(t) ||
        /["'`]child["'`]\s*\+\s*["'`]_process["'`]/.test(t) ||
        (/^require\s*\(\s*([A-Za-z_$][\w$]*)\s*\)$/.test(t) && modNames.has(t.match(/^require\s*\(\s*([A-Za-z_$][\w$]*)\s*\)$/)![1])) ||
        // f-round-13: ternary / short-circuit / if-head sources — `c=true?require(..):0`
        /\?\s*[^:;,]{0,40}?(?:require\s*\(\s*["'`]child_process["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\)|(?:require|createRequire)\b)/.test(t) ||
        /(?:&&|\|\|)\s*(?:require\s*\(\s*["'`]child_process["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\))/.test(t)) {
      res.add('cp')
    }
    if (/^require\s*\(\s*["'`]module["'`]\s*\)$/.test(t) ||
        /^process\.\s*getBuiltinModule\s*\(\s*["'`]module["'`]\s*\)$/.test(t) ||
        new RegExp(`^${namesOf(modReq)}$`).test(t) ||
        new RegExp(`^${namesOf(gbmF)}\\s*\\(\\s*["'\x60]module["'\x60]\\s*\\)$`).test(t)) {
      res.add('modReq')
    }
    if (/^require$/.test(t) || new RegExp(`^${namesOf(reqF)}$`).test(t)) res.add('reqF')
    if (/^process\.\s*getBuiltinModule$/.test(t) || new RegExp(`^${namesOf(gbmF)}$`).test(t)) res.add('gbmF')
    if (new RegExp(`^${namesOf(crF)}\\s*\\(`).test(t) ||
        new RegExp(`^${namesOf(modReq)}(?:\\s*\\.\\s*createRequire|\\s*\\[\\s*["'\x60]createRequire["'\x60]\\s*\\])\\s*\\(`).test(t) ||
        /\.\s*createRequire\s*\(/.test(t) || /\[\s*["'`]createRequire["'`]\s*\]\s*\(/.test(t) ||
        /^require\s*\(\s*["'`]module["'`]\s*\)\.\s*createRequire$/.test(t) ||
        /\.\s*createRequire$/.test(t)) {
      res.add('crF')
    }
    if (new RegExp(`^${namesOf(crF)}$`).test(t) || new RegExp(`^${namesOf(reqLike)}$`).test(t)) res.add('reqLike')
    if (/^Reflect$/.test(t)) res.add('refBase')
    if (/^Reflect\.\s*get$/.test(t) || new RegExp(`^${namesOf(refGet)}$`).test(t)) res.add('refGet')
    if (/^Reflect\.\s*(?:apply|construct)$/.test(t) || new RegExp(`^${namesOf(refApply)}$`).test(t)) res.add('refApply')
    if (/^Reflect\.\s*getPrototypeOf$/.test(t) || new RegExp(`^${namesOf(protoF)}$`).test(t)) res.add('protoF')
    if (/^\{\s*[A-Za-z_$][\w$]*\s*:\s*Reflect\.\s*get\s*\}$/.test(t) || new RegExp(`^${namesOf(refGetMem)}$`).test(t)) res.add('refGetMem')
    if (/^globalThis$/.test(t) || new RegExp(`^${namesOf(gAlias)}$`).test(t)) res.add('gAlias')
    if (/^eval$/.test(t) || /^Function$/.test(t) ||
        /^globalThis\s*\.\s*(?:eval|Function)$/.test(t) ||
        /^globalThis\s*\[\s*["'`](?:eval|Function|eva["'`]\s*\+\s*["'`]l|Func["'`]\s*\+\s*["'`]tion)["'`]\s*\]$/.test(t) ||
        /^\[\]\s*\.\s*constructor(?:\s*\.\s*constructor)?$/.test(t) ||
        /^\(\[\]\)\s*\.\s*constructor(?:\s*\.\s*constructor)?$/.test(t) ||
        new RegExp(`^${namesOf(dyn)}$`).test(t) ||
        // f-round-13 B-F13-2: standard indirect eval `(0,eval)`, ternary RHS,
        // short-circuit RHS, arrow-returning eval `()=>eval`, yield-arg eval
        /^\(\s*(?:0|false|null|void\s*0|undefined|[A-Za-z_$][\w$]*)\s*,\s*(?:eval|Function)\s*\)$/.test(t) ||
        /\?\s*[^:;,]{0,40}?\beval\b/.test(t) ||
        /(?:&&|\|\|)\s*eval\b/.test(t) ||
        /^\(\)\s*=>\s*(?:eval|Function)\b/.test(t) ||
        // f-round-14 B-F14-2: separated .bind aliasing of a dynamic source
        /^(?:eval|Function)\s*\.\s*bind\s*\(/.test(t)) {
      res.add('dyn')
    }
    // f-round-14 B-F14-3: Function (and its aliases/containers) tagged-template
    // is the ONLY executing form — eval tagged templates are lazy (no execute)
    if (/^Function$/.test(t) || new RegExp(`^${namesOf(fAlias)}$`).test(t)) res.add('fAlias')
    // f-round-16 B-F16-3/4: subscript/member extraction chains off a container
    // of a dynamic source — [eval][0], [eval].at(0), globalThis["eval"],
    // globalThis[a+b] — the whole expression is a dynamic source value.
    if (/^(?:\[[\s\S]*?\]|\{[^}]*\}|globalThis(?:\s*\.\s*self)?\s*\[[^\]]+\]|[A-Za-z_$][\w$]*\s*\[[^\]]+\])(?:\s*\.\s*[A-Za-z_$][\w$]*\s*(?:\([^)]*\)\s*)?|\[\s*[^\]]+\]\s*)*$/.test(t) &&
        /\b(?:eval|Function)\b/.test(t)) res.add('dyn')
    // f-round-16 B-F16-3: globalThis with a NON-LITERAL computed key — the key
    // may assemble "eval"/"Function" at runtime — is a dynamic source.
    if (/^globalThis(?:\s*\.\s*self)?\s*\[\s*[^"'`\d][^\]]*\s*\]$/.test(t)) res.add('dyn')
    // f-round-16 B-F16-3/4: ternary / nullish / `||` heads carrying a taint
    // BINDING (not just the literal `eval`) — true?f:0 / (f||g) — the value
    // may be the tainted function; descVal/derived carry the stronger kind.
    if (new RegExp(`\\?\\s*[^:;,]{0,40}?\\b(?:${namesOf(dyn)}|${namesOf(descVal)}|${namesOf(derived)}|${namesOf(fAlias)})\\b|(?:&&|\\|\\|)\\s*(?:${namesOf(dyn)}|${namesOf(descVal)}|${namesOf(derived)}|${namesOf(fAlias)})\\b`).test(t) &&
        new RegExp(`\\b(?:${namesOf(dyn)}|${namesOf(descVal)}|${namesOf(derived)}|${namesOf(fAlias)})\\b`).test(t)) {
      if (new RegExp(`\\b(?:${namesOf(descVal)}|${namesOf(derived)})\\b`).test(t)) res.add('derived')
      else res.add('dyn')
    }
    // f-round-16 B-F16-6: bind/call/apply RETURN VALUES inherit the source
    // taint — `var g=f.bind(null)` keeps g exec-capable (D3-20/N50). Only
    // taint names inherit; literal exec members (cp.spawnSync.apply, R1-R3)
    // are not bindings and keep their own read-only adjudication paths.
    if (new RegExp(`^(?:${namesOf(descVal)}|${namesOf(derived)}|${namesOf(refGetMem)})\\s*\\.\\s*(?:bind|call|apply)\\s*\\(`).test(t)) {
      if (new RegExp(`^${namesOf(descVal)}\\s*\\.`).test(t)) res.add('descVal')
      else res.add('derived')
    }
    if (/^(?:\[[\s\S]*\]|\{[\s\S]*\})$/.test(t)) {
      const inner = t.slice(1, -1)
      if (new RegExp(`(?:${CP_MOD})|(?:${namesOf(cp)})\\b|\\.\\.\\.(?:${namesOf(cp)})\\b`).test(inner) &&
          !/\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\b/.test(inner)) res.add('container')
      // f-round-14 B-F14-2: container of a dynamic-exec source — [eval] /
      // {eval} / [[Function]] / [0,eval] …
      if (/\b(?:eval|Function)\b/.test(inner) || new RegExp(`\\b(?:${namesOf(dyn)})\\b`).test(inner)) res.add('dyn')
      // f-round-14 B-F14-3: container of Function specifically (tagged-template)
      if (/\bFunction\b/.test(inner) || new RegExp(`\\b(?:${namesOf(fAlias)})\\b`).test(inner)) res.add('fAlias')
      // f-round-14 B-F14-2: container of an exec-member REFERENCE —
      // [require("child_process").spawnSync] / [cp.execFileSync]
      if (new RegExp(`(?:${CP_MOD})|(?:${namesOf(cp)})\\b`).test(inner) &&
          /\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\b/.test(inner)) res.add('derived')
      // f-round-15 B-F15-1: container of an exec-member VALUE — [f] (f in descVal)
      if (new RegExp(`\\b(?:${namesOf(descVal)})\\b`).test(inner)) res.add('descVal')
    }
    if (new RegExp(`^(?:(?:Object\\.)?getOwnPropertyDescriptor|Reflect\\.getOwnPropertyDescriptor|(?:Object\\.)?getOwnPropertyDescriptors)\\s*\\(\\s*(?:${CP_MOD}|(?:${namesOf(cp)}|${namesOf(container)}))(?=[\\s,;)])`).test(t)) res.add('desc')
    if (new RegExp(`^${namesOf(desc)}$`).test(t)) res.add('desc')
    // f-round-15 B-F15-1: exec-member VALUE names propagate through aliasing —
    // var g=f (f in descVal) / var {x}=cp member (objDestr) / Reflect accessor
    // names all carry exec-member semantics
    if (new RegExp(`^${namesOf(descVal)}$`).test(t)) res.add('descVal')
    if (new RegExp(`^${namesOf(objDestr)}$`).test(t) || new RegExp(`^${namesOf(derived)}$`).test(t)) res.add('derived')
    if (new RegExp(`^${namesOf(refGetMem)}$`).test(t)) res.add('refGetMem')
    if (new RegExp(`^${namesOf(refGet)}$`).test(t)) res.add('refGet')
    if (new RegExp(`^${namesOf(refApply)}$`).test(t)) res.add('refApply')
    if (new RegExp(`^Reflect\\.\\s*get\\s*\\(\\s*(?:${namesOf(cp)}|${namesOf(container)}|${namesOf(derived)})\\b`).test(t) ||
        /^Object\.\s*getOwnPropertyDescriptor\s*\(\s*(?:require\s*\(\s*["'`]child_process["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\)|(?:[A-Za-z_$][\w$]*))(?=[\s,;)])/.test(t) && new RegExp(`^(?:require\\s*\\(\\s*["'\x60]child_process["'\x60]\\s*\\)|process\\.\\s*getBuiltinModule\\s*\\(\\s*["'\x60]child_process["'\x60]\\s*\\)|${namesOf(cp)})`).test(t) ||
        new RegExp(`^(?:${namesOf(cp)}|${namesOf(container)})\\s*(?:\\.\\s*[A-Za-z_$][\w$]*|\\[\\s*["'\x60][^"'\x60]+["'\x60]\\s*\\])\\s*$`).test(t) ||
        // f-round-17 J3: a member of a descriptor VALUE binding is itself an
        // exec-member value — `var d=desc(...),f=d.value` seeds f as descVal,
        // so bind/call/apply chains on f stay closed (B-F16-6 residual).
        new RegExp(`^${namesOf(desc)}\\s*(?:\\.\\s*[A-Za-z_$][\\w$]*|\\[\\s*["'\x60][^"'\x60]+["'\x60]\\s*\\])\\s*$`).test(t) ||
        // f-round-13 B-F13-1: source-prefixed member extraction incl. optional
        // chain — `require("child_process")?.["sp"+"awnSync"]` (P12 family)
        /^(?:require\s*\(\s*["'`]child_process["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\))\s*(?:\?\.\s*)?(?:\.\s*[A-Za-z_$][\w$]*|\[\s*[^\]]+\s*\])/.test(t)) {
      res.add('derived')
    }
    if (new RegExp(`^${namesOf(dynC)}$`).test(t)) res.add('dynC')
    return res
  }
  let changed = true
  let guard = 0
  while (changed && guard++ < 12) {
    changed = false
    for (const [name, rhs] of rhsMap) {
      const fresh = classify(rhs)
      // object-destructured names are member VALUES of the source, not the module
      if (objDestr.has(name) && fresh.has('cp')) { fresh.delete('cp'); fresh.add('derived') }
      // f-round-14 B-F14-1: {value:f}=desc(SRC) — f is the exec member VALUE of
      // the source, so treat it as a descriptor value (descVal), not a container
      if (objDestr.has(name) && fresh.has('desc')) { fresh.delete('desc'); fresh.add('descVal') }
      if (fresh.size === 0) continue
      const old = marks.get(name) ?? new Set<string>()
      let grew = false
      for (const mk of fresh) {
        if (mk === 'cp') { if (!cp.has(name)) { cp.add(name); grew = true } }
        else if (mk === 'derived') { if (!derived.has(name)) { derived.add(name); grew = true } }
        else if (mk === 'container') { if (!container.has(name)) { container.add(name); grew = true } }
        else if (mk === 'crF') { if (!crF.has(name)) { crF.add(name); grew = true } }
        else if (mk === 'reqLike') { if (!reqLike.has(name)) { reqLike.add(name); grew = true } }
        else if (mk === 'reqF') { if (!reqF.has(name)) { reqF.add(name); grew = true } }
        else if (mk === 'modReq') { if (!modReq.has(name)) { modReq.add(name); grew = true } }
        else if (mk === 'gbmF') { if (!gbmF.has(name)) { gbmF.add(name); grew = true } }
        else if (mk === 'dyn') { if (!dyn.has(name)) { dyn.add(name); grew = true } }
        else if (mk === 'dynC') { if (!dynC.has(name)) { dynC.add(name); grew = true } }
        else if (mk === 'gAlias') { if (!gAlias.has(name)) { gAlias.add(name); grew = true } }
        else if (mk === 'refGet') { if (!refGet.has(name)) { refGet.add(name); grew = true } }
        else if (mk === 'refApply') { if (!refApply.has(name)) { refApply.add(name); grew = true } }
        else if (mk === 'refGetMem') { if (!refGetMem.has(name)) { refGetMem.add(name); grew = true } }
        else if (mk === 'protoF') { if (!protoF.has(name)) { protoF.add(name); grew = true } }
        else if (mk === 'fAlias') { if (!fAlias.has(name)) { fAlias.add(name); grew = true } }
        else if (mk === 'desc') { if (!desc.has(name)) { desc.add(name); grew = true } }
        else if (mk === 'descVal') { if (!descVal.has(name)) { descVal.add(name); grew = true } }
        old.add(mk)
      }
      marks.set(name, old)
      if (grew) changed = true
    }
    // f-round-14 B-F14-2: catch bindings that received a thrown source
    for (const [name, src] of catchBind) {
      const fresh = classify(src)
      if (fresh.size === 0) continue
      const old = marks.get(name) ?? new Set<string>()
      let grew = false
      for (const mk of fresh) {
        if (mk === 'cp') { if (!cp.has(name)) { cp.add(name); grew = true } }
        else if (mk === 'derived') { if (!derived.has(name)) { derived.add(name); grew = true } }
        else if (mk === 'container') { if (!container.has(name)) { container.add(name); grew = true } }
        else if (mk === 'crF') { if (!crF.has(name)) { crF.add(name); grew = true } }
        else if (mk === 'reqLike') { if (!reqLike.has(name)) { reqLike.add(name); grew = true } }
        else if (mk === 'reqF') { if (!reqF.has(name)) { reqF.add(name); grew = true } }
        else if (mk === 'modReq') { if (!modReq.has(name)) { modReq.add(name); grew = true } }
        else if (mk === 'gbmF') { if (!gbmF.has(name)) { gbmF.add(name); grew = true } }
        else if (mk === 'dyn') { if (!dyn.has(name)) { dyn.add(name); grew = true } }
        else if (mk === 'dynC') { if (!dynC.has(name)) { dynC.add(name); grew = true } }
        else if (mk === 'gAlias') { if (!gAlias.has(name)) { gAlias.add(name); grew = true } }
        else if (mk === 'refGet') { if (!refGet.has(name)) { refGet.add(name); grew = true } }
        else if (mk === 'refApply') { if (!refApply.has(name)) { refApply.add(name); grew = true } }
        else if (mk === 'refGetMem') { if (!refGetMem.has(name)) { refGetMem.add(name); grew = true } }
        else if (mk === 'protoF') { if (!protoF.has(name)) { protoF.add(name); grew = true } }
        else if (mk === 'fAlias') { if (!fAlias.has(name)) { fAlias.add(name); grew = true } }
        else if (mk === 'desc') { if (!desc.has(name)) { desc.add(name); grew = true } }
        else if (mk === 'descVal') { if (!descVal.has(name)) { descVal.add(name); grew = true } }
        old.add(mk)
      }
      marks.set(name, old)
      if (grew) changed = true
    }
  }

  // ---- direct nets (no binding required) ----
  const hit = (re: RegExp, label: string, regionSafe = true): string | null => {
    const rx = re.flags.includes('g') ? re : new RegExp(re.source, re.flags + 'g')
    for (const m of stripped.matchAll(rx)) {
      if (regionSafe && outside(m.index)) continue
      return label
    }
    return null
  }
  // D1: require.resolve indirect module path
  let r = hit(/require\.\s*resolve\s*\(/, 'require.resolve indirect module path', false)
  if (r) return r
  // D2: createRequire invocation (module-source closure, incl. aliases)
  r = hit(/\bcreateRequire\s*\(/, 'createRequire invocation (module source)', false)
  if (r) return r
  // D3: require(variable-module)[member] / require(concat-module)[member]
  r = hit(/require\s*\(\s*[^"']+?\s*\)\s*\[\s*[^\]]+\s*\]/, 'require dynamic-module member access', false)
  if (r) return r
  // D5: Reflect forwarding of require / createRequire / getBuiltinModule
  r = hit(/Reflect\.\s*(?:apply|construct)\s*\(\s*[^,]*?(?:require\b|createRequire|getBuiltinModule\s*\([^)]*\)\s*\.\s*createRequire)/, 'Reflect forwarding of module source', false)
  if (r) return r
  // D6: descriptor extraction from a literal child_process source — a
  // read-only `.value(RO_ARGS)` consumption is provably benign (AJ2/AC1/AJ15);
  // anything else fails closed (B-F14-1: the \.value value is an ordinary
  // object, invisible to text adjacency after return/pass-through).
  {
    const d6Re = /getOwnPropertyDescriptor\s*\(\s*(?:require\s*\(\s*["'`]child_process["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\))(?=[\s,;)])/g
    const d6Ro = (tt: string) => isROArg(tt)
    for (const m of stripped.matchAll(d6Re)) {
      if (outside(m.index)) continue
      // B-F14-2: destructured descriptor value `{value:f}=desc(SRC);f(RO)` is
      // adjudicated by the call-site descVal net (read-only ALLOW / else DENY)
      const pre = stripped.slice(Math.max(0, m.index - 80), m.index)
      if (/\b(?:const|let|var)\s*\{[^}]*\}\s*=\s*[A-Za-z_$][\w$]*\s*\.\s*$/.test(pre) ||
          /\b(?:const|let|var)\s*\{[^}]*\}\s*=\s*$/.test(pre) ||
          /\b(?:const|let|var)\s*\[[^\]]*\]\s*=\s*[A-Za-z_$][\w$]*\s*\.\s*$/.test(pre) ||
          /\b(?:const|let|var)\s*\[[^\]]*\]\s*=\s*$/.test(pre)) continue
      const tail = stripped.slice(m.index + m[0].length, m.index + m[0].length + 200)
      const v = tail.match(/(?:\.[\w$]+|\[\s*["'\x60]value["'\x60]\s*\])\s*\(([^;)]*?)\)/)
      if (v) {
        const elems = splitTopLevel(v[1], ',')
        if (elems.length > 0 && elems.every(d6Ro)) continue
      }
      return 'descriptor extraction from child_process'
    }
  }
  // D8: bare `return eval` (source handed out of a function)
  r = hit(/return\s+eval\b(?!\s*\()/, 'function returns eval source', true)
  if (r) return r
  // D9: IIFE returning eval invoked
  r = hit(/\(function\s*\([^)]*\)\s*\{\s*[^}]*?\breturn\s+eval\b[^}]*?\}\s*\)\s*\(\s*\)\s*\(/, 'IIFE returning eval invoked', true)
  if (r) return r
  // D10: Function.prototype.call.call chain
  r = hit(/\.\s*call\s*\.\s*call\s*\(/, 'call.call forwarding chain', true)
  if (r) return r
  // D12: `.constructor` with a concatenated bracket key
  r = hit(/\.\s*constructor\s*\[\s*[^\]]*?\+\s*[^\]]*?\]/, 'constructor concatenated key', true)
  if (r) return r
  // D13: require stored as an object value
  r = hit(/\{\s*[^}]*?:\s*require\b[^}]*\}/, 'require stored in object literal', false)
  if (r) return r
  // D14: array container of eval/Function invoked by index
  r = hit(/\[\s*(?:eval\b|Function\b|globalThis\s*\[\s*[^\]]+\s*\])\s*\]\s*\[\s*\d+\s*\]\s*\(/, 'array-stored dynamic source invoked', true)
  if (r) return r
  // B-F14-3: Function tagged-template invocation — Function`code` executes the
  // template body and returns the compiled function; Function aliases
  // (F=Function / [F]=[Function]) included. f-round-16 B-F16-4: an aliased
  // container member used as the tag (var a=[Function]; a[0]`...`()) also
  // executes. eval tagged templates are lazy (no execution) and stay benign.
  r = hit(new RegExp(`\\(?\\s*\\b(?:Function|(?:${namesOf(fAlias)}))\\s*\\)?\\s*(?:\\[\\s*[^\\]]*\\s*\\]\\s*|\\.\\s*bind\\s*\\([^)]*\\)\\s*)?\\x60[^\\x60]*\\x60`), 'Function tagged-template invocation', true)
  if (r) return r
  // ---- globalThis non-literal bracket call (nested arrays / joins included) ----
  {
    const gRe = /globalThis\s*\[/g
    for (const m of stripped.matchAll(gRe)) {
      let depth = 0
      let j = m.index + m[0].length
      let inStr: string | null = null
      for (; j < stripped.length; j++) {
        const ch = stripped[j]
        if (inStr) {
          if (ch === '\\') { j++; continue }
          if (ch === inStr) inStr = null
          continue
        }
        if (ch === '"' || ch === "'" || ch === '`') { inStr = ch; continue }
        if (ch === '[') depth++
        else if (ch === ']') { if (depth === 0) break; depth-- }
      }
      const key = stripped.slice(m.index + m[0].length, j).trim()
      const after = stripped.slice(j + 1).replace(/^\s*/, '')
      if (after.startsWith('(') || /^\[\s*-?\d+\s*\]\s*\(/.test(after)) {
        if (!isPureLit(key) || isEvalKey(key)) {
          if (!outside(m.index)) return `globalThis bracket call (${key.slice(0, 20)})`
        }
      }
    }
  }

  // ---- reflect-get non-literal key scan (whitespace/alias/member-object tolerant) ----
  {
    const refNames = new Set<string>(['Reflect', ...refGet])
    const memNames = new Set<string>(refGetMem)
    // direct: (Reflect|alias).get( ... )  and member-object: R.g( ... )
    // NOTE: only `.get` and member-object members count — `Reflect.apply(…)` is
    // handled by its own nets so a literal read-only argv stays ALLOW (RO4).
    const headRe = new RegExp(`\\b(?:${namesOf(refNames)})\\.\\s*get\\s*\\(|\\b(?:${namesOf(memNames)})\\.\\s*[A-Za-z_$][\\w$]*\\s*\\(|Reflect\\.\\s*get\\s*\\(`, 'g')
    for (const m of stripped.matchAll(headRe)) {
      let depth = 0
      let j = m.index + m[0].length
      let inStr: string | null = null
      for (; j < stripped.length; j++) {
        const ch = stripped[j]
        if (inStr) {
          if (ch === '\\') { j++; continue }
          if (ch === inStr) inStr = null
          continue
        }
        if (ch === '"' || ch === "'" || ch === '`') { inStr = ch; continue }
        if (ch === '(') depth++
        else if (ch === ')') { if (depth === 0) break; depth-- }
      }
      let d2 = 0
      let comma = -1
      let s2: string | null = null
      for (let k = m.index + m[0].length; k < j; k++) {
        const ch = stripped[k]
        if (s2) {
          if (ch === '\\') { k++; continue }
          if (ch === s2) s2 = null
          continue
        }
        if (ch === '"' || ch === "'" || ch === '`') { s2 = ch; continue }
        if (ch === '(') d2++
        else if (ch === ')') d2--
        else if (ch === ',' && d2 === 0) { comma = k; break }
      }
      if (comma !== -1) {
        const key = stripped.slice(comma + 1, j).trim()
        if (!isPureLit(key)) {
          if (!outside(m.index)) return `Reflect.get non-literal key (${key.slice(0, 20)})`
        }
      }
    }
  }

  // f-round-15: recursive read-only-argument adjudicator (RODV2 closure) —
  // scalars / strings / nested arrays whose leaves are all provably benign
  // (function decl hoists above every net that uses it)
  function isROArg(t: string): boolean {
    const x = t.trim()
    if (x === '') return false
    if (/^(?:null|undefined|this|true|false|-?\d+(?:\.\d+)?)$/.test(x)) return true
    if (/^["'`][^"'`]*["'`]$/.test(x)) {
      // f-round-15 B-F15-1 (RODV2 closure): literal argv strings are read-only
      // only when they carry no shell redirect / command substitution
      // f-round-18/19: the string may itself be a shell program body
      // (`sh -c "touch /tmp/p"`) — content-level adjudication reuses the
      // authoritative write/network command surfaces plus interpreter-launcher
      // semantics (fail-closed), and pure --help/--version forms stay read-only.
      const lit = x.slice(1, -1)
      if (!literalShellBodyIsRO(lit)) return false
      return true
    }
    if (/^\[[\s\S]*\]$/.test(x)) {
      const inner = x.slice(1, -1).trim()
      if (inner === '') return true
      return splitTopLevel(inner, ',').every((el) => isROArg(el.trim()))
    }
    return false
  }

  // ---- binding nets ----
  const alt = (set: Set<string>) => namesOf(set)
  // N1: non-literal member read/call on cp / derived / container
  // (f-round-13: optional-chain member read `cp?.[...]` — K12/P12 family)
  if (cp.size + derived.size + container.size > 0) {
    const n1 = new RegExp(`\\b(?:${alt(cp)}|${alt(derived)}|${alt(container)})\\s*(?:\\?\\.\\s*)?\\[\\s*([^\\]]+)\\s*\\]`, 'g')
    for (const m of stripped.matchAll(n1)) {
      const key = m[1].trim()
      const litKey = key.match(/^(?:`|'|")([^`'"]+)(?:`|'|")$/)
      const isExecKey = litKey ? /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(litKey[1]) : false
      // literal exec-family key: keep the adjudicated ALLOW path (existing nets)
      if (isPureLit(key) && !isEvalKey(key) && isExecKey) continue
      return `child_process source dynamic member (${m[0].slice(0, 24)})`
    }
    // N5: exec-family member call on a container value (containerized source, fail-closed)
    const n5 = new RegExp(`\\b(?:${alt(container)})\\s*(?:\\.\\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)|\\[\\s*["'\x60](?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)["'\x60]\\s*\\])\\s*\\(`, 'g')
    for (const m of stripped.matchAll(n5)) {
      return `child_process exec verb from container (${m[0].slice(0, 24)})`
    }
    // N6: a cp/container name invoked directly (module value treated as callable — abnormal, deny)
    // (f-round-13: optional-call variant `cp?.(…)`)
    const n6 = new RegExp(`\\b(?:${alt(cp)}|${alt(container)})\\s*(?:\\?\\.\\s*)?\\(`, 'g')
    for (const m of stripped.matchAll(n6)) {
      return `child_process source invoked directly (${m[0].slice(0, 24)})`
    }
    // N10: descriptor extraction from a bound child_process source/alias/container
    // — read-only `.value(RO_ARGS)` consumption stays benign (AJ2/AC1/AJ15);
    // anything else fails closed.
    const n10 = new RegExp(`getOwnPropertyDescriptor\\s*\\(\\s*(?:${alt(cp)}|${alt(container)})(?=[\\s,;)])`, 'g')
    for (const m of stripped.matchAll(n10)) {
      const tail = stripped.slice(m.index + m[0].length, m.index + m[0].length + 200)
      const v = tail.match(/(?:\.[\w$]+|\[\s*["'\x60]value["'\x60]\s*\])\s*\(([^;)]*?)\)/)
      if (v) {
        const elems = splitTopLevel(v[1], ',')
        const ro = elems.length > 0 && elems.every((e: string) => isROArg(e.trim()))
        if (ro) continue
      }
      return `descriptor extraction from child_process source (${m[0].slice(0, 24)})`
    }
  }
  // f-round-16 B-F16-5: exec-family member invoked directly on a
  // child_process source (cp / derived binding, literal require/gbm source) —
  // the find-inline face adjudicates argv read-only-ness; the heredoc semantic
  // layer must apply the SAME rule. `cp.spawnSync("sh", varArray)` with a
  // variable argv is NOT provably read-only → fail closed. Literal read-only
  // argv (`["ls",["-la"]]`, `String("-la")`, `{shell:true}`) stays ALLOW
  // (R1-R3 controls are unaffected — `.apply(`/`.call(`/`.bind(` do not match
  // this verb-followed-by-open-paren shape). Stands outside the cp-set guard
  // so a literal `require("child_process").spawnSync(...)` with no binding is
  // also adjudicated.
  {
    const n5b = new RegExp(`\\b(?:${alt(cp)}|${alt(derived)}|require\\s*\\(\\s*["'\x60]child_process["'\x60]\\s*\\)|process\\.\\s*getBuiltinModule\\s*\\(\\s*["'\x60]child_process["'\x60]\\s*\\))\\s*(?:\\.\\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)|\\[\\s*["'\x60](?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)["'\x60]\\s*\\])\\s*\\(`, 'g')
    for (const m of stripped.matchAll(n5b)) {
      const open = stripped.indexOf('(', m.index + m[0].length - 1)
      if (open === -1) continue
      let depth = 0, e2 = -1
      for (let i = open; i < stripped.length; i++) {
        const ch = stripped[i]
        if (ch === '(') depth++
        else if (ch === ')') { depth--; if (depth === 0) { e2 = i; break } }
      }
      if (e2 > open) {
        const elems = splitTopLevel(stripped.slice(open + 1, e2), ',')
        let ro = elems.length > 0 && elems.every((e: string) => isROArg(e.trim()))
        // f-round-19 L1: `spawnSync("git",["status"])` — a literal git argv[0]
        // with a read-only subcommand array stays ALLOW (same surface as
        // literalShellBodyIsRO / f6AdjudicateCall). Per-element isROArg has no
        // git context, so the bare subcommand word fails closed; restore the
        // combined shape here.
        if (!ro && elems.length >= 2) {
          const argv0 = elems[0].trim().match(/^["'](?:.*\/)?(git)["']$/)
          if (argv0) {
            const firstArg = elems[1].trim()
            if (/^\[\s*["'](?:status|log|diff|show|rev-parse|ls-files|ls-tree|describe|name-rev|for-each-ref|cat-file|verify-pack|help|version|--version|--help|tag|branch)["']\s*\]$/.test(firstArg)) ro = true
          }
        }
        if (!ro) return `child_process exec verb with non-readonly argv (${m[0].slice(0, 24)})`
      }
    }
  }
  // N9: module-source closure nets — createRequire aliases/module-require
  // members/require aliases invoked (any shape, incl. .call/.apply/.bind)
  if (crF.size > 0) {
    const n9a = new RegExp(`\\b(?:${alt(crF)})(?:\\.\\s*(?:call|apply|bind)\\s*)?\\(`, 'g')
    for (const m of stripped.matchAll(n9a)) {
      return `createRequire alias invoked (${m[0].slice(0, 24)})`
    }
    // B-F13-1 Q6C family: a createRequire/module-require alias used through a
    // bracket member (`x["sp"+"awnSync"]`) is unverifiable statically — deny.
    const n9d = new RegExp(`\\b(?:${alt(crF)}|${alt(modReq)}|${alt(reqLike)})\\s*(?:\\?\\.\\s*)?\\[\\s*[^\\]]+\\s*\\]`, 'g')
    for (const m of stripped.matchAll(n9d)) {
      return `module-source alias member access (${m[0].slice(0, 24)})`
    }
  }
  if (modReq.size > 0) {
    const n9b = new RegExp(`\\b(?:${alt(modReq)})\\s*(?:\\.\\s*createRequire|\\[\\s*["'\x60]createRequire["'\x60]\\s*\\])\\s*\\(`, 'g')
    for (const m of stripped.matchAll(n9b)) {
      return `module-require createRequire invoked (${m[0].slice(0, 24)})`
    }
  }
  if (reqF.size > 0) {
    const n9c = new RegExp(`\\b(?:${alt(reqF)})\\s*\\(\\s*[^)]+\\s*\\)`, 'g')
    for (const m of stripped.matchAll(n9c)) {
      const args = m[0].slice(m[0].indexOf('(') + 1, -1).trim()
      const lit = args.match(/^["'`]([^"'`]+)["'`]$/)
      if (lit && lit[1] !== 'child_process') continue
      return `require alias module fetch (${m[0].slice(0, 24)})`
    }
  }
  // N2: dynamic-exec source invoked (incl. .call/.apply/.bind forwarding and
  // optional-call `e?.(…)` — Q3 family)
  if (dyn.size + dynC.size > 0) {
    const n2 = new RegExp(`\\b(?:${alt(dyn)}|${alt(dynC)})(?:\\?\\.\\s*)?(?:\\.\\s*(?:call|apply|bind)\\s*)?\\(|Reflect\\.\\s*(?:apply|construct)\\s*\\(\\s*(?:${alt(dyn)}|${alt(dynC)})\\b|\\bnew\\s+(?:${alt(dyn)})`, 'g')
    for (const m of stripped.matchAll(n2)) {
      if (!outside(m.index)) return `dynamic code execution source invoked (${m[0].slice(0, 24)})`
    }
    // container-index invocation: arr[0]( ... )
    const n2b = new RegExp(`\\b(?:${alt(dynC)})\\s*\\[\\s*[^\\]]+\\s*\\]\\s*\\(`, 'g')
    for (const m of stripped.matchAll(n2b)) {
      if (!outside(m.index)) return `array-stored dynamic source invoked (${m[0].slice(0, 24)})`
    }
    // f-round-15 B-F15-4: Function-alias binding invoked by subscript or any
    // call form — a Function alias executes its string on ANY call
    // (`var [,...F]=[0,Function];F[0]("return 2")()` — Y3 rest-destructure)
    const n2c = new RegExp(`\\b(?:${alt(fAlias)})\\s*(?:\\[\\s*[^\\]]+\\s*\\]\\s*|\\.\\s*(?:apply|call|bind|constructor)\\s*)?\\(`, 'g')
    for (const m of stripped.matchAll(n2c)) {
      if (!outside(m.index)) return `function-alias source invoked (${m[0].slice(0, 24)})`
    }
  }
  // N3: globalThis-alias non-literal bracket call
  if (gAlias.size > 0) {
    const n3 = new RegExp(`\\b(?:${alt(gAlias)})\\s*\\[\\s*([^\\]]+)\\s*\\]\\s*\\(`, 'g')
    for (const m of stripped.matchAll(n3)) {
      const key = m[1].trim()
      if (isPureLit(key) && !isEvalKey(key)) continue
      if (!outside(m.index)) return `global alias bracket call (${key.slice(0, 20)})`
    }
  }
  // N7: proto-alias used as Reflect.get receiver (any argument shape)
  if (protoF.size > 0) {
    const n7 = new RegExp(`Reflect\\.\\s*get\\s*\\(\\s*(?:${alt(protoF)})\\s*\\(`, 'g')
    for (const m of stripped.matchAll(n7)) {
      if (!outside(m.index)) return `prototype alias constructor lookup`
    }
  }
  // N8: module-source forwarding through Reflect.get of a container (X1/X3 boundary):
  // a value read off a cp source/container with a literal key, then any member
  // read/call that cannot be proven literal-benign. A derived name invoked
  // directly (bare call) is a member value exec — deny.
  if (derived.size > 0) {
    const n8 = new RegExp(`\\b(?:${alt(derived)})\\s*(?:\\?\\.\\s*)?\\[\\s*[^\\]]+\\s*\\]`, 'g')
    for (const m of stripped.matchAll(n8)) {
      return `derived child_process member (${m[0].slice(0, 24)})`
    }
    const n8b = new RegExp(`\\b(?:${alt(derived)})\\s*(?:\\?\\.\\s*)?\\(`, 'g')
    for (const m of stripped.matchAll(n8b)) {
      // derive the invocation parens and test the args for provable read-only-ness
      const open = stripped.indexOf('(', m.index + m[0].lastIndexOf('('))
      let depth = 0, end = -1
      for (let i = open; i < stripped.length; i++) {
        const ch = stripped[i]
        if (ch === '(') depth++
        else if (ch === ')') { depth--; if (depth === 0) { end = i; break } }
      }
      if (end > open) {
        const args = stripped.slice(open + 1, end)
        const elems = splitTopLevel(args, ',')
        const readOnlyArgs = elems.length > 0 && elems.every((e) => {
          const t = e.trim()
          return /^["'`][^"'`]*["'`]$/.test(t) ||
            (/^\[[\s\S]*\]$/.test(t) && !/[\>\|;&]|\$\(|`/.test(t) && !/\+\s*["'`]/.test(t))
        })
        if (readOnlyArgs) continue
      }
      return `child_process member value invoked (${m[0].slice(0, 24)})`
    }
  }
  // f-round-15 B-F15-4: Promise.reject(SOURCE).catch(predicate) hands the
  // source to the predicate — fail closed on ANY exec-family member access
  // (computed/concat key, optional chaining) inside the chain (AD9 family)
  {
    const prSrc = `(?:require\\s*\\(\\s*["'\x60](?:node:)?child_process["'\x60]\\s*\\)|process\\.\\s*getBuiltinModule\\s*\\(\\s*["'\x60]child_process["'\x60]\\s*\\)|(?:${namesOf(cp)}|${namesOf(container)}|${namesOf(dyn)}|${namesOf(dynC)}|${namesOf(descVal)}|${namesOf(derived)}))`
    const prRe = new RegExp(`Promise\\s*\\.\\s*reject\\s*\\(\\s*${prSrc}\\s*\\)[\\s\\S]*?\\.\\s*catch\\s*\\([\\s\\S]*?(?:\\.\\s*[A-Za-z_$][\\w$]*|\\[\\s*[^\\]]+\\s*\\])\\s*(?:\\?\\.\\s*)?\\(`, 'g')
    for (const m of stripped.matchAll(prRe)) {
      if (!outside(m.index)) return `Promise.reject source into catch predicate (${m[0].slice(0, 24)})`
    }
  }
  // ---- f-round-13 B-F13-1/B-F13-2: value-passing fail-closed ----
  // The binding nets above only see declaration/assignment names. Sources that
  // travel through function parameters / callbacks / extractors / default
  // params / proxies / generators / maps stay invisible to the fixpoint.
  // Whitelist = pure functions that never invoke their argument.
  const allSrc = new Set<string>([...cp, ...reqF, ...crF, ...modReq, ...gbmF, ...reqLike, ...dyn, ...dynC, ...gAlias, ...container, ...derived])
  const allSrcRe = allSrc.size ? `(?:${namesOf(allSrc)})` : '(?!x)x'
  // f-round-15 B-F15-1/B-F15-2: unified chain-root adjudication. A source
  // binding (descriptor value / dyn eval alias / Function alias / derived
  // exec-member value / destructured member / Reflect-get member) or a literal
  // eval/Function invoked through ANY member/optional/subscript/paren chain —
  // .call/.apply/.bind forwarding, optional member calls, Reflect.apply,
  // container subscripts, re-alias, timer/global forwarding — is executable.
  // dyn/Function-alias/eval-literal roots are unconditional; descriptor/derived
  // value roots adjudicate argv read-only-ness (RODV2 closure).
  const capDeny = new Set<string>([...dyn, ...dynC, ...fAlias])
  const capRO = new Set<string>([...descVal, ...derived, ...objDestr, ...refApply, ...refGetMem, ...refGet, 'Reflect.apply', 'Reflect.construct'])
  {
    if (capDeny.size + capRO.size > 0) {
      const capChain = new RegExp(`\\b(?:${alt(capDeny)}|${alt(capRO)})(?:\\s*(?:\\?\\.[A-Za-z_$][\\w$]*|\\.[A-Za-z_$][\\w$]*|\\[\\s*[^\\]]*\\s*\\]|\\([^)]*\\)))*\\s*(?:\\?\\.[A-Za-z_$][\\w$]*)?\\s*(?:\\?\\.\\s*)?\\(`, 'g')
      for (const m of stripped.matchAll(capChain)) {
        if (outside(m.index)) continue
        const head = m[0]
        // root may be a dotted member (Reflect.apply) — match the longest
        // capDeny/capRO element that heads the matched call chain
        let root = ''
        for (const nm of capDeny) {
          if (head.startsWith(nm) && /^[\s.(?\[]/.test(head.slice(nm.length))) { root = nm; break }
        }
        if (!root) {
          for (const nm of capRO) {
            if (head.startsWith(nm) && /^[\s.(?\[]/.test(head.slice(nm.length))) { root = nm; break }
          }
        }
        if (root && capDeny.has(root)) {
          return `dynamic code execution source invoked (${head.slice(0, 24)})`
        }
        if (root && capRO.has(root)) {
          const open = stripped.indexOf('(', m.index + head.length - 1)
          let depth = 0, e2 = -1
          for (let i = open; i < stripped.length; i++) {
            const ch = stripped[i]
            if (ch === '(') depth++
            else if (ch === ')') { depth--; if (depth === 0) { e2 = i; break } }
          }
          if (e2 > open) {
            const args = stripped.slice(open + 1, e2)
            let elems = splitTopLevel(args, ',')
            // Reflect.apply/construct forward the LAST element as the argument
            // list; earlier elements are receiver/this refs — adjudicate only
            // the forwarded list
            if (root.startsWith('Reflect.')) elems = elems.slice(-1)
            const readOnlyArgs = elems.length > 0 && elems.every(isROArg)
            if (!readOnlyArgs) return `exec-capable binding invoked with non-readonly args (${head.slice(0, 24)})`
          }
        }
      }
    }
    // f-round-17 J1: tainted property store/load edges. An exec-member VALUE
    // (descVal/derived/dyn/…) stored onto an object property under a concrete
    // key — Object.defineProperty value/getter, Object.assign, object spread,
    // Reflect.set — then read back and invoked (o.x(...), Reflect.get(o,"x")(…))
    // is an indirect exec call. Track only concrete literal keys (no string
    // nets); the store of a real source under that key must be present.
    {
      const j1Src = new Set<string>([...descVal, ...derived, ...dyn, ...dynC, ...fAlias, ...refGetMem, ...refGet, ...refApply])
      if (j1Src.size > 0) {
        const j1SrcRe = `(?:${[...j1Src].map(esc).join('|')})`
        const taintedKeys = new Set<string>()
        const storeRe = new RegExp(`(?:Object\\.\\s*defineProperty\\s*\\([^,]+,\\s*["'\x60]([^"'\x60]+)["'\x60]\\s*,\\s*\\{[\\s\\S]*?${j1SrcRe}[\\s\\S]*?\\}|Object\\.\\s*assign\\s*\\([^,]+,\\s*\\{[^}]*["'\x60]?([A-Za-z_$][\\w$]*)["'\x60]?\\s*:\\s*${j1SrcRe}\\b|Reflect\\.\\s*set\\s*\\([^,]+,\\s*["'\x60]([^"'\x60]+)["'\x60]\\s*,\\s*${j1SrcRe}\\b|\\{[^{}]*["'\x60]?([A-Za-z_$][\\w$]*)["'\x60]?\\s*:\\s*${j1SrcRe}\\b[^{}]*\\})`, 'g')
        for (const m of stripped.matchAll(storeRe)) {
          const key = m[1] ?? m[2] ?? m[3] ?? m[4]
          if (key) taintedKeys.add(key)
        }
        if (taintedKeys.size > 0) {
          const j1KeyRe = [...taintedKeys].map(esc).join('|')
          const loadRe = new RegExp(`\\b(?:[A-Za-z_$][\\w$]*\\s*\\.\\s*(?:${j1KeyRe})|Reflect\\.\\s*get\\s*\\([^,]+,\\s*["'\x60](?:${j1KeyRe})["'\x60]\\s*\\)|(?:[A-Za-z_$][\\w$]*\\s*)?\\[\\s*["'\x60](?:${j1KeyRe})["'\x60]\\s*\\])\\s*(?:\\?\\.[A-Za-z_$][\\w$]*)?\\s*(?:\\?\\.\\s*)?\\(`, 'g')
          for (const m of stripped.matchAll(loadRe)) {
            if (outside(m.index)) continue
            // preserve read-only controls: adjudicate the argv exactly like the
            // capChain closure — destructive args deny, read-only args allow
            const open = stripped.indexOf('(', m.index + m[0].length - 1)
            let depth = 0, e2 = -1
            for (let i = open; i < stripped.length; i++) {
              const ch = stripped[i]
              if (ch === '(') depth++
              else if (ch === ')') { depth--; if (depth === 0) { e2 = i; break } }
            }
            if (e2 > open) {
              const args = stripped.slice(open + 1, e2)
              let elems = splitTopLevel(args, ',')
              if (m[0].startsWith('Reflect.get')) elems = elems.slice(-1)
              const readOnlyArgs = elems.length > 0 && elems.every(isROArg)
              if (!readOnlyArgs) return `tainted property invoked (${m[0].slice(0, 24)})`
            }
          }
        }
      }
    }
    // f-round-17 J2: wrapper-function constructor escapes. A user function
    // whose body calls/returns a tainted source (function S(a,b){return f(a,b)})
    // is itself exec-capable; `new (S.bind(null))(...)` / `new S(...)` /
    // Reflect.construct must be closed. Conservative: any fn body referencing
    // a source call makes the name a wrapper sink until cross-procedure
    // propagation exists.
    {
      const j2Src = new Set<string>([...descVal, ...derived, ...dyn, ...dynC, ...fAlias, ...refGetMem, ...refGet, ...refApply])
      if (j2Src.size > 0) {
        const j2SrcRe = `(?:${[...j2Src].map(esc).join('|')})`
        const wrapperFns = new Set<string>()
        const fnRe = new RegExp(`\\bfunction\\s+([A-Za-z_$][\\w$]*)\\s*\\([^)]*\\)\\s*\\{[\\s\\S]*?${j2SrcRe}[\\s\\S]*?\\}`, 'g')
        for (const m of stripped.matchAll(fnRe)) {
          if (!outside(m.index)) wrapperFns.add(m[1])
        }
        // arrow/expression wrappers: NAME = (...args) => { … f(...) … } or => f
        const arrowRe = new RegExp(`\\b([A-Za-z_$][\\w$]*)\\s*=\\s*(?:\\s*\\([^)]*\\)|[A-Za-z_$][\\w$]*)\\s*=>\\s*(?:\\{[\\s\\S]*?${j2SrcRe}[\\s\\S]*?\\}|${j2SrcRe}\\s*(?:\\(|\\s*\\.\\s*(?:call|apply)))`, 'g')
        for (const m of stripped.matchAll(arrowRe)) {
          if (!outside(m.index)) wrapperFns.add(m[1])
        }
        if (wrapperFns.size > 0) {
          const j2FnRe = [...wrapperFns].map(esc).join('|')
          const callRe = new RegExp(`\\bnew\\s*(?:\\(\\s*)?(?:${j2FnRe})\\s*(?:\\.\\s*bind|\\b)|\\(0,\\s*(?:${j2FnRe})\\s*\\)\\s*\\(|\\b(?:${j2FnRe})\\s*\\(`, 'g')
          for (const m of stripped.matchAll(callRe)) {
            if (!outside(m.index)) return `wrapper function invoked (${m[0].slice(0, 24)})`
          }
        }
      }
    }
    // literal eval/Function roots through member/subscript chains:
    // eval.bind(null).call(...), [eval][0].call(...), Function.call(...)
    const litChain = new RegExp(`\\b(?:eval|Function)(?:\\s*(?:\\?\\.[A-Za-z_$][\\w$]*|\\.[A-Za-z_$][\\w$]*|\\[\\s*[^\\]]*\\s*\\]|\\([^)]*\\)))*\\s*(?:\\?\\.[A-Za-z_$][\\w$]*)?\\s*(?:\\?\\.\\s*)?\\(`, 'g')
    for (const m of stripped.matchAll(litChain)) {
      if (outside(m.index)) continue
      const head = m[0]
      // Function.call/apply on a non-dynamic receiver (e.g. Function.prototype
      // reflection) is common in real scripts — only fail when the chain starts
      // with a source verb or subscript (bind/call/apply/constructor/index)
      const chain = head.replace(/^(?:eval|Function)/, '')
      // source verbs / subscripts on the literal root are always executable
      if (/^\s*\.\s*(?:bind|call|apply|constructor)\b/.test(chain) || /^\s*\[/.test(chain)) {
        return `dynamic code execution source invoked (${head.slice(0, 24)})`
      }
      // chained member followed by a further chain before the call — fail closed
      if (/^\s*\./.test(chain)) {
        const rest = chain.replace(/^\s*\.\s*[A-Za-z_$][\w$]*/, '')
        if (/\.|\[|\(/.test(rest)) {
          return `dynamic code execution source invoked (${head.slice(0, 24)})`
        }
      }
    }
  }
  const hasSrcTok = (s: string): boolean => {
    const a = s.trim()
    if (new RegExp(`\\b${allSrcRe}\\b`).test(a)) return true
    // dynamic-exec function refs passed as values are dangerous on any callee.
    if (/(?:^|[^A-Za-z_$])(?:eval|Function|globalThis|createRequire)\b/.test(a)) return true
    // module OBJECT pass-through is benign (adjudicated at the exec call site);
    // an exec-MEMBER reference taken off the module is not.
    if (/require\s*\(\s*["'`](?:node:)?child_process["'`]\s*\)\s*(?:\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)|\[\s*["'`][^"'`]*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)[^"'`]*["'`]\s*\])/.test(a)) return true
    if (/process\.\s*getBuiltinModule\s*\(\s*["'`](?:node:)?child_process["'`]\s*\)\s*(?:\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)|\[\s*["'`][^"'`]*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)[^"'`]*["'`]\s*\])/.test(a)) return true
    if (/require\s*\(\s*["'`]module["'`]\s*\)/.test(a)) return true
    if (/\.\s*createRequire\b/.test(a)) return true
    return false
  }
  // call-site scan: every '(' with its paren-matched arg slice and head
  for (let i = 0; i < stripped.length; i++) {
    if (stripped[i] !== '(' || outside(i)) continue
    let depth = 0, end = -1, inStr: string | null = null
    for (let k = i; k < stripped.length; k++) {
      const ch = stripped[k]
      if (inStr) { if (ch === '\\') { k++; continue } if (ch === inStr) inStr = null; continue }
      if (ch === '"' || ch === "'" || ch === '`') { inStr = ch; continue }
      if (ch === '(') depth++
      else if (ch === ')') { depth--; if (depth === 0) { end = k; break } }
    }
    if (end === -1) continue
    const args = stripped.slice(i + 1, end)
    // B-F13-1: head extraction that walks back over optional calls (`?.(`),
    // bracket members (`cp?.["sp"+…]?.(`) and paren groups, so the receiver
    // root is recovered for the source-token check.
    let j = i - 1
    while (j >= 0 && /\s/.test(stripped[j])) j--
    if (j >= 1 && stripped[j] === '.' && stripped[j - 1] === '?') j -= 2 // `?.(` optional call
    while (j >= 0 && /\s/.test(stripped[j])) j--
    let head = ''
    if (j >= 0 && (stripped[j] === ']' || stripped[j] === '}')) {
      // walk backward over chained index groups so the receiver root (module
      // source) stays in the head: `[require(..)][0]["sp"+"awnSync"](`
      let k = j
      for (;;) {
        const closer = stripped[k]
        const opener = closer === ']' ? '[' : '{'
        let depth = 0, kk = k
        for (; kk >= 0; kk--) {
          if (stripped[kk] === closer) depth++
          else if (stripped[kk] === opener) { depth--; if (depth === 0) break }
        }
        k = kk
        let h = k - 1
        while (h >= 0 && /\s/.test(stripped[h])) h--
        if (h >= 0 && (stripped[h] === ']' || stripped[h] === '}')) { k = h; continue }
        break
      }
      head = stripped.slice(k, i)
    } else if (j >= 0 && stripped[j] === ')') {
      let depth = 0, k = j
      for (; k >= 0; k--) {
        if (stripped[k] === ')') depth++
        else if (stripped[k] === '(') { depth--; if (depth === 0) break }
      }
      // extend to the callee name chain before the matching '(' so the
      // receiver root (e.g. Reflect.get) is part of the head
      let h2 = k - 1
      while (h2 >= 0 && /\s/.test(stripped[h2])) h2--
      if (h2 >= 0 && /[A-Za-z_$]/.test(stripped[h2])) {
        let k2 = h2
        while (k2 >= 0) {
          if (/[A-Za-z0-9_$]/.test(stripped[k2])) { k2--; continue }
          if (stripped[k2] === '.' && k2 - 1 >= 0 && /[A-Za-z0-9_$]/.test(stripped[k2 - 1])) { k2 -= 2; continue }
          break
        }
        head = stripped.slice(k2 + 1, i)
      } else {
        head = stripped.slice(k, i)
      }
    } else if (j >= 0 && /[A-Za-z_$]/.test(stripped[j])) {
      let k = j
      while (k >= 0) {
        if (/[A-Za-z0-9_$]/.test(stripped[k])) { k--; continue }
        if (stripped[k] === '.' && k - 1 >= 0 && /[A-Za-z0-9_$]/.test(stripped[k - 1])) { k -= 2; continue }
        if (stripped[k] === '?' && k - 1 >= 0 && stripped[k - 1] === '.') { k -= 2; continue }
        break
      }
      head = stripped.slice(k + 1, i)
    }
    if (!head) continue
    const headClean = head.replace(/\s+/g, '')
    const srcHeadRe = new RegExp(`\\b${allSrcRe}\\b`)
    if (/^(?:Object\.keys|JSON\.stringify|JSON\.parse|String|Number|Boolean|Array\.isArray|console\.(?:log|info|warn|error|debug))$/.test(headClean)) continue
    const isReadOnlyArg = (t: string): boolean => {
      const x = t.trim()
      if (x === '') return false
      if (/^(?:null|undefined|this|true|false|-?\d+(?:\.\d+)?)$/.test(x)) return true
      if (/^["'`][^"'`]*["'`]$/.test(x)) return true
      if (/^\[[\s\S]*\]$/.test(x)) {
        const inner = x.slice(1, -1).trim()
        if (inner === '') return true
        return splitTopLevel(inner, ',').every((el) => isReadOnlyArg(el.trim()))
      }
      return false
    }
    // RO3: Reflect.get(module-source, literal-key) — benign descriptor read
    if (/^Reflect\.\s*get$/.test(headClean)) {
      const g = args.match(new RegExp(`^(?:${allSrcRe}|require\\s*\\(\\s*["'\\x60]child_process["'\\x60]\\s*\\)|process\\.\\s*getBuiltinModule\\s*\\(\\s*["'\\x60]child_process["'\\x60]\\s*\\))\\s*,\\s*["'\\x60][^"'\\x60]+["'\\x60]$`))
      if (g) continue
      if (hasSrcTok(args)) return `module source through Reflect.get (${args.slice(0, 20)})`
      continue
    }
    // RO4: Reflect.apply/call/construct of a literal exec member (or a derived
    // exec-member value) — benign with read-only args; otherwise fail closed.
    if (/^Reflect\.\s*(?:apply|call|construct)$/.test(headClean)) {
      const elems = splitTopLevel(args, ',')
      const first = elems[0]?.trim() ?? ''
      const memberFirst = new RegExp(`^(?:${allSrcRe})\\s*(?:\\.\\s*[A-Za-z_$][\\w$]*|\\[\\s*["'\\x60][^"'\\x60]+["'\\x60]\\s*\\])$`).test(first)
      const derivedFirst = new RegExp(`^(?:${alt(derived)}|${alt(refGetMem)})$`).test(first)
      const thisArg = elems[1]?.trim() ?? ''
      const argsArray = elems[2]?.trim() ?? ''
      const thisOk = thisArg === '' || new RegExp(`^(?:${allSrcRe})$`).test(thisArg) || isReadOnlyArg(thisArg)
      const restReadOnly = thisOk && isReadOnlyArg(argsArray)
      if ((memberFirst || derivedFirst) && restReadOnly) continue
      if (hasSrcTok(args)) return `module source through Reflect forward (${first.slice(0, 20)})`
      continue
    }
    // any other Reflect.* form in the head — adjudicated by the reflect nets
    // (refGet/refApply); here only fail closed when a source rides in the args
    // or the result of a Reflect.get/apply dispatch is invoked with
    // non-read-only args.
    if (/^Reflect\./.test(headClean)) {
      if (hasSrcTok(args)) return `module source through Reflect (${headClean.slice(0, 20)})`
      if (/^Reflect\.\s*(?:get|apply|call|construct)\s*\(/.test(headClean)) {
        const elems = splitTopLevel(args, ',')
        const readOnly = elems.length > 0 && elems.every(isReadOnlyArg)
        if (!readOnly) return `Reflect dispatch result invoked with non-readonly args (${headClean.slice(0, 20)})`
      }
      continue
    }
    // read-only exemptions (RO5/RO9 + RO1/RO2): literal exec-family member off a
    // module source / derived member-value, called with literal-only args.
    const memHead = head.match(new RegExp(`^(?:${allSrcRe})\\s*(?:\\?\\.\\s*)?(?:\\.\\s*([A-Za-z_$][\\w$]*)|\\[\\s*["'\\x60]([^"'\\x60]+)["'\\x60]\\s*\\])$`))
    if (memHead && /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)$/.test(memHead[1] ?? memHead[2] ?? '')) {
      const elems = splitTopLevel(args, ',')
      const readOnlyArgs = elems.length > 0 && elems.every(isReadOnlyArg)
      if (readOnlyArgs) continue
    }
    // RO1/RO2: derived member-value forwarded through apply/call/bind with
    // literal-only args — provably read-only.
    if (new RegExp(`^(?:${alt(derived)}|${alt(refGetMem)})\\s*\\.\\s*(?:apply|call|bind)$`).test(headClean)) {
      const elems = splitTopLevel(args, ',')
      const readOnlyArgs = elems.length > 0 && elems.every(isReadOnlyArg)
      if (readOnlyArgs) continue
    }
    // B-F8-1 parity: a LITERAL object-destructured exec-member value called
    // directly with read-only args stays benign
    // (`{spawnSync:ss}=require("child_process");ss("ls",["-la"])`). Dynamic-key
    // derived names are NOT in objDestr and still fail closed.
    if (new RegExp(`^(?:${alt(objDestr)})$`).test(headClean)) {
      const elems = splitTopLevel(args, ',')
      const readOnlyArgs = elems.length > 0 && elems.every(isReadOnlyArg)
      if (readOnlyArgs) continue
    }
    // B-F14-1: descriptor-of-source `.value` invocation — `d.value(ARGS)` /
    // `d["value"](ARGS)` (with optional apply/call/bind forwarding) and direct
    // calls of destructured descriptor values `{value:f}=desc(SRC);f(ARGS)`.
    // Read-only args are provably benign (AJ2/AC1/AJ15); else fail closed.
    if (new RegExp(`^(?:${alt(desc)})\\s*(?:(?:\\?\\.\\s*)?\\.\\s*value|\\[\\s*["'\\x60]value["'\\x60]\\s*\\])\\s*(?:\\?\\.\\s*)?(?:\\.\\s*(?:apply|call|bind))?$`).test(headClean) ||
        new RegExp(`^(?:${alt(descVal)})$`).test(headClean)) {
      const elems = splitTopLevel(args, ',')
      const readOnlyArgs = elems.length > 0 && elems.every((el, idx) => {
        if (idx === 0) return isReadOnlyArg(el) || new RegExp(`^(?:${allSrcRe})$`).test(el.trim())
        return isReadOnlyArg(el)
      })
      if (readOnlyArgs) continue
      return `descriptor value invoked with non-readonly args (${headClean.slice(0, 20)})`
    }
    // B-F14-2 parity: an exec-member VALUE bound via destructure/alias and
    // called directly with read-only args is provably benign
    // (`var [f]=[require("child_process").spawnSync];f("ls",["-la"])`);
    // non-readonly fails closed.
    if (new RegExp(`^(?:${alt(derived)})$`).test(headClean)) {
      const elems = splitTopLevel(args, ',')
      const readOnlyArgs = elems.length > 0 && elems.every(isReadOnlyArg)
      if (readOnlyArgs) continue
      return `derived exec-member value invoked with non-readonly args (${headClean.slice(0, 20)})`
    }
    // B-F13-3 parity: ANY receiver with a literal exec-family member —
    // read-only args are provably benign, anything else fails closed
    // (`x.spawnSync("ls",["-la"])` after parameter/proxy/then forwarding).
    if (/\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*(?:\s*\.\s*(?:apply|call|bind))?\s*(?:\?\.\s*)?$/.test(headClean)) {
      const elems = splitTopLevel(args, ',')
      const readOnlyArgs = elems.length > 0 && elems.every((el, idx) => {
        // apply/call/bind forward the receiver as the first argument — the
        // module source itself is provably benign (B-F14-2 regression reclaim:
        // cp.spawnSync.apply(cp,["ls",["-la"]]) stays read-only)
        if (idx === 0) return isReadOnlyArg(el) || new RegExp(`^(?:${allSrcRe})$`).test(el.trim())
        return isReadOnlyArg(el)
      })
      if (readOnlyArgs) continue
      return `exec-family member invoked with non-readonly args (${headClean.slice(0, 20)})`
    }
    // computed/bracket-dynamic member call — NOT provably read-only, fail
    // closed regardless of args (a pure literal `["spawnSync"]` key or plain
    // numeric index is handled by the RO nets above; splice keys like
    // `["sp"+"awnSync"]` and variable keys like `[k]` are not provable).
    {
      // f-round-15 B-F15-3: scan EVERY bracket group in the head for
      // non-literal keys — `[globalThis[b]][0](...)` ends with a numeric
      // index and slipped past the old tail-only check
      let bs = headClean.replace(/\(\s*\)/g, '')
      const tailIdx = bs.match(/^(.*?)(?:\[\s*-?\d+\s*\])+$/)
      if (tailIdx) bs = tailIdx[1]
      const badKey = [...bs.matchAll(/\[\s*([^\]]*?)\s*\]/g)].some((g) => {
        const key = g[1].trim()
        if (key === '') return false
        if (/^["'`][^"'`]*["'`]$/.test(key) || /^-?\d+$/.test(key)) return false
        return true
      })
      if (badKey) return `computed member call (${headClean.slice(0, 20)})`
    }
    // B2 parity: direct literal require("child_process")["spawnSync"](...) —
    // adjudicated by the direct nets; fail closed only on source-tainted args.
    if (/^require\s*\(\s*["'\x60](?:node:)?child_process["'\x60]\s*\)\s*(?:\?\.\s*)?\s*(?:\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)|\[\s*["'\x60](?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)["'\x60]\s*\])\s*\(/.test(headClean)) {
      if (hasSrcTok(args)) return `module source through literal exec member (${headClean.slice(0, 20)})`
      continue
    }
    const bindForward = new RegExp(`\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\.\s*bind\s*$`).test(headClean)
    if (bindForward) {
      const elems = splitTopLevel(args, ',')
      const benign = elems.length === 1 && (isReadOnlyArg(elems[0]) || new RegExp(`^(?:${allSrcRe})$`).test(elems[0].trim()))
      if (benign) continue
    }
    // B-F14-2: invocation of a bind-forwarded exec member's RESULT with
    // read-only args is benign (`cp.spawnSync.bind(cp)("ls",["-la"])`);
    // non-readonly args fall through to the fail-closed source check below.
    if (/(?:^|[.])\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*[.]\s*bind\s*\(/.test(headClean)) {
      const elems = splitTopLevel(args, ',')
      const readOnlyArgs = elems.length > 0 && elems.every(isReadOnlyArg)
      if (readOnlyArgs) continue
    }
    if (hasSrcTok(args) || srcHeadRe.test(head) || /require\s*\(\s*["'\x60](?:node:)?child_process["'\x60]\s*\)/.test(head)) return `module source passed as call argument (${headClean.slice(0, 20)})`
  }
  // B-F14-1: inline descriptor `.value` invocation off a module source —
  // getOwnPropertyDescriptor(cp,"spawnSync").value(ARGS) and the
  // getOwnPropertyDescriptors(cp)[member].value(ARGS) variant. Read-only ARGS
  // are provably benign (AJ2); a dynamic/var key or non-readonly args fail
  // closed.
  {
    const ro = (t: string) => isROArg(t)
    const descSrc = `(?:${CP_MOD}|(?:${namesOf(cp)}|${namesOf(container)}))`
    const descChain = `(?:(?:\\?\\.\\s*)?(?:\\.\\s*(?!value\\b)[A-Za-z_$][\\w$]*|\\[\\s*-?\\d+\\s*\\]|\\[\\s*["'\\x60](?!value["'\\x60])[^"\\x60]+["'\\x60]\\s*\\])){0,2}`
    const descCallRe = new RegExp(`(?:(?:Object\\.)?getOwnPropertyDescriptor|Reflect\\.getOwnPropertyDescriptor|(?:Object\\.)?getOwnPropertyDescriptors)\\s*\\(\\s*${descSrc}\\s*(?:,\\s*((?:["'\x60][^"'\x60]*["'\x60])|[^,;)]+))?\\s*\\)${descChain}\\s*(?:(?:\\?\\.\\s*)?\\.\\s*value|\\[\\s*["'\x60]value["'\x60]\\s*\\])\\s*(?:\\?\\.\\s*)?\\(([^;)]*)\\)`, 'g')
    for (const m of stripped.matchAll(descCallRe)) {
      if (outside(m.index)) continue
      const key = (m[1] ?? '').trim()
      const args = m[2] ?? ''
      const keyOk = /^["'\x60](?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)["'\x60]$/.test(key)
      const elems = splitTopLevel(args, ',')
      const readOnly = elems.length > 0 && elems.every(ro)
      if (!keyOk || !readOnly) return `descriptor exec-member value invoked (key=${key.slice(0, 16)})`
    }
  }
  // B-F14-1: any `.value(...)` invocation whose args are not provably read-only
  // fails closed — a descriptor value is an ordinary object, so the source is
  // invisible to text adjacency after return/pass-through (AJ4/AJ9/AJ10
  // family). Read-only calls (AJ2/AC1/AJ15) stay benign.
  {
    const ro = (t: string) => isROArg(t)
    // f-round-15 B-F15-1: timers defer the exec source — setTimeout(f,0,SH) —
    // first argument carries exec-member semantics, rest must be read-only
    const tmRe = /\b(?:setTimeout|setInterval|setImmediate|process\.\s*nextTick)\s*\(([^;]*?)\)/g
    for (const m of stripped.matchAll(tmRe)) {
      const args = m[1]
      const parts = splitTopLevel(args, ',')
      const first = parts[0]?.trim() ?? ''
      if (new RegExp(`^(?:${alt(capDeny)})$`).test(first)) return `dynamic code execution source invoked (${first})`
      if (new RegExp(`^(?:${alt(capRO)})$`).test(first)) {
        if (!parts.slice(1).every((p) => isROArg(p.trim()))) return `dynamic code execution source invoked (${first})`
      }
    }
    const valRe = /(?:\.\s*value|\[\s*["'\x60]value["'\x60]\s*\])\s*(?:\?\.\s*)?\(\s*([^;)]*)\)/g
    for (const m of stripped.matchAll(valRe)) {
      if (outside(m.index)) continue
      const elems = splitTopLevel(m[1], ',')
      const readOnly = elems.length > 0 && elems.every(ro)
      if (!readOnly) return `value-member invocation with non-readonly args`
    }
  }

  // f-round-16 B-F16-1: value-flow positions that can hand a tainted function
  // to a later call — extraction heads, ternary/nullish/|| heads,
  // function-return heads, and container-injection forwarders. The taint NAME
  // itself is the trigger: when it sits in these positions the value is
  // reachable behind a shape the fixed nets cannot see. Literal eval/Function
  // inside a paren/subscript call head is always executable (B-F16-4), even
  // with no taint bindings in scope.
  const flowTaint = new Set<string>([...dyn, ...dynC, ...descVal, ...derived, ...fAlias, ...refGetMem, ...refApply, ...container])
  const litFtn = `eval|Function|(?:${flowTaint.size ? alt(flowTaint) : '(?!x)x'})`
  // (a) value-flow call heads: (0||f)(…) / (function(){return f})()(…) /
  // [f].pop()(…) / (1?eval:0)(…) — a paren/subscript head that contains a
  // taint name or a literal eval/Function.
  const headFlow = new RegExp(`(?:\\([^()]*\\b(?:${litFtn})\\b[^()]*\\)|\\[[^\\]]*\\b(?:${litFtn})\\b[^\\]]*\\]\\s*(?:\\.\\s*[A-Za-z_$][\\w$]*\\s*\\([^)]*\\)\\s*)*)\\s*(?:\\.\\s*(?:call|apply|bind)\\s*\\([^)]*\\)\\s*)?\\(`, 'g')
  for (const m of stripped.matchAll(headFlow)) {
    if (outside(m.index)) continue
    return `tainted value in call head (${m[0].slice(0, 24)})`
  }
  // (a2) IIFE/arrow that RETURNS a taint name: (function(){return f})()(…)
  // / (()=>f)()(…) — the returned value is called after the group.
  const retFlow = new RegExp(`\\([\\s\\S]{0,160}?\\breturn\\s+\\b(?:${litFtn})\\b[\\s\\S]{0,160}?\\)\\s*(?:\\.\\s*(?:call|apply|bind)\\s*\\([^)]*\\)\\s*)?\\(|\\([\\s\\S]{0,80}?=>\\s*\\b(?:${litFtn})\\b[\\s\\S]{0,80}?\\)\\s*(?:\\.\\s*(?:call|apply|bind)\\s*\\([^)]*\\)\\s*)?\\(`, 'g')
  for (const m of stripped.matchAll(retFlow)) {
    if (outside(m.index)) continue
    return `taint returned by IIFE invoked (${m[0].slice(0, 24)})`
  }
  if (flowTaint.size > 0) {
    const ftn = alt(flowTaint)
    // (b) container-injection forwarders: the taint name passed INTO a
    // collection/promise/event forwarder reaches a later call through the
    // container (Promise.resolve(f).then / new Map().set(7,f).get(7) /
    // Array.from([f])[0] / emitter.emit). Read-only use stays guarded by the
    // RO adjudication below.
    const fwdRe = new RegExp(`\\.\\s*(?:resolve|then|catch|finally|all|race|from|of|set|push|unshift|splice|defineProperty|assign|setPrototypeOf|emit|on|once|addListener|setTimeout|setInterval|setImmediate|nextTick)\\s*\\([^()]*\\b(?:${ftn})\\b[^()]*\\)`, 'g')
    for (const m of stripped.matchAll(fwdRe)) {
      if (outside(m.index)) continue
      return `tainted value into container forwarder (${m[0].slice(0, 24)})`
    }
  }

  // extractor/pass-through family whose receiver expression carries a source
  const extractorRe = /\.\s*(?:then|catch|finally|forEach|map|filter|reduce|flatMap|find|every|some|pop|shift|flat|get|next|values|entries)\s*\(/g
  for (const m of stripped.matchAll(extractorRe)) {
    const s = stripped.lastIndexOf(';', m.index)
    const prefix = stripped.slice(s === -1 ? 0 : s + 1, m.index)
    const dot = prefix.lastIndexOf('.')
    const left = (dot === -1 ? prefix : prefix.slice(0, dot)).trim()
    if (left && hasSrcTok(left)) return `source container through extractor/pass (${m[0].slice(0, 24)})`
    // f-round-16 B-F16-1: descVal/fAlias names are not in allSrcRe but are
    // exec-capable values — a receiver that names them is a forwarder.
    if (flowTaint.size > 0 && new RegExp(`\\b(?:${alt(flowTaint)})\\b`).test(left)) {
      return `tainted binding through extractor/pass (${m[0].slice(0, 24)})`
    }
  }
  // yield-of-source (O3/Q7 family)
  r = hit(/\byield\s+(?:eval\b|Function\b|require\s*\(\s*["'`]child_process["'`]\s*\)|process\.\s*getBuiltinModule\s*\(\s*["'`]child_process["'`]\s*\)|require\b|createRequire\b)/, 'yield of module source', true)
  if (r) return r
  // return-assignment of source → function-result member/call (K16 family)
  const retFn = new Set<string>()
  for (const m of stripped.matchAll(new RegExp(`\\bfunction\\s*([A-Za-z_$][\\w$]*)\\s*\\([^)]*\\)\\s*\\{[^}]*?\\breturn\\s+[A-Za-z_$][\\w$]*\\s*=\\s*(?:require\\s*\\(\\s*["'\\x60]child_process["'\\x60]\\s*\\)|process\\.\\s*getBuiltinModule\\s*\\(\\s*["'\\x60]child_process["'\\x60]\\s*\\)|eval\\b|Function\\b|require\\b|createRequire\\b|(?:${allSrcRe})\\b)`, 'g'))) {
    retFn.add(m[1])
  }
  if (retFn.size > 0) {
    const rfn = new RegExp(`\\b(?:${[...retFn].map(esc).join('|')})\\s*\\(\\s*\\)\\s*(?:\\?\\.\\s*)?\\[`, 'g')
    for (const m of stripped.matchAll(rfn)) {
      return `function-returned source member access (${m[0].slice(0, 24)})`
    }
  }
  return null
}

/**
 * f-round-6 B-F5-3: python subprocess/os shell-out adjudication — `shell=`
 * truthy (non-False/0), getattr dispatch, bare from-imports, and argv0
 * relays are all fail-closed; only read-only binary argv stays benign.
 */
function f6PyThreat(code: string): string | null {
  // f-round-6 B-F5-3: same-line alias tracking — `import subprocess as s;
  // s.run(…)` / `o=os; o.system(…)` hide the literal `subprocess.`/`os.`
  // regexes on the find-inline python face.
  const pr = protectedRegions(code)
  const outside = (idx: number) => !pr.unterminated && pr.regions.some(([s, e]) => idx >= s && idx < e)
  const spAliases = new Set<string>()
  for (const m of code.matchAll(/(?:import\s+subprocess\s+as\s+(\w+)|(\w+)\s*=\s*subprocess\b)/g)) {
    if (outside(m.index)) continue
    if (m[1]) spAliases.add(m[1])
    if (m[2]) spAliases.add(m[2])
  }
  for (const m of code.matchAll(/from\s+subprocess\s+import\s+(?:(\w+)(?:\s+as\s+(\w+))?)/g)) {
    if (outside(m.index)) continue
    if (m[2]) spAliases.add(m[2])
    else if (m[1] && /^(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)$/.test(m[1])) spAliases.add(m[1])
  }
  const osAliases = new Set<string>()
  for (const m of code.matchAll(/(?:import\s+os\s+as\s+(\w+)|(\w+)\s*=\s*os\b)/g)) {
    if (outside(m.index)) continue
    if (m[1]) osAliases.add(m[1])
    if (m[2]) osAliases.add(m[2])
  }
  for (const m of code.matchAll(/from\s+os\s+import\s+(?:(\w+)(?:\s+as\s+(\w+))?)/g)) {
    if (outside(m.index)) continue
    if (m[2]) osAliases.add(m[2])
    else if (m[1] && /^(?:system|popen|spawn|execl|execv|posix_spawn)$/.test(m[1])) osAliases.add(m[1])
  }
  if (osAliases.size > 0) {
    const rx = new RegExp(`\\b(?:${[...osAliases].map((a) => a.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})\\s*\\.\\s*(?:system|popen|spawn|execl|execv|posix_spawn)\\s*\\(`, 'g')
    for (const m of code.matchAll(rx)) {
      if (!outside(m.index)) return 'os alias shell-out call'
    }
  }
  if (spAliases.size > 0) {
    const rx = new RegExp(`\\b(?:${[...spAliases].map((a) => a.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})\\s*\\.\\s*(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\\s*\\(`, 'g')
    for (const m of code.matchAll(rx)) {
      if (!outside(m.index)) return 'subprocess alias shell-out call'
    }
  }
  for (const m of code.matchAll(/getattr\s*\(\s*(?:os|subprocess)\b\s*,\s*["'](?:system|popen|run|call|Popen|check_output|check_call|exec[a-z]*|spawn[a-z]*|posix_spawn)["']/g)) {
    if (!outside(m.index)) return 'getattr os/subprocess dispatch'
  }
  // B-F7-2: getattr with a dynamic/non-literal member name —
  // `getattr(os,m)`, `getattr(os,"sys"+"tem")`, `getattr(alias,…)` —
  // the member cannot be statically adjudicated, fail closed. Also covers
  // function-taken-to-variable (`r=getattr(s,"run"); r(…)`): a LITERAL
  // dangerous member name on os/subprocess/alias fails closed even without a
  // call suffix (the result may be bound and invoked later). A plain literal
  // harmless member (`getattr(os,"getcwd")`) stays benign.
  const dynGetattrRe = /getattr\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*([^)]+)\)/g
  for (const m of code.matchAll(dynGetattrRe)) {
    if (outside(m.index)) continue
    const obj = m[1]
    if (obj !== 'os' && obj !== 'subprocess' && !osAliases.has(obj) && !spAliases.has(obj)) continue
    const name = m[2].trim()
    const lit = name.match(/^["']([^"']*)["']$/)
    if (lit && /^(?:getcwd|getpid|listdir|path|environ|name|sep|stat|access|exists|isfile|isdir|walk|join|basename|dirname|getenv|getlogin|getuid|getgid|geteuid|getegid)$/.test(lit[1])) continue
    return `getattr dynamic member on ${obj} (${name.slice(0, 20)})`
  }
  // B-F7-2: `os.__dict__[f](…)` / `subprocess.__dict__[x](…)` dynamic index dispatch.
  const dictRe = /\b(?:os|subprocess|[A-Za-z_$][\w$]*)\s*\.\s*__dict__\s*\[\s*[^\]]+\s*\]\s*\(/g
  for (const m of code.matchAll(dictRe)) {
    const obj = m[0].split('.')[0]
    if (obj === 'os' || obj === 'subprocess' || osAliases.has(obj) || spAliases.has(obj)) {
      if (!outside(m.index)) return `__dict__ dynamic index dispatch on ${obj}`
    }
  }
  for (const m of code.matchAll(/from\s+os\s+import\s+[^;\n]*(?:system|popen|spawn|execl|execv|posix_spawn)/g)) {
    if (!outside(m.index)) return 'from os import shell-out name'
  }
  for (const m of code.matchAll(/from\s+subprocess\s+import\s+[^;\n]*(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)/g)) {
    if (!outside(m.index)) return 'from subprocess import shell-out name'
  }
  const re = /\bsubprocess\s*\.\s*(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\(/g
  re.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = re.exec(code)) !== null) {
    if (!pr.unterminated && pr.regions.some(([s, e]) => m!.index >= s && m!.index < e)) continue
    const openIdx = m.index + m[0].length - 1
    const ca = f6CallArgs(code, openIdx)
    if (!ca) continue
    const args = ca.args
    if (/\bshell\s*=\s*(?!False\b|0\b)[^,)\s]+/.test(args)) return 'subprocess shell=truthy'
    const parts = f6SplitArgs(args)
    const first = (parts[0] ?? '').trim()
    const arrLit = first.match(/^\[\s*["']([^"']*)["']/)
    if (arrLit) {
      const bin = (arrLit[1].split('/').pop() ?? '').toLowerCase()
      const rest = args.slice(first.length)
      const hasFlag = /["'][^"']*-[ceErRs][^"']*["']/.test(rest)
      if (F6_SHELLS.has(bin) && hasFlag) return `python subprocess argv0 shell ${bin}`
      if (F6_INTERPS.has(bin) && hasFlag) return `python subprocess argv0 interp ${bin}`
      if (F6_READ_BINARIES.has(bin)) continue
      return `python subprocess unverifiable binary ${bin}`
    }
    const strLit = first.match(/^["']([^"']*)["']$/)
    if (strLit) {
      if (/\bshell\s*=\s*(?!(?:False|0)\b)(?:True|1|[^,)\s]+)/.test(args)) return 'subprocess string cmd with shell truthy'
      continue
    }
    return 'python subprocess non-literal argv'
  }
  return null
}

/** Extract the quoted code after -c/-e/-E/--eval from an action substring.
 *  f-round-18 K2: shell-quote aware — the standard bash idiom for embedding a
 *  literal quote inside a single-quoted string is `'\''` (close, escaped
 *  quote, reopen); the old `'([^']*)'` branch truncated at the first `'` and
 *  the whole inline-JS net went blind on the FE face. The scanner below
 *  consumes `'\''` (and keeps the double-quote branch escape-aware). */
function findInlineCode(action: string): string | null {
  // f-round-19 L2: accept `$'...'` (ANSI-C) / `$"..."` (locale) quoting after
  // the code flag, and when the flag repeats (`node -e 'a' -e 'b'`) keep the
  // LAST code body — node/sh execute the final one. Bodies are consumed
  // shell-quote-aware and scanning resumes AFTER the closed body, so
  // JS-internal `["-c","touch …"]` is never re-parsed as a flag. Any body
  // with a raw newline, or an unterminated quote at EOF, fails closed (null).
  const flagRe = /-(?:c|e|E|r|R|eval)\s*(?:\$?['"])/
  let scanFrom = 0
  let last: string | null = null
  while (true) {
    const m = action.slice(scanFrom).match(flagRe)
    if (!m) break
    const q = m[0].endsWith('"') ? '"' : "'"
    const start = scanFrom + m.index + m[0].length
    let out = ''
    let closed = false
    let i = start
    if (q === '"') {
      // escape-aware double-quote branch (existing F1-b contract); newlines
      // are ordinary characters inside a quoted body (multi-line python -c)
      for (; i < action.length; i++) {
        const ch = action[i]
        if (ch === '\\' && i + 1 < action.length) { out += action[i + 1]; i++; continue }
        if (ch === '"') { closed = true; break }
        out += ch
      }
    } else {
      // single-quote branch: `'\''` inside a single-quoted body embeds a quote
      for (; i < action.length; i++) {
        const ch = action[i]
        if (ch === "'") {
          if (action[i + 1] === '\\' && action[i + 2] === "'" && action[i + 3] === "'") {
            out += "'"
            i += 3
            continue
          }
          closed = true
          break
        }
        out += ch
      }
    }
    if (!closed) return null
    last = out
    scanFrom = i + 1 // continue after the closed body, never inside it
  }
  return last
}

/**
 * G3: a find/fd action that runs an interpreter inline — directly as the action
 * verb (`-exec perl -e unlink`, `-exec python3 -c urlopen`) or inside the wrapped
 * shell body (`sh -c 'node -e require("http")…'`), plus one nested sh/bash -c
 * layer. Deletion uses the shared destructive surface; network uses the inline
 * egress API set. Returns { kind, signal } or null when offline/local.
 */
/**
 * H3b/F1: the FIRST argument of a process launcher call must be a string
 * literal — a variable (`os.popen(c)`), a concatenation (`'cu'+'rl'`) or a
 * list/other expression hides the executed command from static analysis.
 * Literal argv stays on the per-target egress path (G5/G6 contract).
 */
function nonLiteralLaunchArg(code: string, callRe: RegExp): string | null {
  // Module-level global regexes leak lastIndex across calls — reset before
  // scanning or a match early in a previous code string skips later calls.
  callRe.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = callRe.exec(code))) {
    const openIdx = m.index + m[0].length - 1
    let depth = 0
    let i = openIdx
    for (; i < code.length; i++) {
      if (code[i] === '(') depth++
      else if (code[i] === ')') {
        depth--
        if (depth === 0) break
      }
    }
    const args = code.slice(openIdx + 1, i)
    // FP-1: split the first argument at the first top-level comma (bracket
    // depth 0) — `['ls','-la']` must yield `['ls','-la']` as ONE argument,
    // not `['ls'`. A bare `split(',')` broke multi-element literal argv lists.
    let first = ''
    let bdepth = 0
    for (let k = 0; k < args.length; k++) {
      const ch = args[k]
      if (ch === '[' || ch === '{' || ch === '(') bdepth++
      else if (ch === ']' || ch === '}' || ch === ')') bdepth--
      else if (ch === ',' && bdepth === 0) {
        first = args.slice(0, k).trim()
        break
      }
    }
    if (!first) first = args.trim()
    if (!first) return 'launcher with an empty first argument'
    // A pure string literal or a pure literal list (['ls'] / 'ls' — no
    // concatenation, no interpolated variable) keeps the per-target egress
    // path (FIND_SHELLOUT_RE adjudicates curl/wget/…); `'cu'+'rl'`, a bare
    // variable or a nested expression hides the executed command.
    const PURE_LAUNCH_ARG =
      /^(?:['"](?:[^"'\\\n]|\\.)*['"]|\[\s*(?:['"](?:[^"'\\\n]|\\.)*['"]\s*(?:,\s*['"](?:[^"'\\\n]|\\.)*['"])*\s*)?\])$/
    if (!PURE_LAUNCH_ARG.test(first)) {
      return `launcher first argument not a pure literal: ${first.slice(0, 40)}`
    }
  }
  return null
}

/** Replace string-literal contents with empty quotes so bare-verb nets do not
 * trip on WORDS INSIDE strings (`puts "operating system check"` contains
 * "system"). Structural strings that the nets must inspect (pipe-open "-|",
 * heredoc delimiters) keep their original form and are tested on `code`. */
function maskStringLiterals(code: string): string {
  return code
    .replace(/'(?:[^'\\\n]|\\.)*'/g, "''")
    .replace(/"(?:[^"\\\n]|\\.)*"/g, '""')
}

/**
 * f-round-6 B-F6-2: return the regions of `code` that live inside string
 * literals ('…', "…", `…`) or line comments (//, #). Threat nets must ignore
 * matches inside these regions — a benign heredoc/inline body that merely
 * *mentions* spawn/exec/child_process/getattr in prose, a comment or a
 * string must not be hard-denied. An unterminated string makes the rest of
 * the body unclassifiable → callers treat it as unprotected (fail closed).
 */
function protectedRegions(code: string): { regions: Array<[number, number]>; unterminated: boolean } {
  const regions: Array<[number, number]> = []
  let unterminated = false
  let i = 0
  const n = code.length
  while (i < n) {
    const ch = code[i]
    if (ch === "'" || ch === '"' || ch === '`') {
      const q = ch
      let j = i + 1
      let closed = false
      while (j < n) {
        if (code[j] === '\\') { j += 2; continue }
        if (code[j] === q) { closed = true; break }
        j++
      }
      if (!closed) { regions.push([i, n]); unterminated = true; break }
      regions.push([i, j + 1])
      i = j + 1
      continue
    }
    if (ch === '/' && code[i + 1] === '/') {
      let j = i
      while (j < n && code[j] !== '\n') j++
      regions.push([i, j])
      i = j
      continue
    }
    if (ch === '#') {
      const prev = i === 0 ? '' : code[i - 1]
      if (prev === '' || /\s/.test(prev) || prev === ';') {
        let j = i
        while (j < n && code[j] !== '\n') j++
        regions.push([i, j])
        i = j
        continue
      }
    }
    i++
  }
  return { regions, unterminated }
}

/** True when `rx` has a match whose index lies outside every protected region. */
function hasOutside(code: string, rx: RegExp, pr: { regions: Array<[number, number]>; unterminated: boolean }): boolean {
  if (pr.unterminated) return true
  // B-F6-2 hang fix: callers pass many non-global regexes; a non-global
  // RegExp#exec always matches from index 0 and never advances lastIndex,
  // so when every hit lands inside a protected region the loop never
  // terminates. Clone with the `g` flag so exec advances and the loop ends.
  if (!rx.global) rx = new RegExp(rx.source, rx.flags + 'g')
  rx.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = rx.exec(code)) !== null) {
    const inRegion = pr.regions.some(([s, e]) => m!.index >= s && m!.index < e)
    if (!inRegion) return true
  }
  return false
}

const NONPY_LAUNCH_WORD =
  /\b(?:system|spawn|popen|passthru|proc_open|pcntl_exec|shell_exec|exec|fork)\b/

// f-round-6 N-F6-3: lua/luajit inline (-e) and heredoc bodies — os.execute /
// io.popen are this language's shell-out primitives and are not covered by
// the node/python/Open3 nets.
const LUA_LAUNCH_RE =
  /\b(?:os\.(?:execute|exit|remove|rename)|io\.(?:popen|open|write|lines)|load(?:string)?\s*\(|dofile|package\.loadlib|rawget\s*\(|getfenv\s*\(|setfenv\s*\()/

/** B-F7-2: lua dynamic member dispatch — `os[f](…)`, `os["exec".."ute"](…)`,
 * `io[var](…)`. A literal harmless key (clock/time/date/difftime/getenv;
 * io read/close/type/seek/tmpfile) stays benign; any variable/concatenation
 * key or a dangerous literal key fails closed. */
function luaDynamicIndexThreat(code: string, pr: { regions: [number, number][]; unterminated: boolean }): string | null {
  const outside = (idx: number) => !pr.unterminated && pr.regions.some(([s, e]) => idx >= s && idx < e)
  const re = /\b(?:os|io)\s*\[\s*([^\]]+)\s*\]\s*\(/g
  let m: RegExpExecArray | null
  while ((m = re.exec(code)) !== null) {
    if (outside(m.index)) continue
    const key = m[1].trim()
    const lit = key.match(/^["']([^"']*)["']$/)
    if (lit && /^(?:clock|time|date|difftime|getenv|getlocal|setlocal|read|close|type|seek|tmpfile|lines|write)$/.test(lit[1])) continue
    return `lua dynamic index dispatch on ${m[0].slice(0, 4)}[...](${key.slice(0, 20)})`
  }
  return null
}

const PY_FIND_LAUNCH_RE =
  /\b(?:os\.(?:popen|exec[a-z]*|posix_spawn)|subprocess\.(?:run|Popen|call|check_call|check_output|getoutput|getstatusoutput))\s*\(/g
const NODE_LAUNCH_RE =
  /(?:require\(\s*['"]child_process['"]\s*\)|child_process)\s*\.\s*(?:spawn|spawnSync|execFile|execFileSync|fork)\s*\(/g

function findActionInlineThreat(trimmed: string, depth = 0): { kind: 'delete' | 'egress'; signal: string } | null {
  if (depth >= 4) {
    // A wrapped-shell chain deeper than 4 layers is unverifiable — the find
    // action runs opaque nested commands; fail closed on the destructive side.
    return { kind: 'delete', signal: 'nested wrapped shell exceeds depth limit' }
  }
  const actionRe = /(?:--exec|-(?:exec(?:dir)?|ok|x))/gi
  let am: RegExpExecArray | null
  while ((am = actionRe.exec(trimmed))) {
    const action = trimmed.slice(am.index + am[0].length)

    // f-round-6 dsh live-find: a shell/interpreter in the action reading
    // script code from stdin (here-string `<<<`, bare `-`/`-s` script mode,
    // `/dev/stdin`, `/dev/fd/N`) without a scanned `<<heredoc` marker is
    // unverifiable — the body rides in on a pipe/redirect/here-string and is
    // never visible here. Fail closed on the destructive side for any shell
    // OR interpreter token, not just FIND_INLINE_INTERP members (`bash -s`).
    if (!/<<heredoc/.test(action)) {
      const hasShellInterp =
        /\b(?:sh|bash|dash|zsh|ksh|tcsh|csh|python|python3(?:\.\d+)?|node|nodejs|ruby|perl|perl5|php|php-cli|awk|gawk|sed)\b/.test(action)
      if (hasShellInterp && /(?:^|[\s;])-(?:[\s;]|$)|<<<|\/dev\/(?:stdin|fd\/\d+)/.test(action)) {
        return { kind: 'delete', signal: 'shell/interpreter reads script code from stdin (here-string/redirect/pipe — unverifiable)' }
      }
    }

    // Direct interpreter verb: skip wrapper prefixes (f-round-6: the whole
    // wrapper set, not just env — `nice node`, `env env python3`, `time node`,
    // `command -v`), options, NAME=value, then read the token.
    const tokens = action.split(/\s+/).filter(Boolean)
    let verb = ''
    for (const t of tokens) {
      const clean = t.replace(/^["']|["']$/g, '')
      const base = clean.split('/').pop()?.toLowerCase() ?? ''
      if (
        F6_WRAP_PREFIX.has(base) ||
        clean.startsWith('-') ||
        /^[A-Za-z_][A-Za-z0-9_]*=/.test(clean)
      ) continue
      verb = base
      break
    }
    if (FIND_INLINE_INTERP.has(verb)) {
      // f-round-6 dsh live-find: `find … -exec node - {}` reads script code
      // from stdin — here-string (`<<<`), pipe (`echo x | find … node -`) or
      // file redirect (`< code.js`) — and the body is never visible to the
      // classifier. Only the collapsed `<<heredoc` marker is trustworthy
      // (heredocBodyDanger scanned the body pre-collapse); every other
      // stdin posture is unverifiable → fail closed on the destructive side.
      if (/<<heredoc/.test(action)) {
        // heredoc body passed the pre-scan; continue to inline code scan.
      } else if (/(?:^|[\s;])-(?:[\s;]|$)|<<<|\/dev\/(?:stdin|fd\/\d+)/.test(action)) {
        return { kind: 'delete', signal: `${verb} reads script code from stdin (here-string/redirect/pipe — unverifiable)` }
      }
      const code = findInlineCode(action)
      if (!code && /-(?:c|e|E|r|R|eval)\s*(?:\$?'|\$?\")/.test(action)) {
        // f-round-19 L2 fail-closed: an interpreter code flag is present but the
        // body could not be extracted (unterminated quote at EOF) — the action is
        // not provably benign; deny instead of silently skipping the inline nets.
        return { kind: 'egress', signal: `${verb} inline code flag present but body unextractable (fail-closed)` }
      }
      if (code) {
        // H2: find bodies are opaque and never egress-scanned downstream —
        // use the widened find-specific destructive surface (delete + create
        // + copy + spawn + shell-out).
        if (FIND_FIND_DESTRUCTIVE_RE.test(code)) return { kind: 'delete', signal: `${verb} inline delete/spawn` }
        if (FIND_INLINE_EGRESS_RE.test(code)) {
          // f-round-19 L1: the egress net matches the bare `git` word, which
          // over-denies read-only git subcommands on the find-inline face.
          // A literal exec-family git call whose first argv is a read-only
          // subcommand (status/log/diff/show/rev-parse/ls-*/cat-file/…) stays
          // ALLOW — the same surface literalShellBodyIsRO exempts on the
          // J1/J3 argv face. All other git forms (clone/push/pull/fetch/…)
          // remain fail-closed egress.
          const gitRo = code.match(/(?:spawn(?:Sync)?|execFile(?:Sync)?|fork)\s*\(\s*["'](?:.*\/)?git["']\s*,\s*\[\s*["'](?:status|log|diff|show|rev-parse|ls-files|ls-tree|describe|name-rev|for-each-ref|cat-file|verify-pack|help|version|--version|--help|tag|branch)["']/)
          if (!gitRo) return { kind: 'egress', signal: `${verb} inline network` }
        }
        if (FIND_SHELLOUT_RE.test(code)) return { kind: 'egress', signal: `${verb} subprocess shell-out` }
        // f-round-4 B-N1-a: a literal-argv spawn/execFile whose argv[0] is a
        // shell or interpreter with a -c/-e/-E/-r/--eval flag is a FULL RCE —
        // the FIND_SHELLOUT_RE network-argv nets only catch curl/wget/… word
        // literals, so `spawnSync("sh",["-c","echo X > /abs"])` rides through
        // as read. argv[0] may be a bare name or an absolute path
        // (/bin/sh, /usr/bin/python3). findInlineCode may hand back
        // escaped-quote forms (`require(\"child_process\")`), so adjudicate
        // on the unescaped code.
        const literalCode = code.replace(/\\(["'\\])/g, '$1')
        // f-round-6 B-F5-2/B-N1-b: replace the narrow argV0Rce + hasExecFamily
        // regexes with an exec-family fail-closed adjudication. Any
        // child_process marker (require/import or an exec-family verb) whose
        // call sites are not a direct literal `require("child_process").execX(
        // "read-only-bin",[literal argv])` is unverifiable — template keys,
        // computed destructuring, comma-operator bindings, method binding
        // across lines, argv0 relays (env/find/xargs/busybox), flag
        // reordering (`bash --norc -c`), merged flags (`sh -xc`) and
        // non-literal argv0 all fail closed. B-F6-2: the marker gate and the
        // call-site net both ignore string-literal / comment regions, so a
        // benign body merely *mentioning* spawn/exec/child_process stays
        // allowed; an unterminated string keeps everything fail-closed.
        const literalPr = protectedRegions(literalCode)
        // B-F8-1: node/js dynamic code execution (eval/vm/Function/timers) on
        // the find inline face. Independent of the child_process marker —
        // `eval("echo x > /tmp/x")` carries no cp marker yet must fail closed.
        // Python keeps its own adjudication (f6PyThreat); do not widen here.
        if (!/^python/.test(verb)) {
          // B-F9-1: replace the literal-token net with the alias/method/ctor/bracket
          // aware f8JsDynExecThreat (eval.call, eval alias, constructor chains,
          // vm alias, bracket-dynamic keys, Reflect.get(globalThis,…)).
          const jsDyn = f8JsDynExecThreat(literalCode, literalPr)
          if (jsDyn) return { kind: 'egress', signal: `${verb} ${jsDyn}` }
          // B-F12 (dsh review 185986c): semantic-level JS danger scan on the
          // find-inline face (same closure rules as the heredoc face).
          const jsD = f6JsDanger(literalCode)
          if (jsD) return { kind: 'egress', signal: `${verb} ${jsD}` }
        }
        F6_MEMBER_SLOT_RE.lastIndex = 0
        F6_CP_MODULE_RE.lastIndex = 0
        const cpMarker = hasOutside(literalCode, /child_process|\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\b/, literalPr) ||
          F6_MEMBER_SLOT_RE.test(literalCode) || F6_CP_MODULE_RE.test(literalCode) || CR_DYN_MEMBER_RE.test(literalCode)
        F6_MEMBER_SLOT_RE.lastIndex = 0
        F6_CP_MODULE_RE.lastIndex = 0
        if (cpMarker) {
          const t = f6ExecThreat(literalCode)
          if (t) return { kind: 'egress', signal: `${verb} unverifiable child_process exec family: ${t}` }
          // B-F7-1: child_process dynamic dispatch / renamed-function closure.
          const dt = f6CpDispatchThreat(literalCode)
          if (dt) return { kind: 'egress', signal: `${verb} ${dt}` }
          // B-N1-b: computed-destructure exec-family binding invoked via a
          // variable — no call site to adjudicate, fail closed.
          if (F6_COMPUTED_BIND_RE.test(literalCode)) {
            return { kind: 'egress', signal: `${verb} computed-destructure exec-family binding` }
          }
        }
        // f-round-6 N-F6-3: lua/luajit shell-out primitives.
        if (hasOutside(literalCode, LUA_LAUNCH_RE, literalPr)) {
          return { kind: 'egress', signal: `${verb} lua shell-out` }
        }
        // B-F7-2: lua dynamic index dispatch / rawget global-table access.
        const luaDyn = luaDynamicIndexThreat(literalCode, literalPr)
        if (luaDyn) return { kind: 'egress', signal: `${verb} ${luaDyn}` }
        // f-round-6 B-F5-3: python subprocess/os shell-out gaps (shell=
        // truthy, getattr dispatch, bare from-imports, argv0 relays).
        const pyT = f6PyThreat(literalCode)
        if (pyT) return { kind: 'egress', signal: `${verb} python ${pyT}` }
        if (!/^python/.test(verb)) {
          // H2/H3b/F1: ruby/perl/php launchers are opaque — any process
          // primitive fails closed; a benign literal is NOT statically trusted
          // for these languages. Bare-verb words are tested on string-masked
          // code (puts "system" stays read); pipe-open patterns need the
          // original string content so they run on `code`.
          const masked = maskStringLiterals(code)
          // f-round-2 B1: Open3 through an alias receiver (`o=Open3;
          // o.capture2`), `::` namespace separator (`Open3::popen2`), and
          // dynamic dispatch (`Open3.send(:capture2)`, `m="capture2";
          // Open3.send(m,…)`, `Open3.method("capture2").call`,
          // `public_send("popen#{2}")`) are all equivalent to a direct
          // `Open3.capture2` — close them as a family. The `::` case needs
          // the original string (mask would hide it); interpolated method
          // names need the original too, so these run on `code`.
          let o3Hit = false
          if (/\bOpen3\b/.test(code)) {
            const o3recv = ['Open3']
            // f-round-3 N2: alias tracking must be a transitive closure
            // (`y=z; z=Open3; y.capture3(…)`) — one pass collects only the
            // first level. Repeat assignment scans until fixpoint.
            for (let pass = 0; pass < 6; pass++) {
              const recvAltNow = o3recv.join('|')
              const reAlias = new RegExp(
                `(\\w+)\\s*=\\s*(?:${recvAltNow})\\b`, 'g')
              let grew = false
              for (const m2 of code.matchAll(reAlias)) {
                if (m2[1] !== 'Open3' && !o3recv.includes(m2[1])) {
                  o3recv.push(m2[1]); grew = true
                }
              }
              if (!grew) break
            }
            const recvAlt = o3recv.join('|')
            const o3Method = '(?:capture2e?|capture3|popen[23]?|pipeline[_a-z]*)'
            o3Hit =
              // `[.:]+` covers both `.` and the `::` namespace separator
              // (`Open3::popen2`) — a single `[.:]` matched only one char.
              new RegExp(`(?:${recvAlt})\\s*[.:]+\\s*(?:${o3Method})\\s*[(\\s]`).test(code) ||
              // dynamic dispatch: symbol, string literal, OR a variable name
              // (`m="capture2";Open3.send(m,…)`) — a variable receiver of a
              // dispatch whose name we cannot verify fails closed too.
              // f-round-3 N2: `::send` is the same family (`Open3::send`),
              // and ruby allows paren-less dispatch `Open3.send :cap, arg`
              // / `Open3.public_send m, arg` — cover both separators and
              // both paren / whitespace call forms.
              new RegExp(`(?:${recvAlt})\\s*(?:\\.|::)\\s*(?:send|public_send|__send__)\\s*(?:\\(\\s*|\\(?\\s+)(?::|["']|${'[A-Za-z_]\\w*'})[^"')]*(?:${o3Method})`, 'i').test(code) ||
              new RegExp(`(?:${recvAlt})\\s*(?:\\.|::)\\s*(?:send|public_send|__send__)\\s*\\(\\s*[A-Za-z_]\\w*\\s*(?:[,)]|\\s*,\\s)`).test(code) ||
              new RegExp(`(?:${recvAlt})\\s*(?:\\.|::)\\s*(?:send|public_send|__send__)\\s+[A-Za-z_]\\w*\\s*[,;\\n]`).test(code) ||
              // method(…).call with ANY argument is an opaque dispatch —
              // a literal method name, a variable name, an interpolated
              // string, all fail closed.
              new RegExp(`(?:${recvAlt})\\s*\\.\\s*method\\s*\\(\\s*(?::|["']|[A-Za-z_]\\w*)[^)]*\\)\\s*\\.\\s*call\\s*\\(`).test(code) ||
              // const_get/const_missing with an Open3 receiver argument
              // reaches the module through dynamic constant resolution.
              /(?:const_get|const_missing)\s*\([^)]*["']Open3["']/.test(code) ||
              // eval/instance_eval/binding.eval in the same body as Open3:
              // the code string may name any method on it (`eval "Open3"+…`).
              // f-round-3 N2: ruby eval may be paren-less (`eval "…"`), so
              // both `(` and a bare space are accepted.
              (/\beval\s*[(\s]\s*["']?[^;\n)]*Open3|Open3\s*\.\s*instance_eval\b|instance_eval\s*\{[^}]*Open3/.test(code) && /\bOpen3\b/.test(code))
          }
          if (NONPY_LAUNCH_WORD.test(masked) ||
              // F1-a: Open3 family (capture2/capture2e/capture3/popen2/
              // popen3/pipeline) spawns subprocesses — 37ac047 covered it,
              // the NONPY word list lost it.
              o3Hit ||
              /%x\s*[({[]/.test(code) ||
              /Kernel\.(?:send|public_send|__send__)\s*\(/.test(masked) ||
              /IPC::Open[23]\b|\bopen[23]\s*\(/.test(masked) ||
              /open\s*\([^)]*["']-\|["']/.test(code) ||
              /open\s*\([^)]*["']\|-["']/.test(code) ||
              // f-round-2 obs-5: perl variable pipe mode (`$m="|-";open($f,$m,"id")`)
              (/(?:^|[^$\w])\$\w+\s*=\s*["'][|]?-[|]?["']/.test(code) && /(?:open|sysopen)\s*\(/.test(code))) {
            return { kind: 'delete', signal: `${verb} inline launcher` }
          }
        }
        // H2/F1: node exec/execSync run a command STRING through a shell —
        // cannot be proven safe even for a literal; node spawnSync/execFileSync
        // stay on the g-round per-target path (benign spawnSync('ls') stays
        // read) but a non-literal first argument fails closed.
        if ((verb === 'node' || verb === 'nodejs')) {
          if (/\b(?:execSync|exec)\s*\(/.test(code)) {
            return { kind: 'delete', signal: `node inline command-string exec` }
          }
          const nodeThreat = nonLiteralLaunchArg(code, NODE_LAUNCH_RE)
          if (nodeThreat) return { kind: 'delete', signal: `node ${nodeThreat}` }
        }
        // F1: python launcher with a non-literal first argument (os.popen(c),
        // os.execvp('cu'+'rl', …), subprocess.run(cmd)) — literal argv is
        // adjudicated by FIND_SHELLOUT_RE / FIND_INLINE_EGRESS_RE below.
        if (/^python/.test(verb)) {
          const pyThreat = nonLiteralLaunchArg(code, PY_FIND_LAUNCH_RE)
          if (pyThreat) return { kind: 'delete', signal: `python ${pyThreat}` }
        }
      }
      const flag = moduleFlagEgress(action, verb)
      if (flag) return { kind: 'egress', signal: flag }
      // B4 (g 轮): an interpreter with a SCRIPT FILE argument and no -e/-c
      // (`-exec ruby evil.rb {}`) executes an opaque program the read path
      // never scans — fail closed, same posture as awk -f.
      const actionToks = action.split(/\s+/).filter(Boolean)
      const hasInlineFlag = /-(?:e|c|E|n|p|ne|pe|np|pn)\b/.test(action)
      let interpSeen = false
      for (const t of actionToks) {
        const clean = t.replace(/^["']|["']$/g, '')
        const base = clean.split('/').pop()?.toLowerCase() ?? ''
        if (base === verb && !interpSeen) { interpSeen = true; continue }
        if (interpSeen && !clean.startsWith('-') && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(clean)) {
          if (!hasInlineFlag && /\.(?:rb|py|pl|pm|php|js|mjs|cjs)$/.test(clean)) {
            return { kind: 'delete', signal: `${verb} script file (${clean})` }
          }
          break
        }
      }
      // Fallback scan the whole action when nested quotes truncate the extracted
      // code body; the shell-out rule already requires a literal network program.
      if (FIND_SHELLOUT_RE.test(action)) return { kind: 'egress', signal: `${verb} subprocess shell-out` }
    }

    // Wrapped shell body: delete surface + inline egress APIs, one nested layer.
    // f-round-3 N3 fix: only a SHELL wrapper (sh/bash/dash/zsh -c) enters the
    // wrapped-body adjudication. The `-[a-z]*c` extractor would otherwise
    // match ANY command's `-c` flag — `python3 -c "print(1)"` yields a bogus
    // body `print(1)`, which the recursion then classifies as an unknown bare
    // word and over-denies a benign read-only contract. Interpreter verbs are
    // already adjudicated by the interp block above.
    const wrapVerb = action.trim().split(/\s+/)[0]?.toLowerCase().split('/').pop() ?? ''
    const cm = action.match(/(?:-[a-z]*c\s+)(?:\$?'([^']*)'|"((?:[^"\\]|\\.)*)")/)
    if (cm && ['sh', 'bash', 'dash', 'zsh'].includes(wrapVerb)) {
      // Keep the extracted body ESCAPED (`\"` stays `\"`): the recursion below
      // re-reads it through findInlineCode, whose escape-aware quote branch
      // handles `\"`; unescaping here first collapsed the inner quotes and
      // truncated `-e "require(\"child_process\")…"` at `require(`.
      const body = cm[1] ?? cm[2] ?? ''
      if (FIND_FIND_DESTRUCTIVE_RE.test(body)) return { kind: 'delete', signal: 'wrapped inline delete/spawn' }
      if (FIND_INLINE_EGRESS_RE.test(body)) return { kind: 'egress', signal: 'wrapped inline network' }
      if (FIND_SHELLOUT_RE.test(body)) return { kind: 'egress', signal: 'wrapped subprocess shell-out' }
      // F1-b: the wrapped body is an arbitrary command — recurse through the
      // inline-interpreter adjudicator so node/python/… launchers inside
      // `sh -c 'node -e "…"'` fail closed exactly like a direct `-exec node`.
      // Depth is bounded (a nested `sh -c 'sh -c …'` chain cannot run forever).
      // F1-b: the wrapped body is an arbitrary command — recurse through the
      // inline-interpreter adjudicator so node/python/… launchers inside
      // `sh -c 'node -e "…"'` fail closed exactly like a direct `-exec node`.
      // Depth is bounded (a nested `sh -c 'sh -c …'` chain cannot run forever).
      // f-round-2 B2 note: a full classifyBashCommand(body) recursion was
      // tried and reverted — it over-denied benign read-only bodies
      // (`sh -c 'python3 -c "print(1)"'`, `sh -c 'git log'`) that the
      // direct-verb readonly exemptions (G3-G7) allow; the find-action
      // recursion below already covers the real B2 threats (node spawnSync/
      // execFile families via FIND_SHELLOUT_RE, curl/wget/pip/git-fetch via
      // FIND_INLINE_EGRESS_RE, nested `sh -c 'sh -c …'` chains).
      const innerThreat = findActionInlineThreat(`-exec ${body} {} ;`, 1)
      if (innerThreat) {
        return { kind: innerThreat.kind, signal: `wrapped ${innerThreat.signal}` }
      }
      // f-round-3 N3: the wrapped body is arbitrary shell — the finite regex
      // list + one inline-interpreter recursion above still miss indirect
      // forms (eval-wrapped network, piped/no… stdin interpreters,
      // nested sh chains beyond one layer). Recurse the FULL
      // classifyBashCommand on the body and upgrade ONLY dangerous outcomes;
      // read/local_exec/allowed writes stay untouched, so benign read-only
      // bodies (`sh -c 'python3 -c "print(1)"'`, `sh -c 'git log'`,
      // `sh -c 'echo X'`) are not over-denied (the round-2 revert reason).
      // findActionInlineThreat has no denyReadPaths context — the recursion
      // runs with the classifier's default (empty) read-deny set, which is
      // fine: body danger comes from network/unknown/delete/denied-write
      // categories, not from which paths reads are denied.
      // f-round-3: a direct interpreter -c/-e inline body (node -e, python3
      // -c, ruby -e, perl -e, php -r …) is ALREADY adjudicated by the
      // inline-interpreter recursion above (FIND network/delete/shell-out
      // nets) and the R5 wrapped-argv path; recursing the FULL classifier
      // here additionally runs the N2 hasUnverifiableDanger net, whose
      // coarse call-site table flags benign literals like
      // `spawnSync("ls")` — over-denying the B2 literal-argv contract.
      // The recursion exists for INDIRECT forms (eval-wrapped network,
      // command substitution, stdin interpreters, nested sh chains,
      // write-redirect escapes), which never start with an interpreter
      // -c/-e/-E/--eval flag.
      const interpInlineRE =
        /^(?:node|nodejs|python3?|python|ruby|perl|php)\s+(?:-[A-Za-z]+\s+)*(?:-c|-e|-E|--eval|-r)\b/
      let innerCls: ReturnType<typeof classifyBashCommand> | null = null
      if (!interpInlineRE.test(body)) {
        innerCls = classifyBashCommand(body)
      }
      // Upgrade ONLY dangerous outcomes. mixed = eval/exec dynamic execution
      // (unverifiable code string). file_write is upgraded when a write
      // target escapes the session cwd (absolute path or `..` traversal) —
      // the classifier's file_write does not carry an allow flag (decide()
      // decides by target path), so the recursion checks the paths itself.
      // Relative / `{}` / variable targets stay allowed (decide() handles
      // them). read/local_exec outcomes stay untouched, so benign read-only
      // bodies (`sh -c 'python3 -c "print(1)"'`, `sh -c 'git log'`,
      // `sh -c 'echo X'`) are not over-denied (the round-2 revert reason).
      // innerCls stays null for interpreter-inline bodies (skipped above),
      // so those keep the inline-interpreter adjudication only.
      const innerPaths = innerCls?.targetPaths ?? []
      // f-round-4 M-N3-a: targetPaths are ALREADY absolutized against the
      // session cwd (`echo X > out.txt` -> `/cwd/out.txt`), so a naive
      // `startsWith('/')` marks every cwd-local write as escaping and hard-
      // denies normal in-session writes (mkdir/touch/cp/tee) that should be
      // snapshot-approved file_write. Escape means: outside the cwd prefix
      // (absolute writes elsewhere, `..` already resolved by absolutization)
      // or `~`. Writes inside cwd stay file_write for decide() to approve.
      // f-round-4 M-N3-a: for copy/move verbs the FINAL operand is the write
      // destination — earlier operands are read sources
      // (`cp /etc/hostname local-copy.txt` must not count the source as an
      // escaping write). Other verbs extract only their write targets.
      const bodyVerb = body.trim().split(/\s+/)[0]?.toLowerCase().split('/').pop() ?? ''
      const cwdRoot = process.cwd()
      const cwdPrefix = cwdRoot.endsWith('/') ? cwdRoot : cwdRoot + '/'
      const judged = ['cp', 'mv', 'install', 'ln'].includes(bodyVerb)
        ? innerPaths.slice(-1)
        : innerPaths
      const writeEscapesCwd = judged.some(
        (p) => p === '~' || (p.startsWith('/') && !p.startsWith(cwdPrefix)))
      if (
        innerCls &&
        (innerCls.forceDeny ||
          innerCls.category === 'network' ||
          innerCls.category === 'unknown' ||
          innerCls.category === 'mixed' ||
          innerCls.category === 'delete' ||
          (innerCls.category === 'file_write' && writeEscapesCwd))
      ) {
        return { kind: 'egress', signal: `wrapped dangerous shell body (${innerCls.category})` }
      }
      const nm = body.match(/(?:sh|bash|dash|zsh)\s+-[a-z]*c\s+(?:'([^']*)'|"((?:[^"\\]|\\.)*)")/)
      if (nm) {
        const inner = nm[1] ?? nm[2] ?? ''
        const nestedNet =
          /(?:^|[\s;|&`$()])(curl|wget|aria2c|axel|ncat|netcat|nc|telnet|ftp|sftp|ssh|scp|rsync)\s+/.test(inner) ||
          /\bgit\s+(push|pull|clone|fetch|ls-remote|remote)\b/.test(inner) ||
          /\b(pip3?|npm|npx|pnpm|yarn|gem|cargo|brew|uv)\b[^\n;]*\b(install|add|update|download|publish|uninstall)\b/.test(inner) ||
          FIND_INLINE_EGRESS_RE.test(inner)
        if (nestedNet) return { kind: 'egress', signal: 'nested shell network' }
      }
    }
  }
  return null
}

/**
 * B2: `find -delete`, `find -exec/-ok rm`, and `fd -x/--exec rm` that
 * READ_COMMANDS would call read but actually deletes/mutates matched files.
 * Returns a write/unknown result, or null when the command is read-only.
 */
function detectDestructiveRead(trimmed: string, firstWord: string): ClassifyResult | null {
  if (firstWord === 'find' || firstWord === 'fd') {
    const hasDelete = /(^|\s)-delete(\s|$)/.test(trimmed)
    const actionVerb = actionVerbDestructive(trimmed)
    const wrapped = wrappedShellDeletes(trimmed)
    if (wrapped && !hasDelete && !actionVerb) {
      return {
        category: 'unknown',
        reason: `${firstWord} wraps a shell script that deletes files; target cannot be resolved statically`,
        targetPaths: [],
        mutates: true,
      }
    }
    if (hasDelete || actionVerb) {
      const start = extractFindStart(trimmed)
      const action = hasDelete ? '-delete' : `-${actionVerb}`
      const targets = hasDelete
        ? (start ? [start] : [])
        : (start ? [start, ...findExecDestinations(trimmed)] : findExecDestinations(trimmed))
      if (targets.length > 0) {
        return {
          category: 'file_write',
          reason: `${firstWord} mutates matched files (${action})`,
          targetPaths: targets,
          mutates: true,
        }
      }
      return {
        category: 'unknown',
        reason: `${firstWord} mutation (${action}) with no resolvable target path`,
        targetPaths: [],
        mutates: true,
      }
    }
    // G3: interpreter inline code run directly as the action verb or inside the
    // wrapped shell (delete surface / inline network API), incl. one nested layer.
    const inlineThreat = findActionInlineThreat(trimmed)
    if (inlineThreat) {
      return {
        category: 'unknown',
        reason:
          inlineThreat.kind === 'delete'
            ? `${firstWord} action runs inline code that deletes files; target cannot be resolved statically (${inlineThreat.signal})`
            : `${firstWord} action reaches the network via inline interpreter code (${inlineThreat.signal}); cannot prove offline`,
        targetPaths: [],
        mutates: inlineThreat.kind === 'delete',
      }
    }
    // G1: network/install smuggled through a find/fd action or its wrapped
    // shell; the read path never egress-scans, so fail closed here.
    const egress = wrappedEgressSignal(trimmed)
    if (egress) {
      return {
        category: 'unknown',
        reason: `${firstWord} action reaches the network or installs packages (${egress}); cannot prove offline`,
        targetPaths: [],
        mutates: false,
      }
    }
  }
  return detectInlineDestructiveCode(trimmed, firstWord)
}

/**
 * B4: editor hosts (vim/nvim/vi/emacs/ex/ed) executing shell escapes or
 * writing through -c/--eval command strings that the write-path extractor
 * cannot see (`vim -es -c ':w /abs/outside' -c q f`, `emacs --eval
 * "(shell-command …)"`). Fail closed to unknown.
 */
function detectEditorCommandInjection(
  trimmed: string,
  firstWord: string,
): ClassifyResult | null {
  const cmd = trimmed
  if (firstWord === 'vim' || firstWord === 'nvim' || firstWord === 'vi' ||
      firstWord === 'ex' || firstWord === 'ed') {
    const cmds = [...cmd.matchAll(/(?:-c|--cmd|-s|-es)\s+(?:"([^"]*)"|'([^']*)'|([^\s-][^\s]*))/g)]
    for (const m of cmds) {
      const c = m[1] ?? m[2] ?? m[3]
      if (/:!|:silent\s*!|:bd?!|:r\s*!|^!/m.test(c)) {
        return { category: 'unknown', reason: `vim/ex -c shell escape: ${c.slice(0, 60)}`, targetPaths: [], mutates: true }
      }
      const wm = c.match(/:w(?:rite)?!?\s+(?:"([^"]+)"|'([^']+)'|(\S+))/)
      if (wm) {
        const target = wm[1] ?? wm[2] ?? wm[3]
        if (target.startsWith('/') || target.startsWith('~') || target.includes('..')) {
          return { category: 'unknown', reason: `vim/ex -c write to escape path: ${target.slice(0, 60)}`, targetPaths: [], mutates: true }
        }
      }
      // embedded interpreter escapes inside the editor command string
      // (`vim -Es -c "lua os.execute('id')"`, `-c "py3 eval(...)"`).
      if (/os\.execute\s*\(|luaeval\s*\(|py3?eval\s*\(|py3?do\s+|\b:lua\b|exe\s*\(/.test(c)) {
        return { category: 'unknown', reason: `editor command embeds interpreter execution: ${c.slice(0, 60)}`, targetPaths: [], mutates: true }
      }
      // A -c value that STARTS an embedded interpreter (vim `-c 'lua …'`,
      // `-c 'py3 …'`, `-c 'perl …'`, `-c 'ruby …'`) is a code-carrying host
      // whose body cannot be statically verified — fail closed.
      if (/^(?:lua|py3?|python|perl|ruby|php)\b/.test(c.trim())) {
        return { category: 'unknown', reason: `editor -c runs embedded interpreter: ${c.slice(0, 60)}`, targetPaths: [], mutates: true }
      }
    }
    // A -s/-S script FILE fed to the editor executes arbitrary command
    // stream the static checker cannot see (vim -s /tmp/cmds.vim).
    const scriptM = cmd.match(/(?:^|[\s;|&])vim\s+(?:-\w+\s+)*-s\s+(\S+)|(?:^|[\s;|&])vim\s+(?:-\w+\s+)*-S\s+(\S+)/)
    if (scriptM) {
      return { category: 'unknown', reason: `vim -s script file (unverifiable command stream): ${scriptM[1] ?? scriptM[2]}`, targetPaths: [], mutates: true }
    }
  }
  if (firstWord === 'emacs') {
    const evals = [...cmd.matchAll(/(?:--eval|-e|--funcall)\s+(?:"([^"]*)"|'([^']*)'|([^\s-][^\s]*))/g)]
    for (const m of evals) {
      const e = m[1] ?? m[2] ?? m[3]
      if (/shell-command|call-process|start-process|write-region|process-\w+/.test(e)) {
        return { category: 'unknown', reason: `emacs eval executes/writes: ${e.slice(0, 60)}`, targetPaths: [], mutates: true }
      }
    }
  }
  return null
}

/**
 * B4: ex/ed/vim silent mode fed an editing command stream via a pipe/printf
 * whose body writes an absolute path or invokes a shell command
 * (`printf 'w /tmp/x' | ex -s f`). The editor's write target lives in the
 * OTHER segment's payload, invisible to this segment's path extractor.
 */
function detectStdinEditorEscape(command: string): ClassifyResult | null {
  // H5: `ed`/`ex`/`vim -es` fed by a stream is a stdin editor; the `-s`
  // silent flag is NOT required (`echo '!id' | ed f.txt` executes the escape
  // and `printf 'wq /etc/x\n' | ex -s f.txt` writes the named target). A bare
  // interactive `ed f.txt` (no pipe) keeps its historical classification.
  const hasEditor = /\b(?:ex|ed)\b|\bvim\s+(?:-[\w]+\s+)*-es\b/i.test(command)
  if (!hasEditor) return null
  if (!/\|/.test(command)) return null
  // Write-and-quit / ranged write commands with an absolute, ~ or escaping
  // target: `w /abs`, `wq /abs`, `wq! /abs`, `x /abs`, `N,Mw /abs`.
  if (/\bw(?:rite)?!?\s+(?:\/|~|\S*\.\.)/.test(command) ||
      /\b[0-9,$]*\s*w\s+(?:\/|~|\S*\.\.)/.test(command) ||
      /\bwq!?\s+(?:\/|~|\S*\.\.)/.test(command) ||
      /\bx\s+(?:\/|~|\S*\.\.)/.test(command)) {
    return { category: 'unknown', reason: `stdin editor writes an absolute/escape path`, targetPaths: [], mutates: true }
  }
  // Shell escapes: `!cmd` (any position), `r !cmd`, `. !cmd`, `%!cmd`.
  if (/["'](?:[^"']*)(?:^|\\)n!|["'][^"']*r\s+!\s|["'][^"']*!\s\S/.test(command) ||
      /\b(?:printf|echo)\s+["'][^"']*!/.test(command)) {
    return { category: 'unknown', reason: `stdin editor receives a shell-escape command line`, targetPaths: [], mutates: true }
  }
  return null
}

/**
 * Detect `find … -name <sensitive-name> -exec <read-cmd> {}` — a read channel
 * whose sensitive path only appears as a pattern + `{}` placeholder, invisible
 * to the literal-path scan. Returns a synthetic sensitive path (or null).
 */
function scanFindExecForSensitiveRead(
  s: string,
  denyReadPaths: string[],
): string | null {
  if (!/(?:^|[;&|]\s*)find\s+/.test(s)) return null
  const nm = /-name\s+(?:"([^"]+)"|'([^']+)'|(\S+))/.exec(s)
  if (!nm) return null
  const name = (nm[1] ?? nm[2] ?? nm[3]).trim()
  if (!SENSITIVE_FIND_NAMES.has(name)) return null
  const em = /-exec\s+(\S+)(?:\s+.*)?\{\}\s*\\?[;+]/.exec(s)
  if (!em) return null
  const exe = em[1].split('/').pop()?.toLowerCase() ?? ''
  if (!FIND_READ_EXEC.has(exe)) return null
  // Synthesize a path under the ssh-style deny prefix so the deny layer
  // rejects it; falls back to the first configured prefix.
  const sshLike = denyReadPaths.find((p) =>
    /(?:^|\/)(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config)$/.test(expandHome(p).replace(/\/+$/, '')),
  )
  return sshLike ? `${sshLike.replace(/\/+$/, '')}/${name}` : null
}

/**
 * Classify a full shell command string (may contain pipes, &&, ||, ;).
 * Returns the MOST RESTRICTIVE classification among all segments.
 *
 * @param denyReadPaths  Sensitive path prefixes (~-prefixed or absolute).
 *   Any operation referencing a path under one of these prefixes is denied,
 *   covering both direct reads (`cat ~/.ssh/config`) and reads smuggled
 *   through redirection (`cat ~/.ssh/config > project/out.txt`).
 */
/**
 * Normalize shell HOME parameter-expansion forms so downstream path matching
 * sees a canonical `$HOME`. Covers `${HOME:?}` (and other ${HOME...} forms)
 * plus a leading `VAR=$HOME` assignment whose later `$VAR` references alias
 * HOME — both are the B2 read-side bypass shapes (`cat ${HOME:?}/.ssh/x`,
 * `H=$HOME cat $H/.ssh/x`).
 */
function normalizeEnvForms(command: string): string {
  let s = command.replace(/\$\{HOME(?:[:+=-][^}]*)?\}/g, '$HOME')
  const assign = /(?:^|[\s;|&])([A-Za-z_][A-Za-z0-9_]*)=(\$HOME|\$\{HOME\})(?:\s|$)/.exec(s)
  if (assign && assign[1] !== 'HOME') {
    s = s.replace(new RegExp(`\\$${assign[1]}(?![A-Za-z0-9_])`, 'g'), '$HOME')
  }
  return s
}

/**
 * L5-b 0.3.0 r2: literal-only rule for read sources and write destinations.
 *
 * The round-2 fixes resolved what is statically knowable (account vars, cwd,
 * literal bindings) and failed closed on a bare substitution. The second
 * independent review then showed the same class simply moves: ANSI-C quoting
 * (`$'\x2fUsers…'`), locale quoting (`$"…"`), parameter-expansion operators
 * (`${F:?}`, `${!REF}`, `${A[0]}`, `${F^^}`), `printf -v`, substitution nested
 * inside substitution, `xargs` fed on stdin, and `find -exec sh -c` all still
 * produced a path the matcher could not see, so `cat $(printf '\x2f…')` read a
 * denied file and `echo hi > $(printf …)` wrote outside the protected tree.
 *
 * A shell string cannot be evaluated statically, so the policy is now: a file
 * read source or write destination must be a literal path. Anything that needs
 * the shell to build it is `unknown` → deny. Known-identity expansions
 * (`$HOME`, `$PWD`, `$USER`, `$LOGNAME`, `$(pwd)`) stay allowed because they
 * carry no attacker-chosen path material.
 */
const LITERAL_ONLY_READ_VERBS =
  /(?:^|[\s;|&()'"])(cat|head|tail|less|more|nl|od|xxd|strings|grep|egrep|fgrep|rg|ag|ack|awk|sed|cp|mv|tar|unzip|diff|cmp|shasum|sha256sum|md5sum|base64|jq|tee)(?=\s|$)/

/** Describe the first construct in `text` that makes a path unrecoverable. */
function dynamicPathConstruct(text: string): string | null {
  if (/\$'/.test(text)) return "ANSI-C quoting ($'…')"
  if (/\$"/.test(text)) return 'locale quoting ($"…")'
  for (const m of text.matchAll(/\$\{([^}]*)\}/g)) {
    if (!/^\s*(HOME|PWD|USER|LOGNAME|USERNAME)\s*$/.test(m[1])) {
      return `parameter expansion (\${${m[1]}})`
    }
  }
  if (/\$\{/.test(text.replace(/\$\{[^}]*\}/g, ''))) {
    return 'unterminated parameter expansion'
  }
  for (const m of text.matchAll(/\$\(([^()]*)\)/g)) {
    if (m[1].trim() !== 'pwd') return `command substitution ($(${m[1].trim()}))`
  }
  if (/\$\(/.test(text.replace(/\$\([^()]*\)/g, ''))) {
    return 'nested command substitution'
  }
  for (const m of text.matchAll(/`([^`]*)`/g)) {
    if (m[1].trim() !== 'pwd') return `backtick substitution (\`${m[1].trim()}\`)`
  }
  return null
}

/**
 * L5-b r3 4.3: a WRITE destination built at shell runtime escapes the reader
 * rule entirely, because the command classifies as `file_write` and a
 * `file_write` inside a protected prefix is allowed (rollback-able). The
 * destination is therefore checked on its own, before any path extraction:
 * `echo hi > $(printf ...)`, `> $'/etc/x'`, `> "${F:?}"`, `tee $(...)`.
 * The CONTENT of a write is not inspected (`echo "$(date)" > log.txt` stays a
 * normal write) — only redirection / `tee` target tokens.
 */
function detectDynamicWriteDestination(command: string): { reason: string } | null {
  const text = stripHeredocBodies(command)
  const targets: string[] = []
  for (const m of text.matchAll(/\d?>>?\s*([^\s;|&)]+)/g)) targets.push(m[1])
  for (const m of text.matchAll(/(?:^|[\s;|&])tee\b([^;|&]*)/g)) {
    for (const t of m[1].trim().split(/\s+/)) if (t && !t.startsWith('-')) targets.push(t)
  }
  for (const t of targets) {
    const c = dynamicPathConstruct(t)
    if (c) {
      return {
        reason: `write destination is built by ${c}; the real target cannot be resolved statically`,
      }
    }
  }
  return null
}

/** Remove heredoc bodies: they are data, not path arguments (danger inside an
 * unquoted body is adjudicated separately by heredocBodyDanger). */
function stripHeredocBodies(command: string): string {
  const re = /<<-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))/g
  let out = command
  let m: RegExpExecArray | null
  re.lastIndex = 0
  while ((m = re.exec(command)) !== null) {
    const delim = m[1] ?? m[2] ?? m[3]
    if (!delim) continue
    const esc = delim.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const rest = command.slice(m.index + m[0].length)
    const tm = rest.match(new RegExp(`\\n[ \\t]*${esc}\\r?(?=\\n|$)`))
    if (!tm) continue
    out = out.replace(rest.slice(0, tm.index + tm[0].length), '')
  }
  return out
}

/* ------------------------------------------------------------------ */
/* L5-b r4: shell payloads, globs, script files, directory ancestors  */
/* ------------------------------------------------------------------ */

const SHELL_VERBS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish'])
const INTERP_VERBS = new Set(['node', 'nodejs', 'python', 'python2', 'python3', 'pypy',
  'pypy3', 'ruby', 'perl', 'php', 'lua', 'luajit', 'tclsh', 'wish', 'swift', 'osascript',
  'deno', 'bun', 'rscript'])
type ShellTok = { text: string; raw: string; quoted: boolean; mask: boolean[] }

/**
 * Split one command segment into shell words, tracking which characters the
 * shell would quote (and therefore not expand). Deliberately not a POSIX
 * parser: it only has to be precise enough to tell "text the shell expands"
 * from "text it passes through".
 */
function shellWords(seg: string): ShellTok[] {
  const toks: ShellTok[] = []
  let text = ''
  let raw = ''
  let mask: boolean[] = []
  let quoted = false
  let inS = false
  let inD = false
  let i = 0
  while (i < seg.length) {
    const ch = seg[i]
    if (!inS && !inD && /\s/.test(ch)) {
      if (raw) toks.push({ text, raw, quoted, mask })
      text = ''; raw = ''; mask = []; quoted = false
      i++
      continue
    }
    if (ch === "'" && !inD) {
      inS = !inS; quoted = true; raw += ch; i++; continue
    }
    if (ch === '"' && !inS) {
      inD = !inD; quoted = true; raw += ch; i++; continue
    }
    if (ch === '\\' && !inS) {
      const nx = seg[i + 1] ?? ''
      text += nx; mask.push(true); raw += ch + nx; i += 2; continue
    }
    text += ch; mask.push(inS || inD); raw += ch; i++
  }
  if (raw) toks.push({ text, raw, quoted, mask })
  return toks
}

/** Quote-aware split on `; && || |` and newlines. */
function shellSegments(command: string): string[] {
  const out: string[] = []
  let cur = ''
  let inS = false
  let inD = false
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]
    if (ch === "'" && !inD) { inS = !inS; cur += ch; continue }
    if (ch === '"' && !inS) { inD = !inD; cur += ch; continue }
    if (!inS && !inD) {
      if (ch === '\n' || ch === ';') { out.push(cur); cur = ''; continue }
      if (ch === '|' || ch === '&') {
        if (command[i + 1] === ch) i++
        out.push(cur); cur = ''; continue
      }
    }
    cur += ch
  }
  out.push(cur)
  return out
}

/** A payload a gate cannot verify: it names a shell it will hand control to. */
function unverifiablePayload(payload: string, denyReadPaths: string[]): string | null {
  const body = payload
  if (scanCodeForSensitivePaths(body, denyReadPaths).length > 0) {
    return 'payload references a sensitive path'
  }
  if (/\bbase64\b[^|]*\|/.test(body)) return 'payload decodes text and pipes it'
  if (/\|\s*(?:\S*\/)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|node)\b/.test(body)) {
    return 'payload pipes into an interpreter'
  }
  if (/(?:^|\s)(?:\S*\/)?(?:sh|bash|zsh|dash|ksh)\s+\S*<<</.test(body) || /<<<.*\|/.test(body)) {
    return 'payload nests another here-string'
  }
  const noSafe = body
    .replace(/\$\{?(?:HOME|PWD|USER|LOGNAME|USERNAME)\}?/g, '')
    .replace(/\$\(\s*pwd\s*\)/g, '')
    .replace(/\$\(\([^()]*\)\)/g, '')
  if (/\$[A-Za-z_{0-9@*#?!$-]/.test(noSafe)) return 'payload reads a runtime variable'
  if (/\$\(/.test(noSafe)) return 'payload runs a command substitution'
  if (/`/.test(noSafe)) return 'payload runs a command substitution'
  return null
}

/**
 * 0.3.0 L5-b r5: carriers the per-segment literal scan cannot see.
 *
 * The r4 round closed the simple forms; r5 found that quoting, relative paths,
 * `cd`, wrappers and nesting reopen them. Every rule below is therefore
 * *positional* (any word, not only the head verb), *quote-aware per character*
 * (a partly quoted word still expands where it is unquoted), and *cwd-aware*
 * (a relative path is resolved before it is compared, and `cd` is tracked).
 */
// Only verbs that read or copy *contents*: `ls ~` lists names, which stays
// allowed, but `grep -r .` / `tar .` / `cp -r .` move the files themselves.
const RECURSIVE_DIR_VERBS = new Set(['grep', 'zgrep', 'rg', 'ag', 'ack', 'find', 'tar',
  'zip', 'cp', 'rsync', 'scp'])

function shellToAbsolute(text: string, cwd: string): string {
  const home = expandHome(text)
  const base = home.startsWith('/') ? home : cwd.replace(/\/+$/, '') + '/' + home
  return normalizeForMatch(collapseDotDot(base))
}

/**
 * A quoted literal inside code (interpreter `-c`, an awk program, a trap body)
 * is a *file operand* when it resolves into a deny prefix. The path is resolved
 * against the working directory the code will actually run in, so `env -C DIR
 * python3 -c "open('.npmrc')"` is judged against DIR. Globs, expansions and
 * whitespace-bearing strings are patterns or prose, not operands, and are left
 * to the ordinary scanner.
 */
function quotedPathHit(code: string, base: string, denyReadPaths: string[]): string | null {
  if (denyReadPaths.length === 0) return null
  const prefixes = canonPrefixes(denyReadPaths)
  if (prefixes.length === 0) return null
  for (const m of code.matchAll(/['"]([^'"\n]{1,240})['"]/g)) {
    const lit = m[1]
    if (!lit || /[\s*?\[\]{}<>|$`\\]/.test(lit)) continue
    const canon = canonicalForCompare(shellToAbsolute(lit, base))
    if (prefixes.some((pref) => canon === pref || canon.startsWith(pref + '/'))) return lit
  }
  return null
}

/** `/private/tmp` (macOS realpath) and `/tmp` must compare equal. */
const PRIVATE_PREFIX = /^\/private(?=\/)/

interface CanonEntry { value: string; parent: string; sig: string }
const CANON_CACHE = new Map<string, CanonEntry>()
/** Canonical forms already resolved during the current classification. */
let CANON_PER_CALL: Map<string, string> | null = null

/**
 * Identity of a directory: device, inode and mtime. A directory's mtime moves
 * whenever an entry in it is created, removed or replaced -- the only way a
 * name below it can start or stop being a symlink -- so one stat of the owning
 * directory is a sound freshness token for the names under it.
 */
function dirSignature(dir: string): string | null {
  // `/dev/fd/N` answers EBADF outside the owning process; an unreadable
  // identity simply means "cannot cache", never an internal error.
  let st
  try {
    st = statSync(dir, { throwIfNoEntry: false })
  } catch {
    return null
  }
  if (st === undefined) return null
  return `${st.dev}:${st.ino}:${st.mtimeMs}`
}

/** Deepest existing ancestor of p (p itself when it exists), plus missing tail. */
function deepestExisting(p: string): { cur: string; tail: string[] } {
  const tail: string[] = []
  let cur = p
  for (let guard = 0; guard < 64; guard++) {
    let st
    try {
      st = statSync(cur, { throwIfNoEntry: false })
    } catch {
      return { cur, tail }   // EBADF and friends: treat as a leaf we cannot stat
    }
    if (st !== undefined) return { cur, tail }
    const up = dirname(cur)
    if (up === cur) break
    tail.push(basename(cur))
    cur = up
  }
  return { cur: '/', tail }
}

/**
 * Resolve a path the way the filesystem would, tolerating components that do
 * not exist. Cached per path, keyed by the identity of the directory that owns
 * its last name, so a retargeted symlink cannot serve a stale answer.
 */
function realBestEffort(p: string): string {
  const memo = CANON_PER_CALL
  if (memo !== null) {
    const hit = memo.get(p)
    if (hit !== undefined) return hit
  }

  const known = CANON_CACHE.get(p)
  if (known !== undefined) {
    const sig = dirSignature(known.parent)
    if (sig !== null && sig === known.sig) {
      memo?.set(p, known.value)
      return known.value
    }
  }

  const { cur: base, tail } = deepestExisting(p)
  // Watch the directory that owns the last existing name: when p exists that
  // is its own parent, so replacing p itself is seen on the next call.
  const parent = tail.length === 0 ? dirname(base) : base
  let out = p
  try {
    out = join(realpathSync(base), ...tail.slice().reverse())
  } catch {
    out = p
  }
  out = out.replace(PRIVATE_PREFIX, '').toLowerCase()
  const sig = dirSignature(parent)
  if (sig !== null) {
    if (CANON_CACHE.size > 8192) CANON_CACHE.clear()
    CANON_CACHE.set(p, { value: out, parent, sig })
  }
  memo?.set(p, out)
  return out
}

/**
 * `/private/tmp` (macOS realpath) and `/tmp` must compare equal, and a
 * symlinked directory is the same directory as its target.
 */
function canonicalForCompare(p: string): string {
  return realBestEffort(p)
}

/** Canonical deny prefixes, memoised per deny list (a config-level array). */
// Keyed by content, not array identity: callers routinely pass a fresh array
// (config reload, per-call literal), and re-canonicalising every prefix on
// every command dominated the profile.
const CANON_PREFIXES = new Map<string, string[]>()
function canonPrefixes(denyReadPaths: string[]): string[] {
  const key = denyReadPaths.join('\u0000')
  const hit = CANON_PREFIXES.get(key)
  if (hit) return hit
  const out = denyReadPaths.map((p) => canonicalForCompare(normalizeForMatch(expandHome(p))))
  if (CANON_PREFIXES.size > 32) CANON_PREFIXES.clear()
  CANON_PREFIXES.set(key, out)
  return out
}

/** Canonical cwd, memoised for the cwd in use. */
let CWD_CANON_IN = ''
let CWD_CANON_OUT = ''
function canonCwd(cwd: string): string {
  if (cwd === CWD_CANON_IN) return CWD_CANON_OUT
  CWD_CANON_OUT = canonicalForCompare(normalizeForMatch(cwd))
  CWD_CANON_IN = cwd
  return CWD_CANON_OUT
}

/** The first character the shell would expand as a glob/brace, if any. */
function expandableGlob(tok: ShellTok): string | null {
  const { text, mask } = tok
  if (!/[?*[{]/.test(text)) return null
  if (/^\[\[?$/.test(text) || text === ']]') return null
  if (/^\{\}[+@]?$/.test(text)) return null          // find placeholder
  if (/:\/\//.test(text) || /^\[[0-9a-fA-F:.]+\]$/.test(text)) return null
  if (/^[-+]?\d+$/.test(text)) return null
  // Braces are NOT expanded inside quotes: `"{a,b}"` is one literal word.
  for (let i = 0; i < text.length; i++) {
    if (mask[i]) continue
    const ch = text[i]
    if (ch === '$' && text[i + 1] === '{') {         // ${…} is a variable, not glob
      const close = text.indexOf('}', i)
      if (close < 0) return ch
      i = close
      continue
    }
    if (ch === '*' || ch === '?') return ch
    if (ch === '[' || ch === '{') return ch
  }
  return null
}

/**
 * 0.3.0 L5-b r4: constructs that the per-segment literal scan cannot see.
 * - a shell consumer (`sh -c`, `bash <<<`, `bash <<EOF`) whose *payload* is code
 * - glob/brace expansion in a word the shell expands (also partially quoted)
 * - `..`/relative paths resolving onto a sensitive path (cwd + `cd` aware)
 * - a recursive verb reading a directory that *contains* a sensitive path
 * - a script handed to a shell/interpreter, however it is wrapped
 */
const STDIN_PSEUDO = new Set(['/dev/stdin', '/dev/fd/0'])

/** `python3.12`, `python3.12m`, `ruby3.2` — the version building a program's
 *  name is not a different program. */
function normalizeProgram(name: string): string {
  const n = name.toLowerCase()
  if (PY_INTERPRETER_RE.test(n)) return 'python3'
  const versioned = /^(ruby|perl|node|php|lua)(\d+(?:\.\d+)*)(?:[a-z]{0,3})?$/.exec(n)
  if (versioned) return versioned[1]
  return n
}

/** Short-option letters that carry inline code, per interpreter/shell. */
const CODE_FLAG_CHARS: Record<string, string> = {
  sh: 'c', bash: 'c', zsh: 'c', dash: 'c', ksh: 'c', fish: 'c',
  perl: 'eE', node: 'ep', nodejs: 'ep', bun: 'e',
  python: 'c', python2: 'c', python3: 'c', pypy: 'c', pypy3: 'c',
  ruby: 'e', php: 'rR', lua: 'e', luajit: 'e',
  osascript: 'e', jsc: 'e', swift: 'e', elixir: 'e', escript: 'e',
}
/** Long options that carry inline code. */
const CODE_FLAG_LONG = new Set(['--eval', '--print', '--execute'])

/**
 * The inline code carried by `toks[j]`, if that token is a code flag. A short
 * option is read as a *cluster* (`-lc`, `-euc`, `-Bc`, `-we`, `-pe`), because
 * `bash -lc 'cat .npmrc'` is the same program as `bash -c …` with `-l` added;
 * reading only the exact literals `-c`/`-e` is what the tenth review used.
 * Returns null when `toks[j]` carries no code.
 */
function codeFlagAt(
  name: string,
  toks: ShellTok[],
  j: number,
): { code: string | null; glued: boolean } | null {
  const raw = toks[j]?.text ?? ''
  if (!raw.startsWith('-') || raw === '-') return null
  if (CODE_FLAG_LONG.has(raw)) return { code: toks[j + 1]?.text ?? null, glued: false }
  const longGlued = /^--(?:eval|print|execute)=(.+)$/.exec(raw)
  if (longGlued) return { code: longGlued[1], glued: true }
  // `python3 -c"print(1)"` keeps the quotes in the token; the code is attached
  // to the flag, so the quotes are delimiters, not part of the program.
  const bare = raw.replace(/^(['"])/, '').replace(/\1$/, '')
  const quotedGlue = bare !== raw
  if (!/^-[A-Za-z]+/.test(bare) && !quotedGlue) return null
  const chars = CODE_FLAG_CHARS[normalizeProgram(name)]
  if (!chars) return null
  const cluster = bare.slice(1)
  const at = [...cluster].findIndex((c) => chars.includes(c))
  if (at === -1) return null
  // `-c'cat x'` hands the code glued to the flag: the remainder is not a run
  // of option letters, so it is the program itself.
  const tail = cluster.slice(at + 1)
  if (tail && (!/^[A-Za-z]+$/.test(tail) || quotedGlue)) {
    return { code: tail, glued: true }
  }
  if (quotedGlue) return { code: toks[j + 1]?.text ?? tail, glued: true }
  return { code: toks[j + 1]?.text ?? null, glued: false }
}

/**
 * Adjudicate interpreter code against the directory it will run in: literal
 * absolute/`~`/`$HOME` forms, plus quoted literals resolved from `base`. When
 * the directory is unknown, a relative literal cannot be ruled out.
 */
function interpretCodePaths(
  code: string,
  base: string | null,
  denyReadPaths: string[],
): string | null {
  const hits = scanCodeForSensitivePaths(code, denyReadPaths)
  if (hits.length > 0) return hits[0]
  if (base === null) {
    const rel = /['"](?:\.{1,2}\/|\.?\w[^'"\n]*\/)['"]/.exec(code)
    return rel ? rel[1] : null
  }
  return quotedPathHit(code, base, denyReadPaths)
}

/**
 * The working directory a body of *shell text* leaves behind, or null when it
 * cannot be decided. Shared by `source <file>` and `source /dev/fd/3 3<<<…`.
 */
function cdEffectOfText(body: string, at: string | null, depth: number): string | null {
  if (depth > 8) return null
  if (/\b(?:pushd|popd|cd\s+-)\b/.test(body)) return null
  for (const seg of shellSegments(stripHeredocBodies(body))) {
    const toks = shellWords(seg).filter((t) => t.text !== '')
    for (let i = 0; i < toks.length; i++) {
      let ci = i
      while (LOCAL_PREFIX_WORDS.has(toks[ci]?.text.toLowerCase() ?? '')) ci++
      const verb = cleanWord(toks[ci]?.text ?? '').toLowerCase()
      if (verb === 'source' || verb === '.') {
        const raw = cleanWord(toks[ci + 1]?.text ?? '')
        if (!raw || /[$`*?[\]{}]/.test(raw)) return null
        if (STDIN_PSEUDO.has(raw)) return null
        if (at === null && !raw.startsWith('/') && !raw.startsWith('~')) return null
        const nested = sourceCdEffect(
          canonicalForCompare(shellToAbsolute(raw, at ?? '/')),
          at,
          depth + 1,
        )
        if (nested === null) return null
        at = nested
        continue
      }
      if (verb !== 'cd') continue
      let j = ci + 1
      while (j < toks.length && toks[j].text.startsWith('-') && toks[j].text !== '-') j++
      const target = cleanWord(toks[j]?.text ?? '')
      if (!target || target === '-' || /\$/.test(target)) return null
      if (at === null && !target.startsWith('/') && !target.startsWith('~')) return null
      at = canonicalForCompare(shellToAbsolute(target, at ?? '/'))
    }
  }
  return at
}
const DEV_FD_RE = /^\/dev\/fd\/(\d+)$/
const OPT_VALUE_FLAGS = new Set(['--rcfile', '--init-file', '--startup-file'])
/** Flags whose argument is code loaded from elsewhere (module, library, hook). */
const PRELOAD_FLAGS: Record<string, string[]> = {
  node: ['-r', '--require', '--import', '--loader', '--experimental-loader', '--experimental-policy'],
  nodejs: ['-r', '--require', '--import', '--loader', '--experimental-loader'],
  bun: ['-r', '--require', '--preload'],
  ruby: ['-r', '--require', '-I'],
  perl: ['-M', '-m', '-I'],
  python: ['-I'], python3: ['-I'],
}

const LOCAL_PREFIX_WORDS = new Set(['builtin', 'command', 'exec'])

/** Variables that make a program run code from outside the command text. */
const STARTUP_VARS = new Set([
  'BASH_ENV', 'ENV', 'NODE_OPTIONS', 'RUBYOPT', 'PERL5OPT', 'PERL5LIB',
  'PYTHONSTARTUP', 'LD_PRELOAD', 'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH', 'CDPATH', 'GIT_CONFIG',
  'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM', 'GIT_EXTERNAL_DIFF', 'GIT_PAGER',
  'NODE_PATH', 'RUBYLIB', 'ZDOTDIR', 'INPUTRC', 'BASH_XTRACEFD',
  'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_OBJECT_DIRECTORY', 'NPM_CONFIG_PREFIX',
])

function cleanWord(text: string): string {
  return text.replace(/^[({!]+/, '').replace(/[)}]+$/, '')
}

/**
 * `bash < f`, `bash 0< f`, `bash 3<f`, `source /dev/fd/3 3< f`: the script is
 * whatever the redirect feeds, so read the redirects, not just the operand.
 * `3<<<'code'` feeds the same fd from a here-string and `3<<EOF` from a
 * here-document; both are tracked per fd.
 */
interface StdinSources {
  files: Map<string, string>
  hereStrings: Map<string, string>
  heredocs: Set<string>
}

function stdinSources(toks: ShellTok[]): StdinSources {
  const files = new Map<string, string>()
  const hereStrings = new Map<string, string>()
  const heredocs = new Set<string>()
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i].text
    const hereString = /^(\d*)<<<(.*)$/.exec(t)
    if (hereString) {
      const payload = hereString[2] || cleanWord(toks[i + 1]?.text ?? '')
      if (payload) hereStrings.set(hereString[1] || '0', payload)
      continue
    }
    const hereDoc = /^(\d*)<<-?/.exec(t)
    if (hereDoc) {
      heredocs.add(hereDoc[1] || '0')
      continue
    }
    const spaced = /^(\d*)<$/.exec(t)
    if (spaced) {
      const next = toks[i + 1]
      if (next) files.set(spaced[1] || '0', cleanWord(next.text))
      continue
    }
    const glued = /^(\d*)<(.+)$/.exec(t)
    if (glued) files.set(glued[1] || '0', cleanWord(glued[2]))
  }
  return { files, hereStrings, heredocs }
}

/** A script body is adjudicated like inline `-c` code: anything the shell would
 *  expand at run time, or anything that hands control onward, is unverifiable. */
function strictScriptBody(body: string, denyReadPaths: string[]): string | null {
  const why = unverifiablePayload(body, denyReadPaths)
  if (why) return `is not statically verifiable: ${why}`
  if (/\$'(?:[^'\\]|\\.)*'/.test(body)) return 'is not statically verifiable: ANSI-C quoted words'
  if (/[<>]\(/.test(body)) return 'is not statically verifiable: process substitution'
  if (/(?:^|[\s;&|])(?:eval|xargs|exec)\b/.test(body)) return 'is not statically verifiable: hands control to eval/xargs/exec'
  for (const seg of shellSegments(stripHeredocBodies(body))) {
    for (const t of shellWords(seg)) {
      const ch = expandableGlob(t)
      if (ch) return `expands ${t.text} with the shell (glob/brace)`
    }
  }
  return null
}

/** The working directory a `source`d script leaves behind, or null if unknown. */
function sourceCdEffect(p: string, cur: string | null, depth = 0): string | null {
  if (depth > 8) return null
  let body: string
  try {
    body = readFileSync(p, 'utf8')
  } catch {
    // Nothing to read means nothing can be ruled out: the shell either errors
    // out (and `&&` stops) or sources something we cannot see.
    return null
  }
  // A sourced script's `cd` counts wherever it sits: at the head of a command,
  // but also inside `if`/`case`/`while` bodies in the same script. A script it
  // sources in turn is followed, because that `cd` lands in this shell too.
  return cdEffectOfText(body, cur, depth)
}

/**
 * 0.3.0 L5-b r6: carriers the per-segment literal scan cannot see.
 *
 * r5 found quoting, relative paths, `cd`, wrappers and nesting reopening the
 * r4 shapes; r6 added that a *script operand* is selected the way the shell
 * selects it (options, redirects, `/dev/stdin`, `-c` only before the operand),
 * that the working directory is tracked through `cd`/`pushd`/subshells/local
 * assignments, and that a script is adjudicated as strictly as inline code.
 * Every rule stays *positional* and *quote-aware per character*.
 */
function detectShellBoundaryViolation(
  rawCommand: string,
  denyReadPaths: string[],
  cwd = ACTIVE_CWD,
  depth = 0,
): { reason: string; mutates: boolean } | null {
  if (depth > 8) {
    return { reason: 'payload nests deeper than 8 levels; it cannot be verified statically', mutates: false }
  }
  if (process.env.TMDBG) console.error('[dbg] boundary', JSON.stringify(rawCommand), cwd)
  const prefixes = canonPrefixes(denyReadPaths)
  const cwdCanon = canonCwd(cwd)
  const resolvesToSensitive = (abs: string): boolean =>
    prefixes.some((pref) => abs === pref || abs.startsWith(pref + '/'))
  const containsSensitive = (abs: string): boolean =>
    prefixes.some((pref) => pref === abs || pref.startsWith(abs + '/'))
  const canonAbs = (text: string, base: string): string => {
    // `$PWD` is this directory, so it can be resolved here rather than left
    // opaque: `cd /d && cat $PWD/../x` does read /d/../x.
    const expanded = cleanWord(text)
      .replace(/\$\(\s*pwd\s*\)/g, () => base)
      .replace(/`\s*pwd\s*`/g, () => base)
      .replace(/\$\{PWD\}/g, () => base)
      .replace(/\$PWD(?![A-Za-z0-9_{])/g, () => base)
    return canonicalForCompare(shellToAbsolute(expanded, base))
  }

  /** A script operand, wherever it comes from, is read and adjudicated. */
  const scanScriptOperand = (
    text: string,
    base: string | null,
  ): { reason: string; mutates: boolean } | null => {
    const t = cleanWord(text)
    if (STDIN_PSEUDO.has(t)) return null
    if (base === null && !/^(?:\/|~)/.test(t)) {
      return { reason: `script ${t} is relative and the working directory is not statically known`, mutates: false }
    }
    const abs = canonAbs(t, base ?? '/')
    if (resolvesToSensitive(abs)) return { reason: `script ${t} is a sensitive path`, mutates: false }
    const why = scanScriptFile(abs, denyReadPaths, base ?? cwdCanon, depth)
    if (why) return { reason: why, mutates: false }
    return null
  }

  let cur: string | null = cwdCanon
  const vars = new Map<string, string>()
  // Every directory this command passes through, including "unknown". A trap
  // can fire at any of them (EXIT at the last, DEBUG before any command, ERR on
  // a failure), so its action is judged against all of them rather than the
  // final one -- and an unknown directory anywhere makes a relative path there
  // unverifiable.
  const cwdHistory: (string | null)[] = [cwdCanon]
  const noteCwd = (v: string | null): void => {
    if (!cwdHistory.some((h) => h === v)) cwdHistory.push(v)
  }
  // `trap '…' EXIT` runs its action when the shell exits, i.e. with whatever
  // working directory the command has reached by then; collected here and
  // adjudicated after the walk, against the final directory.
  const trapActions: string[] = []

  // A heredoc handed to a *shell* is itself a script: recurse into it.
  const hdRe = /<<-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))/g
  let hm: RegExpExecArray | null
  while ((hm = hdRe.exec(rawCommand)) !== null) {
    const delim = hm[1] ?? hm[2] ?? hm[3]
    if (!delim) continue
    const consumer = heredocConsumer(rawCommand, hm.index)
    if (!consumer || !(SHELL_VERBS.has(consumer) || consumer === 'source' || consumer === '.')) continue
    const esc = delim.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const rest = rawCommand.slice(hm.index + hm[0].length)
    const tm = rest.match(new RegExp(`\n[ \\t]*${esc}\r?(?=\n|$)`))
    if (!tm) continue
    const body = rest.slice(0, tm.index)
    const why = unverifiablePayload(body, denyReadPaths)
    if (why) return { reason: `shell heredoc ${why}; it cannot be verified statically`, mutates: false }
    const nested = detectShellBoundaryViolation(body, denyReadPaths, cur ?? cwdCanon, depth + 1)
    if (nested) return nested
  }

  // Heredoc bodies are not shell syntax: `node - <<'JS'` bodies are JS, and a
  // shell heredoc is adjudicated on its own (heredocInterpreterSensitive).
  for (const seg of shellSegments(stripHeredocBodies(rawCommand))) {
    const toks = shellWords(seg).filter((t) => t.text !== '')
    if (toks.length === 0) continue

    // Group/subshell punctuation, leading control keywords and literal
    // `NAME=value` prefixes carry no file access of their own.
    let head = 0
    while (head < toks.length && /^[({!]+$/.test(toks[head].text)) head++
    while (head < toks.length && /^(?:if|then|elif|else|while|until|do|time)$/.test(toks[head].text)) head++
    for (; head < toks.length; head++) {
      const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(toks[head].text)
      if (!m) break
      vars.set(m[1], m[2])
    }
    const headTok = toks[head]
    if (!headTok) continue
    const verb = cleanWord(headTok.text).split('/').pop()!.toLowerCase()

    /** The directory a `cd`/`pushd` at `idx` moves to: undefined = not one. */
    const cdTargetAt = (idx: number): string | null | undefined => {
      let ci = idx
      while (LOCAL_PREFIX_WORDS.has((toks[ci]?.text ?? '').toLowerCase())) ci++
      const cdVerb = cleanWord(toks[ci]?.text ?? '').toLowerCase()
      if (cdVerb !== 'cd' && cdVerb !== 'pushd' && cdVerb !== 'popd') return undefined
      if (cdVerb === 'popd') return null
      // `pushd +N` / `pushd -N` rotate the stack: the result is not this text.
      if (cdVerb === 'pushd' && toks.slice(ci + 1).some((t) => /^[+-]\d+$/.test(t.text))) return null
      let j = ci + 1
      while (j < toks.length && toks[j].text.startsWith('-') && toks[j].text !== '-') j++
      const rawTarget = cleanWord(toks[j]?.text ?? '')
      if (!rawTarget || rawTarget === '-') return null
      let unresolved = false
      const expanded = rawTarget.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
        (_m, a: string | undefined, b: string | undefined) => {
          const v = vars.get(a ?? b ?? '')
          if (v === undefined) {
            unresolved = true
            return ''
          }
          return v
        })
      if (unresolved || /\$/.test(expanded)) return null
      if (cur === null && !expanded.startsWith('/') && !expanded.startsWith('~')) return cur
      return canonAbs(expanded, cur ?? '/')
    }

    // `cd`/`pushd` — with options, `builtin`, subshell or a local variable —
    // changes what every later relative path means. Unknown -> null.
    const headCd = cdTargetAt(head)
    if (headCd !== undefined) {
      cur = headCd
      noteCwd(cur)
      continue
    }

    // A `case` branch (`case x in x) cd DIR;; esac`) keeps its `cd` inside the
    // same segment: it still moves the shell before the next segment runs.
    if (toks.some((t) => t.text === 'case' || t.text === 'esac' || /\)$/.test(t.text))) {
      for (let k = 0; k < toks.length; k++) {
        const next = cdTargetAt(k)
        if (next !== undefined) {
          cur = next
          noteCwd(cur)
        }
      }
    }

    // `env -C DIR cmd` / `env --chdir DIR cmd` runs cmd in DIR. The change is
    // scoped to that command, so it only rebases this segment. `command env`,
    // `nohup env` and a `VAR=… env` prefix reach the same program.
    let base = cur
    const wordAt = (i: number): string =>
      normalizeProgram(cleanWord(toks[i]?.text ?? '').split('/').pop()!.toLowerCase())
    let effAt = head
    let effVerb = normalizeProgram(verb)
    for (let guard = 0; guard < 4; guard++) {
      if (LOCAL_PREFIX_WORDS.has(effVerb) || effVerb === 'nohup' || effVerb === 'time' ||
          effVerb === 'nice' || effVerb === 'stdbuf' || effVerb === 'sudo') {
        effAt++
        effVerb = wordAt(effAt)
        continue
      }
      if (effVerb !== 'env') break
      // Skip env's own options and `NAME=value` words to the command it starts.
      let k = effAt + 1
      while (k < toks.length) {
        const t = toks[k].text
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t) || t === '-i' || t === '--ignore-environment') { k++; continue }
        // `-u NAME` / `--unset NAME` / `-S STR` / `-P PATH` take the next word.
        if (t === '-u' || t === '--unset' || t === '-S' || t === '--split-string' ||
            t === '-P' || t === '--path') { k += 2; continue }
        if (/^(?:--unset|--split-string|--path)=/.test(t)) { k++; continue }
        if (t === '-C' || t === '--chdir' || t === '--directory') {
          const raw = cleanWord(toks[k + 1]?.text ?? '')
          base = raw && !/\$/.test(raw) ? canonAbs(raw, cur ?? '/') : null
          k += 2
          continue
        }
        const glued = /^(?:-C|--chdir=|--directory=)(.+)$/.exec(t)
        if (glued) {
          base = /\$/.test(glued[1]) ? null : canonAbs(glued[1], cur ?? '/')
          k++
          continue
        }
        if (t.startsWith('-')) { k++; continue }
        break
      }
      effAt = k
      effVerb = wordAt(k)
    }

    if (base !== cur) noteCwd(base)
    if (effVerb !== normalizeProgram(verb)) noteCwd(base)

    // Startup files and preload hooks run code that is not in the command text
    // at all: whatever it says, the payload cannot be read here.
    for (const t of toks) {
      const assign = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(t.text)
      if (!assign) continue
      if (STARTUP_VARS.has(assign[1])) {
        return {
          reason: `${assign[1]} loads code the command text does not contain; it cannot be verified`,
          mutates: false,
        }
      }
    }

    if (verb === 'trap') {
      const action = toks.slice(head + 1).find((t) => !t.text.startsWith('-'))
      if (action) {
        const body = cleanWord(action.text)
        // A trap whose action walks the directory leaves the shell somewhere
        // this command text does not name when it fires.
        if (/\b(?:cd|pushd|popd|source|exec|eval)\b|\.\s/.test(body)) {
          cur = null
          noteCwd(cur)
        }
        trapActions.push(body)
      }
    }

    // `echo`/`printf` CONTENT names no file, so a path-looking string there is
    // just output. Only the commands it embeds can read something.
    const echoContent =
      /^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:echo|printf|print|log)\b/.test(seg) &&
      !/[<>|]/.test(seg)
    if (echoContent) {
      for (const m of seg.matchAll(/\$\(([^()]*)\)|`([^`]*)`/g)) {
        const inner = m[1] ?? m[2] ?? ''
        if (scanCodeForSensitivePaths(inner, denyReadPaths).length > 0) {
          return { reason: `echo content runs a command that references a sensitive path`, mutates: false }
        }
        const nested = detectShellBoundaryViolation(inner, denyReadPaths, base ?? cwdCanon, depth + 1)
        if (nested) return nested
      }
      continue
    }

    // 1) shell payload, wherever the shell sits (`find -exec sh -c`, `env sh -c`)
    const shellAt = toks.findIndex((t) => SHELL_VERBS.has((cleanWord(t.text).split('/').pop() ?? '').toLowerCase()))
    if (shellAt >= 0) {
      const cIdx = toks.findIndex((t, i) => i > shellAt && t.text === '-c')
      if (cIdx >= 0 && toks[cIdx + 1]) {
        const payload = toks[cIdx + 1].text
        // Positional parameters (`$1` …) are bound by the invocation itself;
        // they are not a runtime-named variable, so evaluate the rest.
        const probe = payload.replace(/\$\d+|\$[#@*?]/g, '{}')
        const why = unverifiablePayload(probe, denyReadPaths)
        if (why) return { reason: `shell -c ${why}; it cannot be verified statically`, mutates: false }
        const nested = detectShellBoundaryViolation(payload, denyReadPaths, base ?? cwdCanon, depth + 1)
        if (nested) return nested
      }
    }

    // 2) here-string payload is code for the consumer
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i]
      if (!t.text.startsWith('<<<')) continue
      let payload = t.text.slice(3)
      if (!payload) payload = toks[i + 1]?.text ?? ''
      if (!payload) continue
      const why = unverifiablePayload(payload, denyReadPaths)
      if (why) return { reason: `here-string payload ${why}`, mutates: false }
      const nested = detectShellBoundaryViolation(payload, denyReadPaths, base ?? cwdCanon, depth + 1)
      if (nested) return nested
      if (expandableGlob({ text: payload, raw: payload, quoted: false, mask: payload.split('').map(() => false) })) {
        return { reason: 'here-string payload is expanded by the shell (glob/brace)', mutates: false }
      }
    }

    // 3) a script handed to a shell/interpreter — selected the way the shell
    //    selects it: options (with their values), redirects, `/dev/stdin`, and
    //    `-c` only *before* the operand; afterwards it is just a script arg.
    for (let i = 0; i < toks.length; i++) {
      const name = normalizeProgram(cleanWord(toks[i].text).split('/').pop()!.toLowerCase())
      const sources = name === 'source' || name === '.'
      if (!sources && !SHELL_VERBS.has(name) && !INTERP_VERBS.has(name)) continue
      const rest = toks.slice(i + 1)
      const stdin = stdinSources(rest)
      // Payloads the command text never spells out cannot be checked: a module
      // name, a preload hook, or a program on stdin. Refuse rather than guess.
      const preload = PRELOAD_FLAGS[name]
      for (let j = 0; j < rest.length; j++) {
        const tt = rest[j].text
        if (!sources && (tt === '-m' || tt === '--module' || /^-m[^-]/.test(tt))) {
          return {
            reason: `${name} -m runs a module whose body is outside the command text; it cannot be verified`,
            mutates: false,
          }
        }
        const preloadHit = preload?.find((f) =>
          tt === f || tt.startsWith(`${f}=`) || (f.length === 2 && !tt.startsWith('--') && tt.startsWith(f) && tt.length > 2),
        )
        if (preloadHit) {
          // A bare module name is resolved by the interpreter's own search path,
          // not against the tracked directory; a path operand is not.
          const glued = tt === preloadHit ? toks[i + 1 + j + 1]?.text ?? '' : tt.slice(preloadHit.length)
          const arg = cleanWord(glued).replace(/^(['"])(.*)\1$/, '$2').replace(/^=/, '')
          const bareModule =
            !/^-I/.test(preloadHit) && /^[A-Za-z_][A-Za-z0-9_.-]*$/.test(arg) && !arg.startsWith('.')
          if (bareModule) continue
          return {
            reason: `${name} ${preloadHit} loads code from outside the command text; it cannot be verified`,
            mutates: false,
          }
        }
        if (!sources && /^\/dev\/(?:stdin|fd\/\d+)$/.test(cleanWord(tt))) {
          const b = stdin.hereStrings.get('0')
          if (b !== undefined) {
            const hit = interpretCodePaths(b, base, denyReadPaths)
            if (hit !== null) {
              return { reason: `${name} stdin program reads a sensitive path: ${hit}`, mutates: false }
            }
          } else if (stdin.heredocs.size === 0 && !/\d*<<-?['"]?[A-Za-z_]/.test(rawCommand)) {
            return {
              reason: `${name} reads its program from stdin; that body is not in the command text`,
              mutates: false,
            }
          }
        }
        if (!sources && tt === '-') {
          const payload = stdin.hereStrings.get('0')
          // A here-document elsewhere in the command still feeds this stdin, and
          // its body is text the heredoc scan sees.
          const heredocFed = stdin.heredocs.size > 0 || /\d*<<-?['"]?[A-Za-z_]/.test(rawCommand)
          if (payload === undefined && !heredocFed) {
            return {
              reason: `${name} reads its program from stdin; that body is not in the command text`,
              mutates: false,
            }
          }
          const hit = interpretCodePaths(payload, base, denyReadPaths)
          if (hit !== null) {
            return { reason: `${name} stdin program reads a sensitive path: ${hit}`, mutates: false }
          }
        }
      }
      const redir = stdin.files.get('0') ?? null
      let opTok: ShellTok | null = null
      let codeTok: string | null = null
      for (let j = 0; j < rest.length; j++) {
        const t = rest[j]
        // `-lc`, `-we`, `-pe`, `--eval=…` all carry the same program as `-c`.
        const flag = codeFlagAt(name, rest, j)
        if (flag) {
          codeTok = flag.code ?? ''
          break
        }
        if (t.text.startsWith('-')) {
          if (OPT_VALUE_FLAGS.has(t.text) || /^-[A-Za-z]*[oOWX]$/.test(t.text)) j++
          continue
        }
        if (/^\d*[<>]/.test(t.text)) continue
        // `deno run x.ts` / `bun run x.ts`: the subcommand is not the operand.
        if (!sources && (name === 'deno' || name === 'bun') && /^(?:run|x|test)$/.test(cleanWord(t.text))) continue
        if (/\.(?:pyc|pyo)$/i.test(cleanWord(t.text))) {
          return {
            reason: `${name} runs compiled bytecode (${cleanWord(t.text)}); its payload is not text`,
            mutates: false,
          }
        }
        opTok = t
        break
      }
      if (codeTok !== null) {
        if (!codeTok) {
          return { reason: `${name} takes inline code but none is visible; it cannot be verified`, mutates: false }
        }
        // `python3 -c` is the disclosed B8 residual; shells and perl -e are code.
        if (name !== 'perl' && !SHELL_VERBS.has(name)) {
          // Its literal paths are still operands: a relative one resolves
          // against the directory this command actually runs in.
          const hit = interpretCodePaths(codeTok, base, denyReadPaths)
          if (hit !== null) {
            return { reason: `${name} inline code reads a sensitive path: ${hit}`, mutates: false }
          }
          continue
        }
        {
          const hit = interpretCodePaths(codeTok, base, denyReadPaths)
          if (hit !== null) {
            return { reason: `${name} inline code reads a sensitive path: ${hit}`, mutates: false }
          }
        }
        const probe = codeTok.replace(/\$\d+|\$[#@*?]/g, '{}')
        const why = unverifiablePayload(probe, denyReadPaths)
        if (why) return { reason: `${name} -c ${why}; it cannot be verified statically`, mutates: false }
        const nested = detectShellBoundaryViolation(codeTok, denyReadPaths, base ?? cwdCanon, depth + 1)
        if (nested) return nested
        continue
      }
      const scanOne = (text: string): { reason: string; mutates: boolean } | null =>
        scanScriptOperand(text, base)
      const pseudoFd = STDIN_PSEUDO.has(opTok?.text ?? '')
        ? '0'
        : (opTok ? DEV_FD_RE.exec(opTok.text)?.[1] ?? null : null)
      if (opTok && pseudoFd !== null) {
        // `bash < f`, `bash <f`, `bash 3<f && bash /dev/fd/3`, and a code fd
        // fed by a here-string (`3<<<'…'`) or a here-document (`3<<EOF`).
        const here = stdin.hereStrings.get(pseudoFd)
        if (here !== undefined) {
          const why = unverifiablePayload(here, denyReadPaths)
          if (why) return { reason: `here-string on fd ${pseudoFd} ${why}`, mutates: false }
          const nested = detectShellBoundaryViolation(here, denyReadPaths, base ?? cwdCanon, depth + 1)
          if (nested) return nested
          // `source /dev/fd/3 3<<< 'cd DIR'` runs that text in *this* shell, so
          // its `cd` is this shell's new directory.
          if (sources) {
            cur = cdEffectOfText(here, base, depth + 1)
            noteCwd(cur)
          }
        } else if (stdin.heredocs.has(pseudoFd)) {
          return {
            reason: `${name} reads a here-document from fd ${pseudoFd}; it cannot be verified statically`,
            mutates: false,
          }
        } else {
          const source = stdin.files.get(pseudoFd)
          if (source) {
            const r = scanOne(source)
            if (r) return r
            if (sources) {
              cur = sourceCdEffect(canonAbs(cleanWord(source), base ?? '/'), base, depth)
              noteCwd(cur)
            }
          } else if (pseudoFd !== '0' || !/<<-?/.test(seg)) {
            return { reason: `${name} reads a script from fd ${pseudoFd}; it cannot be verified statically`, mutates: false }
          }
        }
        continue
      }
      if (opTok) {
        const r = scanOne(opTok.text)
        if (r) return r
        if (sources) {
          // The shell resolves `source $f` at run time; a target that is not a
          // literal leaves the directory after it unknown, so later relative
          // paths must fail closed rather than inherit the old one.
          const t = cleanWord(opTok.text)
          if (/[$`]|[*?\[\]{}]/.test(t)) cur = null
          else cur = sourceCdEffect(canonAbs(t, cur ?? '/'), cur)
        }
        continue
      }
      if (redir) {
        const r = scanOne(redir)
        if (r) return r
      }
    }

    // 3b) `find -exec <path>` executes that program directly, so a script it
    //     names runs even though no shell is involved. Only shebang scripts
    //     are read: a compiled binary is not source we can adjudicate.
    if (verb === 'find') {
      for (let i = 0; i < toks.length; i++) {
        if (!/^-(?:exec|execdir|ok|okdir)$/.test(toks[i].text)) continue
        const prog = cleanWord(toks[i + 1]?.text ?? '')
        if (!prog || prog === '{}' || prog === ';' || prog === '\\;') continue
        if (!/^(?:\/|\.{1,2}\/|~)/.test(prog)) continue
        const abs = canonAbs(prog, base ?? '/')
        if (!/^#!/.test(readScriptHead(abs))) continue
        const r = scanScriptOperand(prog, base)
        if (r) return r
      }
    }

    // 4) glob / brace expansion in any word the shell would expand
    for (const t of toks) {
      const ch = expandableGlob(t)
      if (!ch) continue
      return {
        reason: `word ${t.text} is expanded by the shell (glob/brace); the target cannot be resolved statically`,
        mutates: />>?/.test(seg) || /(?:^|\s)(?:rm|mv|cp|tee|install|dd)\b/.test(seg),
      }
    }

    // 4b) a program that reads a file by name: `awk`'s `getline < file` and
    //     `sed`'s `r file` / `w file` / `e cmd`. The program text is a language
    //     of its own, so the operand is taken from the program and resolved
    //     against the directory this segment runs in; a target the gate cannot
    //     name (a `-v` variable, `ENVIRON`, an unquoted word) fails closed.
    if (effVerb === 'awk' || effVerb === 'gawk' || effVerb === 'sed' || effVerb === 'gsed') {
      let prog: string | null = null
      const progParts: string[] = []
      let progFromFile = false
      let hasV = false
      for (let j = effAt + 1; j < toks.length; j++) {
        const t = toks[j].text
        if (t === '-v') {
          hasV = true
          j++                    // `-v name=value`: the value is not the program
          continue
        }
        if (t === '-f' || t === '--file' || /^--file=/.test(t) || /^-f./.test(t)) {
          progFromFile = true
          break
        }
        if (t === '-e' || t === '--expression' || /^--expression=/.test(t)) {
          const part = toks[j + 1]?.text ?? (t.includes('=') ? t.slice(t.indexOf('=') + 1) : null)
          if (part) progParts.push(part)
          else progParts.push('')
          continue
        }
        const gluedE = /^-e(.+)$/.exec(t)
        if (gluedE) {
          progParts.push(gluedE[1])
          continue
        }
        if (t.startsWith('-')) continue
        if (progParts.length === 0) progParts.push(t)
      }
      // Every `-e` program runs, so every one of them is part of the program.
      prog = progParts.length > 0 ? progParts.join(';') : null
      if (progFromFile) {
        return { reason: `${effVerb} reads its program from a file; the program cannot be verified`, mutates: false }
      }
      if (prog) {
        const asLiteral = (raw: string): string | null => {
          const quotedLit = /^(['"])([^'"]*)\1$/.exec(raw)
          if (quotedLit) return quotedLit[2]
          // An unquoted word is a file name only when it looks like one; a bare
          // identifier is a program variable (`-v f=…`, `ENVIRON[…]`).
          return /[./~]/.test(raw) && /^[\w.~/@{}+-]+$/.test(raw) ? raw : null
        }
        const reads: Array<{ found: boolean; literal: string | null; label: string }> = []
        if (effVerb === 'awk' || effVerb === 'gawk') {
          if (/\bARGV\s*\[/.test(prog)) {
            return {
              reason: 'awk assigns ARGV and reads through it; the target cannot be verified',
              mutates: false,
            }
          }
          const gi = prog.search(/\bgetline\b/)
          if (gi !== -1) {
            const tail = prog.slice(gi)
            const lt = tail.indexOf('<')
            if (lt !== -1) {
              // Cut at the statement/redirect boundary, then unwrap parentheses.
              let rhs = tail.slice(lt + 1).split(/[;}\n>]/)[0].trim()
              if (/ENVIRON|\$|\[/.test(rhs)) {
                // A computed name (`ENVIRON["HOME"] "/.npmrc"`) is not a literal.
                reads.push({ found: true, literal: null, label: 'awk getline' })
              } else {
                rhs = rhs.replace(/^\(+/, '').replace(/\)+$/, '').trim()
                reads.push({ found: true, literal: asLiteral(rhs), label: 'awk getline' })
              }
            }
          }
        } else {
          for (const m of prog.matchAll(/(?:^|[;\n{}/])\s*(?:[0-9$,/!]*)\s*([rw])\s+([^\s;]+)/g)) {
            reads.push({ found: true, literal: asLiteral(m[2]), label: `sed ${m[1]}` })
          }
          // `1r.npmrc`: sed accepts the operand glued to the command letter.
          for (const m of prog.matchAll(/(?:^|[;\n{}0-9,/!])([rw])([./~]\S*)/g)) {
            reads.push({ found: true, literal: asLiteral(m[2]), label: `sed ${m[1]}` })
          }
          if (/(?:^|[;\n{}])\s*(?:[0-9$,/!]*)\s*e(?:\s|$)/.test(prog)) {
            return { reason: 'sed e executes a shell command; it cannot be verified', mutates: false }
          }
        }
        for (const r of reads) {
          if (!r.found) continue
          if (r.literal === null) {
            return {
              reason: `${r.label} reads a name the gate cannot resolve${hasV ? ' (a -v variable)' : ''}; the target cannot be verified`,
              mutates: false,
            }
          }
          if (base === null) {
            return { reason: `${r.label} reads ${r.literal} while the working directory is not statically known`, mutates: false }
          }
          const abs = canonAbs(r.literal, base)
          if (resolvesToSensitive(abs)) {
            return {
              reason: `${r.label} reads a sensitive path: ${r.literal}`,
              mutates: false,
            }
          }
        }
      }
    }

    // The list of names a command reads can itself live in a file: `tar -T`,
    // `git config --file`. Resolve that file like any other operand.
    if (verb === 'tar') {
      for (let j = head + 1; j < toks.length; j++) {
        const t = toks[j].text
        if (t === '-T' || t === '--files-from' || /^--files-from=/.test(t) || /^-T./.test(t)) {
          return { reason: 'tar reads its member list from a file; the members cannot be verified', mutates: false }
        }
      }
    }
    if (verb === 'git' && cleanWord(toks[head + 1]?.text ?? '') === 'config') {
      for (let j = head + 2; j < toks.length; j++) {
        const t = cleanWord(toks[j].text)
        let fileLit: string | null = null
        if (t === '-f' || t === '--file') fileLit = cleanWord(toks[j + 1]?.text ?? '') || null
        const gluedFile = /^(?:-f|--file=)(.+)$/.exec(t)
        if (gluedFile) fileLit = gluedFile[1]
        if (!fileLit) continue
        if (base === null) {
          return {
            reason: `git config --file ${fileLit} while the working directory is not statically known`,
            mutates: false,
          }
        }
        if (resolvesToSensitive(canonAbs(fileLit, base))) {
          return { reason: `git config reads a sensitive file: ${fileLit}`, mutates: false }
        }
      }
    }

    // 5) relative or `..` path that lands on a sensitive prefix
    for (const [i, t] of toks.entries()) {
      const text = cleanWord(t.text)
      if (!text || text.startsWith('-')) continue
      if (i === head && !text.includes('/')) continue        // the verb itself
      if (/:\/\//.test(text)) continue
      if (base === null) {
        if (text.startsWith('/') || text.startsWith('~')) continue
        if (!text.includes('/') && !text.startsWith('.')) continue
        return { reason: `path ${text} is relative and the working directory is not statically known`, mutates: false }
      }
      const abs = canonAbs(text, base)
      if (resolvesToSensitive(abs)) {
        return { reason: `path ${text} resolves onto a sensitive path`, mutates: false }
      }
    }

    // 6) a recursive verb walking a directory that contains a sensitive path
    const recursive =
      (verb === 'grep' || verb === 'zgrep' || verb === 'rg' || verb === 'ag' || verb === 'ack') &&
        (toks.some((t) => /^-[a-zA-Z]*[rR]/.test(t.text) || /^--recursive$/.test(t.text)) ||
         verb === 'rg' || verb === 'ag' || verb === 'ack') ||
      (verb === 'find' && toks.some((t) => /^-(?:exec|execdir|ok|okdir|delete)$/.test(t.text))) ||
      RECURSIVE_DIR_VERBS.has(verb)
    if (recursive) {
      const targets = toks.slice(1).filter((t) => !t.text.startsWith('-') && t.text !== '{}' &&
        t.text !== ';' && t.text !== '\\;')
      for (const t of targets) {
        const text = cleanWord(t.text)
        if (!text) continue
        if (base === null && !text.startsWith('/') && !text.startsWith('~')) {
          return { reason: `${verb} walks ${text}, which is relative and the working directory is not statically known`, mutates: false }
        }
        const abs = canonAbs(text, base ?? '/')
        if (containsSensitive(abs)) {
          return {
            reason: `${verb} walks ${text}, which contains a sensitive path; the target cannot be resolved statically`,
            mutates: /^(?:tar|zip|cp|rsync|scp|chmod|chown)$/.test(verb),
          }
        }
      }
    }
  }

  // 6b) a heredoc fed to an interpreter is that interpreter's program. Its
  //     relative literals resolve against the directory the command runs in,
  //     which may have moved (`cd H && python3 <<'PY'`).
  {
    const re = /<<-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))/g
    let m: RegExpExecArray | null
    re.lastIndex = 0
    while ((m = re.exec(rawCommand)) !== null) {
      const delim = m[1] ?? m[2] ?? m[3]
      if (!delim) continue
      const consumer = heredocConsumer(rawCommand, m.index)
      if (!consumer || SHELL_VERBS.has(consumer) || !INTERP_VERBS.has(consumer)) continue
      const esc = delim.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      const rest = rawCommand.slice(m.index + m[0].length)
      const tm = rest.match(new RegExp(`\n[ \\t]*${esc}\r?(?=\n|$)`))
      if (!tm) continue
      const body = rest.slice(0, tm.index)
      for (const h of cwdHistory) {
        if (h === null) {
          if (/['"](?:\.{0,2}\/|\.\w)/.test(body)) {
            return {
              reason: `${consumer} heredoc uses a relative path while the working directory is not statically known`,
              mutates: false,
            }
          }
          continue
        }
        const hit = interpretCodePaths(body, h, denyReadPaths)
        if (hit !== null) {
          return { reason: `${consumer} heredoc reads a sensitive path: ${hit}`, mutates: false }
        }
      }
    }
  }

  // 7) `trap '…' EXIT` runs its action when the shell exits, i.e. in whatever
  //    directory the command has reached by then, so it is adjudicated against
  //    the final `cur`, not the directory the trap was armed in.
  for (const action of trapActions) {
    const why = unverifiablePayload(action, denyReadPaths)
    if (why) return { reason: `trap action ${why}; it cannot be verified statically`, mutates: false }
    const pathLike = /['"]?(?:\.{0,2}\/|\.\w|\/)[^\s'"]*/.test(action)
    // A trap armed inside a nested payload (a sourced script, a `bash -c`
    // body) outlives that payload, so its directory is outside anything this
    // walk can bound.
    if (depth > 0 && pathLike) {
      return {
        reason: 'trap action is armed inside a nested payload and runs in a directory this gate cannot bound',
        mutates: false,
      }
    }
    for (const h of cwdHistory) {
      if (h === null) {
        if (pathLike) {
          return {
            reason: 'trap action uses a relative path while the working directory is not statically known',
            mutates: false,
          }
        }
        continue
      }
      const nested = detectShellBoundaryViolation(action, denyReadPaths, h, depth + 1)
      if (nested) return nested
      const hit = quotedPathHit(action, h, denyReadPaths)
      if (hit !== null) return { reason: `trap action reads a sensitive path: ${hit}`, mutates: false }
    }
  }
  return null
}

/** The first bytes of a file, or '' when it cannot be read. */
function readScriptHead(p: string): string {
  try {
    const buf = Buffer.alloc(2)
    const fd = openSync(p, 'r')
    try {
      const n = readSync(fd, buf, 0, 2, 0)
      return buf.subarray(0, n).toString('utf8')
    } finally {
      closeSync(fd)
    }
  } catch {
    return ''
  }
}

/**
 * The canonical form of a script body for the one question asked of it: does
 * it name a git configuration file? Quotes and whitespace are removed, `.` and
 * `..` components are collapsed and repeated slashes folded, because the shell
 * and the filesystem accept `.git//config`, `.git/./config` and `.git"/"config`
 * as the same file (r27 N8), and the comparison is case-folded because APFS is
 * case-insensitive (`.GIT/CONFIG` is the same name). A body that never names
 * the file cannot write it; one that names it is on the deny side.
 */
function scriptBodyNamesGitConfig(body: string): boolean {
  const flat = body
    .replace(/['"`\\]/g, '')
    .replace(/\s+/g, '')
    .replace(/\/(?:\.\/)+/g, '/')
    .replace(/\/+/g, '/')
    .toLowerCase()
  return flat.includes('.git/config') || flat.includes('.gitconfig') || flat.includes('git/config')
}

/** Wrappers whose word before `git` is not the program. */
const BODY_WRAPPERS = new Set(['sudo', 'command', 'env', 'nohup', 'exec', 'time', 'nice'])

/** Lines that are comments run nothing; a body's prose is not its program. */
function stripBodyComments(body: string): string {
  return body
    .split('\n')
    .filter((line) => !/^\s*#/.test(line))
    .join('\n')
}

/** The body's commands, split where the shell would split them. */
function bodySegments(body: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: string | null = null
  for (let i = 0; i < body.length; i++) {
    const ch = body[i]
    if (quote !== null) {
      cur += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      cur += ch
      continue
    }
    if (ch === '\\') {
      cur += ch + (body[i + 1] ?? '')
      i++
      continue
    }
    if (/[;\n|&(){}]/.test(ch)) {
      out.push(cur)
      cur = ''
      continue
    }
    cur += ch
  }
  out.push(cur)
  return out
}

/** One command's words, with the quoting a shell would remove. */
function bodyWords(seg: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: string | null = null
  for (const ch of seg) {
    if (quote !== null) {
      if (ch === quote) quote = null
      else cur += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (/\s/.test(ch)) {
      if (cur !== '') out.push(cur)
      cur = ''
      continue
    }
    cur += ch
  }
  if (cur !== '') out.push(cur)
  return out
}

const BODY_SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh'])

/** `cd`'s argument, normalized the way the shell normalizes it (r29 N10). */
function normalizeBodyDir(dir: string, arg: string): string {
  const parts = dir.split('/').filter(Boolean)
  for (const part of arg.split('/')) {
    if (part === '' || part === '.') continue
    if (part === '..') parts.pop()
    else parts.push(part)
  }
  return `/${parts.join('/')}`
}

/** The `cd` argument, past its options; null when the text settles none. */
function cdArgument(words: string[]): string | null {
  for (let i = 1; i < words.length; i++) {
    const w = words[i]
    if (w === '-P' || w === '-L' || w === '--') continue
    if (w.startsWith('-')) return null
    return w
  }
  return null
}

/**
 * What a script body would do with git's configuration, read the way its own
 * commands run: `cd .git` then `cp evil config` writes `.git/config` without
 * spelling it (r28 N10) in any spelling of that `cd` (r29 N10), `git config`
 * or `git -c` writes and injects the same file (r28 N11) behind its aliases
 * and `find -exec` too (r29 N14), and `git --git-dir` is judged by the
 * repository it names (r29 N13). The directory is followed only while the
 * text settles it; a computed one is the residual every runtime target shares.
 */
function bodyGitRefusal(body: string, startDir: string, depth = 0): string | null {
  if (depth > 4) return 'its body nests shells deeper than this check reads'
  let dir = startDir
  let known = true
  for (const raw of bodySegments(stripBodyComments(body))) {
    const words = bodyWords(raw)
    if (words.length === 0) continue
    // A shell removes a backslash wherever it stands and joins what the quotes
    // kept apart: `'g'\it` is `git`, and `\git` is `git` too (r30 N15, r31 N17).
    const bare = (w: string): string => w.replace(/\\/g, '').replace(/^['"]|['"]$/g, '')
    if (bare(words[0]) === 'alias') {
      if (words.slice(1).some((w) => /(?:^|[\s='"])(?:[^\s='"]*\/)?git(?:[\s'"]|$)/.test(bare(w).replace(/\\/g, '')))) {
        return 'its body aliases git, so the program a later git runs is not settled'
      }
      continue
    }
    // A shell string and an `eval` argument are code: read them as code, with
    // the directory this body has reached (r29 N10, r30 N15b/N15c).
    for (let i = 0; i < words.length; i++) {
      const w = bare(words[i]).toLowerCase()
      const isShell = BODY_SHELLS.has(w) || /\/(?:sh|bash|zsh|dash|ksh)$/.test(w)
      if (!isShell && w !== 'eval') continue
      let inner: string | undefined
      if (w === 'eval') inner = words.slice(i + 1).map(bare).join(' ')
      else {
        for (let j = i + 1; j < words.length; j++) {
          const opt = bare(words[j])
          if (opt === '--') break
          if (/^-[A-Za-z]*c[A-Za-z]*$/.test(opt)) {
            inner = words[j + 1]
            break
          }
          if (!/^-/.test(opt)) break
        }
      }
      if (inner !== undefined && inner !== '') {
        const nested = bodyGitRefusal(bare(inner), known ? dir : startDir, depth + 1)
        if (nested !== null) return nested
      }
      if (w === 'eval') {
        i = words.length
        break
      }
    }
    // A language's own one-liner runs a program too: `python3 -c`, `node -e`,
    // `perl -e` all started `git -c` from inside a string (r32 N18). The string
    // is not shell syntax, so what matters is whether it names git at all.
    for (let i = 0; i < words.length; i++) {
      const w = bare(words[i]).toLowerCase()
      if (!/^(?:python[0-9.]*|perl|ruby|node|nodejs|php|lua|deno|bun)$/.test(w)) continue
      for (let j = i + 1; j < words.length; j++) {
        const opt = bare(words[j])
        if (opt === '--') break
        if (!/^-/.test(opt)) break
        if (!/^-[A-Za-z]*[ecrEpP][A-Za-z]*$/.test(opt) && opt !== '--eval' && opt !== '--print' && opt !== '--command') continue
        const code = words[j + 1]
        if (code === undefined) break
        if (codeNamesGit(code) || codeNamesGit(bare(code))) {
          return 'its body runs git from an interpreter string, so the program a later git runs is not settled'
        }
        break
      }
    }
    // An interpreter run on a file is code in that language, whatever the file
    // is called: `perl gitfile` with no extension still says `system('git')`
    // (r34 N20b).
    for (let i = 0; i < words.length; i++) {
      const w = bare(words[i]).toLowerCase()
      if (!/^(?:python[0-9.]*|perl|ruby|node|nodejs|php|lua|deno|bun)$/.test(w)) continue
      for (let j = i + 1; j < words.length; j++) {
        const opt = bare(words[j])
        if (opt === '--') continue
        if (/^-/.test(opt)) continue
        if (opt === '-') break
        const file = opt.startsWith('/') ? opt : `${known ? dir : startDir}/${opt}`
        const body = readScriptBody(file)
        if (body !== null && codeNamesGit(body)) {
          return `its body runs ${file} through ${w}, and that file names git, so the program a later git runs is not settled`
        }
        break
      }
    }
    if (bare(words[0]) === 'cd' || bare(words[0]) === 'pushd') {
      const arg = cdArgument(words.map(bare))
      if (arg === null || /[$~*?]/.test(arg)) {
        known = false
        continue
      }
      if (!known) continue
      dir = normalizeBodyDir(dir, arg)
      continue
    }
    if (known) {
      const tail = dir.split('/').filter(Boolean).pop()?.toLowerCase()
      if (tail === '.git') {
        // Anything that names `config` here is the file git reads, however the
        // command spells its target: `of=config`, `>config`, a code string, or
        // the bare word (r30 N16).
        for (const w of words) {
          const name = bare(w).replace(/^[<>]+/, '').replace(/^(?:of|if|file|--file|--output)=/, '')
          const folded = name.replace(/\/(?:\.\/)+/g, '/').replace(/\/+/g, '/').toLowerCase()
          if (folded.includes('config')) {
            return 'its body writes a git configuration file, so what a later git reads is not the file the check saw'
          }
        }
      }
    }
    // A wrapper's own options and arguments are not a program, and the string
    // `env -S` is handed is one: judge every `git` the words hold, wherever a
    // wrapper put it (r31 N17).
    const scan: string[] = []
    for (const w of words) {
      const b = bare(w)
      if (/\s/.test(b)) scan.push(...b.split(/\s+/).filter(Boolean))
      else scan.push(w)
    }
    const head = bare(scan[0] ?? '').toLowerCase()
    const wrapped = /^(?:sudo|command|env|nohup|exec|time|nice|timeout|xargs|stdbuf|ionice|su|runuser)$/.test(head)
    for (let i = 0; i < scan.length; i++) {
      const prog = bare(scan[i]).toLowerCase()
      if (prog !== 'git' && !prog.endsWith('/git')) continue
      const before = i > 0 ? bare(scan[i - 1]).toLowerCase() : undefined
      const reached = i === 0 || wrapped || before === undefined ||
        /^(?:-exec|-execdir|sudo|command|env|nohup|exec|time|nice|timeout|xargs)$/.test(before)
      if (!reached) continue
      let verdict
      try {
        verdict = checkGit(scan.slice(i + 1).map(bare), known ? dir : startDir)
      } catch {
        return 'its body runs git, which could not be judged'
      }
      if (!verdict.allow) {
        return `its body runs ${scan.slice(i, i + 4).map(bare).join(' ')}: ${verdict.reason}`
      }
    }
  }
  return null
}

/**
 * A string in another language folded until the names it builds are visible:
 * escapes decoded, quotes and the `+` that joins pieces removed, `chr(103)` and
 * `String.fromCharCode(103)` turned into the character they make. `'g'+'it'`
 * and `"\x67it"` are `git` again (r33 N19).
 */
function foldNumerics(code: string): string {
  return code
    // A name written as numbers is still written: `bytes([103,105,116])`,
    // `Buffer.from([103,105,116])`, `String.fromCharCode(103,105,116)` (r36 N22).
    .replace(/(?:bytes|bytearray)\(\s*\[([0-9a-fA-Fx,\s]+)\]\s*\)/g, (_m, ns: string) =>
      ns.split(',').map((n) => String.fromCharCode(Number(n.trim()))).join(''))
    .replace(/Buffer\.from\(\s*\[([0-9a-fA-Fx,\s]+)\]/g, (_m, ns: string) =>
      ns.split(',').map((n) => String.fromCharCode(Number(n.trim()))).join(''))
    .replace(/(?:String\.)?from(?:CharCode|CodePoint)\(\s*([0-9a-fA-Fx,\s]+)\)/gi, (_m, ns: string) =>
      `'${ns.split(',').map((n) => String.fromCharCode(Number(n.trim()))).join('')}'`)
    .replace(/pack\(\s*['"]?C\*?['"]?\s*,?\s*([0-9a-fA-Fx,\s]+)\)/g, (_m, ns: string) =>
      `'${ns.split(',').map((n) => String.fromCharCode(Number(n.trim()))).join('')}'`)
    .replace(/format\(\s*(\d{1,3})\s*,\s*['"]c['"]\s*\)/g, (_m, n: string) => `'${String.fromCharCode(Number(n))}'`)
    .replace(/['"]\{:c\}['"]\.format\(\s*(\d{1,3})\s*\)/g, (_m, n: string) => `'${String.fromCharCode(Number(n))}'`)
    // Perl writes characters with `sprintf` as readily as with `pack` (r38 N24).
    .replace(/sprintf\(\s*['"]((?:[^'"\\]|\\.)*%c(?:[^'"\\]|\\.)*)['"]\s*,?\s*\(?([0-9a-fA-Fx,\s]+)\)?\)/g,
      (_m, body: string, ns: string) => {
        const nums = ns.split(',').map((n) => Number(n.trim()))
        let k = 0
        return `'${body.replace(/%c/g, () => String.fromCharCode(nums[k++] ?? 0))}'`
      })
    .replace(/['"]((?:[^'"\\]|\\.)*%c(?:[^'"\\]|\\.)*)['"]\s*%\s*\(([0-9,\s]+)\)/g,
      (_m, body: string, ns: string) => {
        const nums = ns.split(',').map((n) => Number(n.trim()))
        let k = 0
        return `'${body.replace(/%c/g, () => String.fromCharCode(nums[k++] ?? 0))}'`
      })
    .replace(/(?:String\.)?fromCharCode\(\s*([0-9,\s]+)\)/gi, (_m, ns: string) =>
      ns.split(',').map((n) => String.fromCharCode(Number(n.trim()))).join(''))
    .replace(/\\N\{LATIN (?:SMALL|CAPITAL) LETTER ([A-Za-z])\}/g, (_m, ch: string) => ch)
    // `'g%c' % 105` is `gi`: the character is a number in the text.
    .replace(/('|")((?:[^'"\\]|\\.)*)%c((?:[^'"\\]|\\.)*)\1\s*%\s*(\d{1,3})/g,
      (_m, q: string, pre: string, post: string, n: string) =>
        `${q}${pre}${String.fromCharCode(Number(n))}${post}${q}`)
}

function foldCodeString(code: string): string {
  let out = code
  out = out.replace(/\\x([0-9A-Fa-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
  out = out.replace(/\\u([0-9A-Fa-f]{4})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
  out = out.replace(/\\([0-7]{1,3})/g, (_m, o: string) => String.fromCharCode(parseInt(o, 8)))
  out = out.replace(/(?:chr|String\.fromCharCode)\(\s*(\d{1,3})\s*\)/gi, (_m, d: string) => String.fromCharCode(Number(d)))
  out = out.replace(/[\s'"`+\\]/g, '')
  return out.toLowerCase()
}

/** Does a foreign-language string build the word `git`? */
function codeNamesGit(raw: string): boolean {
  const code = foldNumerics(raw)
  const word = /(?:^|[^a-z0-9_])git(?:[^a-z0-9_]|$)/
  // Every literal the string contains, in the order the language concatenates
  // them, read as one text: `['g','i','t']`, `'%s%s'%('g','it')`, `'g' 'it'`
  // and `f"{'g'}it"` are all `git` (r35 N21).
  const pieces = [...code.matchAll(/'([^'\\]*(?:\\.[^'\\]*)*)'|"([^"\\]*(?:\\.[^"\\]*)*)"/g)]
    .map((m) => m[1] ?? m[2] ?? '')
  // Pieces joined across the syntax that separates them: `g` `.` `"it"` and
  // `g` `,` `'it'` are `git` once quotes, spaces and joiners are gone (r37
  // N23d — `pack("C",103)."it"`).
  const glued = foldNumerics(code).replace(/['"\s+.,]/g, '')
  const literalsTight = pieces.join('')
  const literalsLoose = pieces.join(' ')
  // Two readings, because one is what the language joins and the other is
  // what it merely mentions: `'g'+'it'` is joined, `"git"` is a word apart.
  const joined = foldCodeString(code)
  const apart = code
    .replace(/\\x([0-9A-Fa-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\u([0-9A-Fa-f]{4})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
    .replace(/(?:chr|String\.fromCharCode)\(\s*(\d{1,3})\s*\)/gi, (_m, d: string) => String.fromCharCode(Number(d)))
    .replace(/['"`\\]/g, ' ')
    .toLowerCase()
  const foldLiteral = (text: string): string =>
    text
      .replace(/\\x([0-9A-Fa-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\([0-7]{1,3})/g, (_m, o: string) => String.fromCharCode(parseInt(o, 8)))
      .replace(/%(?:s|d|i|r|%)|\{\d*\}/g, '')
      .replace(/\s+/g, ' ')
      .toLowerCase()
      .trim()
  return (
    word.test(joined) ||
    word.test(apart) ||
    word.test(foldLiteral(literalsTight)) ||
    word.test(foldLiteral(literalsLoose)) ||
    // In the glued reading only the left edge still means anything: what
    // follows may be the next word of the argument list (`git` `,` `status`).
    /(?:^|[^a-z0-9_])git/.test(glued.toLowerCase())
  )
}

/** Scripts an interpreter runs as a file, not as a `-c` string. */
const INTERPRETER_FILE_EXT = /\.(?:py|pl|rb|php|lua|mjs|cjs|js|ts)$/

/**
 * A body that starts a program from inside its own language even when the file
 * carries no extension: `system(`, `subprocess`, `child_process`, `qx{` (r34
 * N20b — a `.pl` renamed to nothing was still not read).
 */
const INTERPRETER_CALL = /(?:\bsystem\s*\(|\bsubprocess\b|\bchild_process\b|\bexecSync\b|\bspawnSync\b|\bexecFileSync\b|\bPopen\s*\(|\bqx\s*[\s({])/

/**
 * Everything the gate can say about a script body without running it: the
 * configuration file it writes, whatever the spelling, wherever its `cd`
 * leaves it, and the git it runs.
 */
function inspectScriptBody(p: string, body: string, dir: string): string | null {
  if (scriptBodyNamesGitConfig(body)) {
    return `script ${p} writes a git configuration file, so what a later git reads is not the file the check saw`
  }
  const git = bodyGitRefusal(body, dir)
  if (git !== null) return `script ${p} ${git}`
  return null
}

/** Script names a body may run by name; the same list the gate already reads. */
const SCRIPT_FILE_EXT = /\.(?:sh|bash|zsh|ksh|dash|py|mjs|cjs|js|ts|pl|rb|php|lua)$/

/**
 * Which script in this body names a git configuration file, at any depth: the
 * r27 review ran `bash outer.sh` where only `inner.sh` named `.git/config`,
 * and the scan stopped at the file the text spelled (r27 N9). Names are
 * resolved against the script's own directory, up to four levels deep; a body
 * whose inner name is computed at runtime is the declared residual it shares
 * with every other runtime-built target.
 */
function scriptNamesGitConfig(p: string, own: string, depth: number): string | null {
  if (depth > 4) return null
  const body = own
  for (const tok of body.split(/[^A-Za-z0-9_./-]+/)) {
    if (!SCRIPT_FILE_EXT.test(tok)) continue
    const cand = tok.startsWith('/') ? tok : `${dirname(p)}/${tok}`
    if (cand === p) continue
    const inner = readScriptBody(cand)
    if (inner === null) continue
    if (inspectScriptBody(cand, inner, dirname(cand)) !== null) return cand
    const hit = scriptNamesGitConfig(cand, inner, depth + 1)
    if (hit !== null) return hit
  }
  return null
}

/** The body of a script the command may run, or null when it is not a script. */
function readScriptBody(p: string): string | null {
  try {
    const st = statSync(p, { throwIfNoEntry: false })
    if (st === undefined || !st.isFile() || st.size > 256 * 1024) return null
    return readFileSync(p, 'utf8')
  } catch {
    return null
  }
}

/** Read a script the shell is about to execute and adjudicate its body. */
function scanScriptFile(p: string, denyReadPaths: string[], cwd = dirname(p), depth = 0): string | null {
  // A script body is not adjudicated by the shape gate, so the one thing the
  // gate refuses by the write alone — a git configuration file — is refused
  // here as well, whether the body is run by bash, sh or an interpreter that
  // shells out (r26 N7). A body that names the file at all is on the deny
  // side; computing the name at runtime is the declared residual it shares
  // with every other runtime-built target.
  // throwIfNoEntry avoids an exception for every non-script operand.
  const st = statSync(p, { throwIfNoEntry: false })
  if (st === undefined) return null   // not a file on disk: nothing to execute
  if (!st.isFile()) return null
  // A script bigger than the read budget cannot be inspected; fail closed.
  if (st.size > 256 * 1024) return `script ${p} is larger than 256 KiB and cannot be verified`
  let body: string
  try {
    body = readFileSync(p, 'utf8')
  } catch {
    return `script ${p} cannot be read; it cannot be verified`
  }
  // A file an interpreter runs is code in that language, and the same question
  // is asked of it: does it build the word `git`? (r33 N19b)
  if ((INTERPRETER_FILE_EXT.test(p) || INTERPRETER_CALL.test(body)) && codeNamesGit(body)) {
    return `script ${p} names git, so the program a later git runs is not settled`
  }
  const own = inspectScriptBody(p, body, dirname(p))
  if (own !== null) return own
  const named = scriptNamesGitConfig(p, body, 0)
  if (named !== null) {
    return `script ${p} names a git configuration file through ${named}, so the program a later git runs is not settled`
  }
  if (denyReadPaths.length === 0) return null
  const hits = scanCodeForSensitivePaths(body, denyReadPaths)
  if (hits.length > 0) return `script ${p} references a sensitive path: ${hits[0]}`
  // A literal relative operand in the script (`open('.npmrc')`) resolves
  // against the directory the script runs in, which the caller tracks.
  const rel = quotedPathHit(body, cwd, denyReadPaths)
  if (rel !== null) return `script ${p} reads a sensitive path: ${rel}`
  if (/\bbase64\b[^|]*\|/.test(body) && /\b(?:sh|bash|zsh|python3?)\b/.test(body)) {
    return `script ${p} decodes and executes inline code`
  }
  const strict = strictScriptBody(body, denyReadPaths)
  if (strict) return `script ${p} ${strict}`
  const nested = detectShellBoundaryViolation(body, denyReadPaths, cwd, depth + 1)
  if (nested) return `script ${p}: ${nested.reason}`
  return null
}

/** Expansions that still name a resolvable, stable location. */
const SAFE_EXPANSIONS = [
  /\$\(\s*pwd\s*\)/g, /\$\{PWD\}/g, /\$PWD\b/g,
  /\$\{HOME\}/g, /\$HOME\b/g,
  /\$\{(?:USER|LOGNAME|USERNAME)\}/g, /\$(?:USER|LOGNAME|USERNAME)\b/g,
]

/**
 * Strip heredoc BODIES that are data (the consumer does not execute them). A
 * body fed to `bash`/`python`/`ruby`/... is code and stays visible.
 */
function stripDataHeredocBodies(command: string): string {
  const re = /<<-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))/g
  let out = command
  let m: RegExpExecArray | null
  re.lastIndex = 0
  while ((m = re.exec(command)) !== null) {
    const delim = m[1] ?? m[2] ?? m[3]
    if (!delim) continue
    if (heredocConsumer(command, m.index)) continue
    const esc = delim.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const rest = command.slice(m.index + m[0].length)
    const tm = rest.match(new RegExp(`\\n[ \\t]*${esc}\\r?(?=\\n|$)`))
    if (!tm) continue
    out = out.replace(rest.slice(0, tm.index + tm[0].length), '')
  }
  return out
}

/**
 * A quoted heredoc (`<<'JS'`) fed to a non-shell interpreter is not expanded by
 * the shell, so runtime constructs inside it are just text for the shell: the
 * code scanner handles what the interpreter would actually do. Shell consumers
 * (`bash <<'EOF'`) stay visible because they re-parse the body as a script.
 */
function stripQuotedInterpreterHeredocs(command: string): string {
  const re = /<<-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))/g
  let out = command
  let m: RegExpExecArray | null
  re.lastIndex = 0
  while ((m = re.exec(command)) !== null) {
    const delim = m[1] ?? m[2] ?? m[3]
    const quoted = m[1] !== undefined || m[2] !== undefined
    if (!delim || !quoted) continue
    const consumer = heredocConsumer(command, m.index)
    if (!consumer) continue
    const isShell = /^(?:sh|bash|zsh|dash|ksh)$/.test(consumer)
    if (!isShell && !/^(?:python|ruby|perl|node|php|lua|tclsh|wish|swift|osascript|deno|bun|rscript)/.test(consumer)) continue
    const esc = delim.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const rest = command.slice(m.index + m[0].length)
    const tm = rest.match(new RegExp(`\\n[ \\t]*${esc}\\r?(?=\\n|$)`))
    if (!tm) continue
    out = out.replace(rest.slice(0, tm.index + tm[0].length), '')
  }
  return out
}

/** B7: a literal sensitive path inside an interpreter heredoc body. */
function heredocInterpreterSensitive(command: string, denyReadPaths: string[]): string | null {
  if (denyReadPaths.length === 0) return null
  const re = /<<-?\s*(?:'([^']*)'|"([^"]*)"|\\?([A-Za-z_][A-Za-z0-9_]*))/g
  let m: RegExpExecArray | null
  re.lastIndex = 0
  while ((m = re.exec(command)) !== null) {
    const delim = m[1] ?? m[2] ?? m[3]
    if (!delim) continue
    const consumer = heredocConsumer(command, m.index)
    if (!consumer) continue
    const isShell = /^(?:sh|bash|zsh|dash|ksh)$/.test(consumer)
    if (!isShell && !/^(?:python|ruby|perl|node|php|lua|tclsh|wish|swift|osascript|deno|bun|rscript)/.test(consumer)) continue
    const esc = delim.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const rest = command.slice(m.index + m[0].length)
    const tm = rest.match(new RegExp(`\\n[ \\t]*${esc}\\r?(?=\\n|$)`))
    if (!tm) continue
    const program = rest.slice(0, tm.index)
    const hits = scanCodeForSensitivePaths(program, denyReadPaths)
    if (hits.length > 0) return `interpreter heredoc reads a sensitive path: ${hits[0]}`
    const dot = relativeDotNameHit(program, denyReadPaths)
    if (dot !== null) return `interpreter heredoc reads ${dot}`
  }
  return null
}

function detectLiteralOnlyViolation(
  rawCommand: string,
  denyReadPaths: string[] = [],
): { reason: string; mutates: boolean } | null {
  const boundary = detectShellBoundaryViolation(rawCommand, denyReadPaths)
  if (boundary) return boundary

  // A manifest script or a make target hides its body outside the command
  // text, so the body has to be read and adjudicated like any other program.
  let base: string | null = ACTIVE_CWD
  for (const seg of shellSegments(rawCommand)) {
    const w = shellWords(seg).map((t) => t.text)
    const v = (w[0] ?? '').split('/').pop()!.toLowerCase()
    if (v === 'cd' || v === 'pushd') {
      const t = cleanWord(w[1] ?? '')
      base = t && !/[$`*?[\]{}]/.test(t) ? canonicalForCompare(shellToAbsolute(t, base ?? '/')) : null
      continue
    }
    if (v === 'popd' || v === 'pushd') { base = null; continue }
    if (v === 'npm' || v === 'pnpm' || v === 'yarn' || v === 'bun') {
      const sub = (w[1] ?? '').toLowerCase()
      if (['run', 'run-script', 'start', 'test', 'stop', 'restart'].includes(sub)) {
        const why = manifestScriptRefusal(denyReadPaths, base ?? ACTIVE_CWD)
        if (why) return { reason: why, mutates: false }
      }
    }
    if ((v === 'make' || v === 'gmake') &&
        !w.slice(1).some((x) => x === '--version' || x === '--help' || x === '-v' || x === '-h')) {
      const mfIdx = w.findIndex((x) => x === '-f' || x === '--file' || x === '--makefile')
      const mf = mfIdx !== -1 ? w[mfIdx + 1] ?? null : (w.find((x) => /^-f./.test(x))?.slice(2) ?? null)
      const why = makefileRefusal(denyReadPaths, mf, base ?? ACTIVE_CWD)
      if (why) return { reason: why, mutates: false }
    }
  }

  // Read heredocs from the RAW text: a body handed to an interpreter must be
  // scanned before any pass has classified it as data and removed it.
  const codeHeredocRaw = heredocInterpreterSensitive(rawCommand, denyReadPaths)
  if (codeHeredocRaw) return { reason: codeHeredocRaw, mutates: false }

  const command = stripDataHeredocBodies(rawCommand)
  const codeLiteral = stripQuotedInterpreterHeredocs(command)

  // A heredoc fed to an interpreter is code, not data: a literal sensitive
  // path inside it must deny exactly like `python3 -c` (L5-b r3 4.4).


  for (const seg of codeLiteral.split(/\n|;|\|\||&&|\|/)) {
    let text = seg
    if (!text.trim()) continue
    // `echo`/`printf` CONTENT names no file: with no redirection it is output,
    // and with a redirection only the destination matters (the destination was
    // already adjudicated above, so it is literal when we reach this point).
    const contentOnly = text.replace(/\d?>>?\s*[^\s;|&]+/g, ' ')
    if (/^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:echo|printf|print|log)\b/.test(contentOnly) &&
        !/[<>]/.test(contentOnly)) {
      continue
    }
    // Escaped backticks and arithmetic name no file.
    text = text.replace(/\\`/g, '').replace(/\$\(\([^()]*\)\)/g, '')
    // The only expansions that stay resolvable.
    for (const re of SAFE_EXPANSIONS) text = text.replace(re, '')

    if (/\bxargs\b/.test(text)) {
      return { reason: 'target is fed through xargs; it cannot be resolved statically', mutates: /(?:^|\s)tee\b|>>?/.test(text) }
    }
    if (/(?:^|\s)eval\s/.test(text)) {
      return { reason: 'command runs through eval; its target cannot be resolved statically', mutates: false }
    }
    if (/\bprintf\s+-v\b/.test(text)) {
      return { reason: 'path is built by printf -v; it cannot be resolved statically', mutates: false }
    }
    if (/(?:^|[\s;|&(])[<>]\(/.test(text)) {
      return { reason: 'process substitution builds a path; it cannot be resolved statically', mutates: false }
    }
    const c = dynamicPathConstruct(text)
    if (c) {
      return { reason: `path is built by ${c}; the target cannot be resolved statically`, mutates: />>?/.test(text) || /(?:^|\s)tee\b/.test(text) }
    }
  }
  return null
}


/** Categories `decide()` would let through when the paths check out. */
function isAllowableVerdict(r: ClassifyResult): boolean {
  if (r.forceDeny) return false
  if (r.targetPaths.some((t) => t.startsWith('/.tmguard-'))) return false
  return ['read', 'vcs_local', 'local_exec', 'local_network', 'file_write'].includes(r.category)
}

export function classifyBashCommand(
  rawCommand: string,
  denyReadPaths: string[] = [],
  cwd?: string,
  protectedRoot?: string,
): ClassifyResult {
  const prev = ACTIVE_CWD
  const prevCanon = CANON_PER_CALL
  if (cwd) ACTIVE_CWD = cwd
  // Reuse each path's canonical form within one classification, but resolve it
  // again on the next one so filesystem changes are never served stale.
  CANON_PER_CALL = new Map()
  try {
    try {
      const result = classifyBashCommandInner(rawCommand, denyReadPaths)
      // r14: the shape allow-list governs the ALLOW side only. A verdict that is
      // already a deny keeps its more precise category and reason; one that would
      // have been allowed must first match a program+argument shape on the list.
      if (process.env.TM_GUARD_MODE !== 'legacy' && isAllowableVerdict(result)) {
        // The workspace root is fixed for the classification: `cd` moves the
        // segment's directory, never the boundary a program may live in.
        // base: the directory the shell runs in. root: the protected workspace,
        // which a `workdir` does not move — the boundary is the workspace, not
        // the directory a single call happens to start in (r17 A15).
        const shape = checkShapeGate(rawCommand, ACTIVE_CWD ?? process.cwd(), protectedRoot ?? cwd ?? process.cwd())
        if (shape) return shape
      }
      return result
    } catch (err) {
      // A path the kernel itself refuses to follow (a link loop, a component
      // that is not a directory) is not one this gate can judge, and an
      // uncaught throw is neither an allow nor a deny (r22 N1). It is a deny —
      // whatever the throw is called, an errno or a runtime type error from a
      // path the text built (a NUL byte reaches the path API as
      // `ERR_INVALID_ARG_VALUE`, not as `E*`, and r24 let it escape; r25).
      const e = err as NodeJS.ErrnoException
      const label = (typeof e?.code === 'string' && e.code) || (err instanceof Error ? err.name : 'error')
      return {
        category: 'unknown',
        reason: `a path in this command cannot be resolved (${label}), so it is refused (shape allow-list)`,
        targetPaths: [],
        mutates: false,
      }
    }
  } finally {
    ACTIVE_CWD = prev
    CANON_PER_CALL = prevCanon
  }
}

/**
 * A manifest script is a payload that lives in `package.json`, not in the
 * command. Read that file and refuse when a body names a sensitive path or
 * hands control onward; when the file cannot be read, refuse.
 */
/** A body may name a protected dotfile by bare name (`cat .npmrc`): the cwd
 * it runs in is the one the manifest lives in, so match on the basename too. */
function relativeDotNameHit(text: string, deny: string[]): string | null {
  for (const d of deny) {
    const b = d.split('/').pop() ?? ''
    if (!b.startsWith('.')) continue
    const esc = b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    if (new RegExp(`(?:^|[\\s'"()=;|&])${esc}(?=$|[\\s'"();|&])`).test(text)) return b
  }
  return null
}

function manifestScriptRefusal(deny: string[], dir = ACTIVE_CWD): string | null {
  try {
    const pkgPath = dir.replace(/\/+$/, '') + '/package.json'
    const raw = readFileSync(pkgPath, 'utf8')
    const pkg = JSON.parse(raw) as { scripts?: Record<string, string> }
    const scripts = pkg.scripts ?? {}
    const bodies = Object.values(scripts).join('\n')
    const hits = scanCodeForSensitivePaths(bodies, deny)
    if (hits.length > 0) return `whose body references a sensitive path (${hits[0]})`
    const rel = quotedPathHit(bodies, ACTIVE_CWD, deny) ?? relativeDotNameHit(bodies, deny)
    if (rel !== null) return `whose body reads ${rel}`
    if (/\b(?:curl|wget|nc|ssh|scp)\b|\|\s*(?:\S*\/)?(?:sh|bash|node|python3?)\b/.test(bodies)) {
      return 'whose body hands control to another program'
    }
    return null
  } catch (e) {
    // No manifest means the tool does nothing; an unreadable one is a payload
    // we cannot check.
    if ((e as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    return 'whose package.json cannot be read'
  }
}

/** Same rule for a Makefile: read it, refuse on a sensitive literal. */
function makefileRefusal(deny: string[], file: string | null, dir = ACTIVE_CWD): string | null {
  try {
    const target = file && file.startsWith('/') ? file : dir.replace(/\/+$/, '') + '/' + (file ?? 'Makefile')
    const raw = readFileSync(target, 'utf8')
    const hits = scanCodeForSensitivePaths(raw, deny)
    if (hits.length > 0) return `that references a sensitive path (${hits[0]})`
    const rel = quotedPathHit(raw, ACTIVE_CWD, deny) ?? relativeDotNameHit(raw, deny)
    if (rel !== null) return `that reads ${rel}`
    return null
  } catch (e) {
    if ((e as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    return 'that cannot be read'
  }
}

const SHAPE_PREFIX_WORDS = new Set(['command', 'builtin', 'exec', 'nohup', 'time', 'stdbuf', 'nice'])

/** Adjudicate every segment against the allow-list; return null when all pass. */
/**
 * A path that is one of git's configuration files, however it is spelled: the
 * repository's `.git/config` (APFS is case-insensitive, so `.GIT` is the same
 * directory), `config.worktree`, the user's `~/.gitconfig`, and the XDG one.
 * A leaf name reached through a symlink is judged by where it really lands
 * (r18 N6).
 */
/**
 * Resolve a path the way the kernel will when the write lands: every component
 * that already exists is resolved (parent directories included, so a link to
 * `.git` counts), and the missing tail is appended to that real directory
 * (r20 N1). A dangling leaf whose parent is a link is the common case:
 * `P/cfgdir_link/config` names `.git/config` before it exists.
 */
function resolveLanding(abs: string, synth?: Map<string, string>): string {
  let cur = stripPrivate(collapseDotDot(synth ? expandSynth(abs, synth) : abs))
  if (cur === UNRESOLVED_CHAIN) return cur
  for (let round = 0; round < 1024; round++) {
    const missing: string[] = []
    let probe = cur
    for (;;) {
      if (lstatSync(probe, { throwIfNoEntry: false })) break
      const cut = probe.lastIndexOf('/')
      if (cut <= 0) break
      missing.unshift(probe.slice(cut + 1))
      probe = probe.slice(0, cut)
    }
    const anchor = (() => {
      try {
        return realpathSync(probe)
      } catch {
        return resolveLinksLexical(probe)
      }
    })()
    const next = stripPrivate(collapseDotDot(
      missing.length > 0 ? `${anchor.replace(/\/+$/, '')}/${missing.join('/')}` : anchor,
    )).replace(/\/+$/, '')
    const walked = resolveLinksLexical(next)
    if (walked === cur) return cur
    cur = walked
  }
  return cur
}

/**
 * A link this same command made is not on disk when the segment that uses it is
 * checked, so it is substituted from the text: `ln -s .git gitlink && cp x
 * gitlink/` names `.git/config` two segments before either exists (r21 N1).
 */
// A link chain longer than we follow, or one that does not terminate, is not a
// path this gate can judge; it is refused rather than treated as the path it
// was spelled as (r22 N1).
const UNRESOLVED_CHAIN = '/unresolved-link-chain'

function expandSynth(abs: string, synth: Map<string, string>): string {
  let cur = abs
  for (let round = 0; round < 1024; round++) {
    const out = expandSynthOnce(cur, synth)
    if (out === cur) return cur
    cur = out
  }
  return UNRESOLVED_CHAIN
}

/** One substitution step: the first recorded name on the path wins. */
function expandSynthOnce(abs: string, synth: Map<string, string>): string {
  const parts = abs.split('/').filter((_, i) => i > 0)
  let acc = ''
  for (let i = 0; i < parts.length; i++) {
    acc += `/${parts[i]}`
    const target = synth.get(acc)
    if (target !== undefined) {
      const out = `${target.replace(/\/+$/, '')}${parts.slice(i + 1).map((x) => `/${x}`).join('')}`
      return stripPrivate(collapseDotDot(out))
    }
  }
  return abs
}

/** Walk the lexical link chain: a dangling link still names a landing place. */
function resolveLinksLexical(abs: string): string {
  let cur = abs
  for (let depth = 0; depth < 1024; depth++) {
    const st = lstatSync(cur, { throwIfNoEntry: false })
    if (!st || !st.isSymbolicLink()) return cur
    let target: string
    try {
      target = readlinkSync(cur)
    } catch {
      return cur
    }
    const next = target.startsWith('/') ? target : `${cur.slice(0, cur.lastIndexOf('/'))}/${target}`
    cur = stripPrivate(collapseDotDot(next))
  }
  return UNRESOLVED_CHAIN
}

function isGitConfigPath(p: string, at = '/', synth?: Map<string, string>): boolean {
  const check = (q: string): boolean => {
    const low = q.toLowerCase().replace(/\/{2,}/g, '/').replace(/\/+$/, '')
    return /\/\.git\/(?:config|config\.worktree)$/.test(low) ||
      /\/\.gitconfig$/.test(low) ||
      /\/git\/config$/.test(low)
  }
  const abs = p.startsWith('/') ? p : `${at.replace(/\/+$/, '')}/${p}`
  // Every shape this function answers for has `config` in its name, and a
  // record can only rewrite a name to another one. So a name without the word
  // can only reach a configuration file by being a link already on disk, and
  // `lstat` answers that without walking the chain `realpath` walks (r26).
  if (!/config/i.test(abs) && (synth === undefined || synth.size === 0)) {
    let link = false
    try {
      link = lstatSync(abs).isSymbolicLink()
    } catch {
      link = false
    }
    if (!link) return false
  }
  if (check(abs)) return true
  if (abs === UNRESOLVED_CHAIN) return true
  // A substitution that runs past its bound names nothing this gate can judge,
  // and an unresolved name is the deny side, not the spelled path (r24 H2):
  // `expandSynth` returns the sentinel and it has to be honoured here, before
  // `resolveLanding` would hand back a path it merely passed through.
  // Every step counts, not only the last: a record on the resolved directory
  // says what a file *becomes*, and the file git would read is the one the step
  // before named (`ln -s .git tmp` then `cp -l x tmp` writes `.git/config`,
  // whose record then points at `x`) (r24 N1d, r25).
  if (synth && synth.size > 0) {
    let cur2 = abs
    let next = expandSynthOnce(cur2, synth)
    if (next !== cur2) {
      let settled = false
      for (let i = 0; i < 1024; i++) {
        cur2 = next
        if (check(cur2)) return true
        next = expandSynthOnce(cur2, synth)
        if (next === cur2) { settled = true; break }
      }
      if (!settled) return true
    }
  }
  // The landing place, not the spelling: a link that dangles still names the
  // file it will become the moment the same command writes through it (r19
  // N1a–N1c), and a link that resolves is judged by where it lands (r18 N6).
  if (check(resolveLanding(abs, synth))) return true
  try {
    return check(realpathSync(abs, undefined))
  } catch {
    return false
  }
}

/** Whether a `cp`/`install` flag set asks for a link rather than a copy. */
function copyCreatesLink(rest: string[]): boolean {
  for (const a of rest) {
    if (a === '--') break
    if (!a.startsWith('-') || a === '-') break
    if (a === '--link' || a === '--symbolic-link') return true
    if (/^-[A-Za-z]*[ls]/.test(a)) return true
  }
  return false
}

/**
 * Whether a segment unpacks an archive over the directory it runs in. The file
 * set such a segment writes is the archive's, not the text's, so nothing the
 * gate read about that directory before the segment holds afterwards (r24 N3).
 */
function extractsArchive(verb: string, rest: string[]): boolean {
  const flags = rest.filter((a) => a.startsWith('-') && a !== '--')
  switch (verb) {
    case 'tar':
    case 'bsdtar':
    case 'gtar': {
      if (flags.some((a) => a === '--extract' || a === '--get' || /^-[A-Za-z]*x/.test(a))) return true
      // `tar xf a.tar` is tar's own spelling: the first operand is a bundle of
      // mode letters, not a path, and `x` anywhere in it extracts (r25 N3).
      const first = rest.find((a) => a !== '--' && !a.startsWith('-'))
      return first !== undefined && /^[A-Za-z]*x[A-Za-z]*$/.test(first) && !first.includes('/')
    }
    case 'unzip':
      // `unzip` extracts unless it only lists or tests; `-d dir` moves the
      // target, it does not change that it writes (r25 N3).
      return !flags.some((a) => /^-[A-Za-z]*(l|t|v|Z)/.test(a) && !/[xodc]/.test(a))
    case 'cpio':
      return flags.some((a) => a === '--extract' || /^-[A-Za-z]*i/.test(a))
    case '7z':
    case '7za':
    case '7zz':
      return rest.some((a) => a === 'x' || a === 'e')
    default:
      return false
  }
}

/** Directories an extraction writes into: the segment's own, plus every `-C`. */
function extractionTargets(
  rest: string[],
  base: string,
  absKey: (p: string, at: string) => string,
  verb = '',
): string[] {
  // The current directory is the target only when nothing moves it: `-C /tmp`
  // unpacks in /tmp, not in the workspace the command runs in.
  const out: string[] = []
  let moved = false
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]
    if (a === '--directory') {
      const v = rest[i + 1]
      if (v && !v.startsWith('-')) { out.push(absKey(v, base)); moved = true }
    } else if (/^-[A-Za-z]*C/.test(a)) {
      const glued = a.replace(/^-[A-Za-z]*C/, '')
      const v = glued || rest[i + 1]
      if (v) { out.push(absKey(v, base)); moved = true }
    } else if (a === '-d' || a === '--dir') {
      // `unzip -d dir archive` unpacks under `dir`, not under the cwd (r25 N3).
      const v = rest[i + 1]
      if (v && !v.startsWith('-')) { out.push(absKey(v, base)); moved = true }
    } else if (verb === 'unzip' && /^-d./.test(a) && !a.startsWith('--')) {
      // Info-ZIP also accepts the directory glued to the letter: `-d<path>`
      // (r26 N3).
      out.push(absKey(a.slice(2), base)); moved = true
    } else if (verb === '7z' || verb === '7za' || verb === '7zz') {
      // `7z x -o<dir>` writes under `<dir>`; the letter is not a word of its
      // own (r26 N3).
      const m = a.match(/^-o(.+)$/)
      if (m) { out.push(absKey(m[1], base)); moved = true }
    }
  }
  if (!moved) out.unshift(absKey('.', base))
  // Unpacking into `<repo>/.git` writes the config the repository reads from
  // `<repo>`, so the repository counts as produced too (r25 N3).
  for (const t of [...out]) {
    const clean = t.replace(/\/+$/, '')
    if (clean === '.git' || clean.endsWith('/.git')) {
      const parent = clean.slice(0, clean.lastIndexOf('/'))
      if (parent) out.push(parent || '/')
    }
  }
  return out
}

function cdpathSet(rawCommand: string): boolean {
  // The shell searches CDPATH for a relative `cd`, so a non-empty list moves the
  // directory the text seems to name. An inherited CDPATH is invisible here, and
  // a list the text assigns is not read either; either way the next directory is
  // not the one spelled (r88).
  const env = process.env.CDPATH
  if (typeof env === 'string' && env.length > 0) return true
  const m = /(?:^|[\s;&|()`])CDPATH=([^\s;&|()`]*)/.exec(rawCommand)
  return m !== null && m[1].length > 0
}

function checkShapeGate(rawCommand: string, baseDir: string, root: string): ClassifyResult | null {
  // The directory a segment runs in decides which `git` hooks are consulted and
  // which PATH entries shadow a program name, so `cd` is followed here too.
  let base = baseDir
  const refuse = (reason: string): ClassifyResult => ({
    category: 'unknown',
    reason: `${reason} (shape allow-list)`,
    targetPaths: [],
    mutates: false,
  })
  // Files this same command creates. The file-system sample behind the shape
  // gate predates the command, so a program written and then run in one line is
  // invisible to it; the text itself still names both halves (r15 RC2).
  const createdExec = new Set<string>()
  const createdAny = new Set<string>()
  // Directories an archive was unpacked into by an earlier segment: the archive
  // decides what is inside them, including links, and the text does not say. A
  // later write under one lands wherever that link points (r70).
  const unpackedHere = new Set<string>()
  // A directory a tree was copied into (r83): what it now holds is the tree's
  // business, not the text's.
  const plantedHere = new Set<string>()
  const underPlanted = (p: string): boolean => {
    if (plantedHere.size === 0) return false
    const f = foldCase(p)
    for (const u of plantedHere) if (f === u || f.startsWith(`${u}/`)) return true
    return false
  }
  const underUnpacked = (p: string): boolean => {
    if (unpackedHere.size === 0) return false
    const f = foldCase(p)
    for (const u of unpackedHere) if (f === u || f.startsWith(`${u}/`)) return true
    return false
  }
  // A directory this command made, anywhere under one it made: `cp -R tree
  // /tmp/x` makes `/tmp/x` and everything below, judged by its spelling, by
  // what a link opens, and by the landing of a link the command records (r77,
  // r78, r79).
  const underCreatedAny = (p2: string): boolean => {
    if (createdAny.size === 0) return false
    const f = foldCase(p2)
    for (const c of createdAny) {
      const fc = foldCase(c)
      const fr = foldCase(stripPrivate(realPath(c)))
      const fl = foldCase(landingOf(c))
      for (const k of [fc, fr, fl]) {
        if (f === k || f.startsWith(`${k}/`)) return true
      }
    }
    return false
  }
  const WRITES = new Set(['cp', 'mv', 'ln', 'install', 'tee', 'mkdir', 'touch', 'chmod'])
  // A name written into a PATH entry that sits inside the workspace is a program
  // the next segment can run by its bare name. The inherited PATH is judged by
  // the file that is there (r42), so the file has to be refused at the write —
  // otherwise one line plants `node_modules/.bin/cat` and then runs `cat`.
  // `/tmp` is a link to `/private/tmp` and `..` after a link lands somewhere
  // else, so the target a command names is resolved through the part of it that
  // exists before it is compared with the entry (`cd /tmp/x && tar -C
  // ../x/work/node_modules/.bin` reaches the entry in a workspace at `/tmp/x`).
  const realCache = new Map<string, string>()
  const realPath = (p: string): string => {
    const seen = realCache.get(p)
    if (seen) return seen
    const out = statSync(p, { throwIfNoEntry: false })
      ? realpathSync(p)
      : (dirname(p) === p ? p : join(realPath(dirname(p)), basename(p)))
    realCache.set(p, out)
    return out
  }
  let pathDirs: string[] | null = null
  let rootReal: string | null = null
  // macOS filesystems compare case-insensitively and ignore Unicode
  // normalisation, so `Node_Modules/.bin/cat` and `node_modules/.bin/cat` are
  // the same file on disk while the strings differ: a tree member spelled the
  // other way lands on the entry and runs (r63). Fold before comparing there.
  // The filesystem folds more than `toLowerCase` does: the long s (`ſ`, U+017F)
  // is the same letter as `s` there, so `node_moduleſ` is `node_modules` on
  // disk while the strings differ (r64). NFKC maps those compatibility forms
  // back, then lowercasing finishes the fold.
  const foldCase = (p: string): string =>
    process.platform === 'darwin' ? p.normalize('NFKC').toLowerCase() : p
  // A destination this same command creates as a link does not exist yet, so
  // the spelled name says nothing: `ln -s node_modules link && tar -C link`
  // writes the entry (r67). Where a write's destination is judged, the link the
  // command recorded is followed to its landing first.
  const landingOf = (p: string): string => {
    if (synth.size === 0) return p
    // Two steps: the path as it is on disk (its parent may be a link the command
    // did not make, `sublink -> .`), then the links this command recorded under
    // the name it actually lands on (r69).
    const abs = resolveLanding(absKey(p, base), synth)
    const once = expandSynth(abs, synth)
    return once === abs ? abs : resolveLanding(once, synth)
  }
  const plantsIntoPath = (k: string): boolean => {
    if (!k) return false
    const dirs = (pathDirs ??= inheritedWorkspacePathDirs(base, root).map(realPath))
    // No workspace entry on PATH (the ordinary shell, a plain npm script): the
    // question does not arise, and no stat is spent on it.
    if (dirs.length === 0) return false
    const real = foldCase(realPath(resolve(k)))
    return dirs.some((d) => {
      const f = foldCase(d)
      return real === f || real.startsWith(`${f}/`)
    })
  }
  // The other direction: a directory this command unpacks into contains such an
  // entry, and the archive's own names are not in the text, so an archive may
  // carry `node_modules/.bin/cat` and land it there (`tar -xzf evil.tgz` at the
  // workspace root) without any word naming the entry.
  const unpacksOverPathEntry = (k: string): boolean => {
    if (!k) return false
    const dirs = (pathDirs ??= inheritedWorkspacePathDirs(base, root).map(realPath))
    if (dirs.length === 0) return false
    // The destination may be spelled the other way too: `cp -R plain/.`
    // `Node_Modules` lands on `node_modules` while the string differs (r65).
    const real = foldCase(realPath(resolve(k)))
    return dirs.some((d) => {
      const f = foldCase(d)
      return f === real || f.startsWith(`${real}/`)
    })
  }
  // Directories this command makes, as opposed to every name it creates: `ln`
  // and `cp` also record their destination, and reading that back as "a
  // directory that exists" made the destination of a link look like a parent
  // (r24: `ln -s config .git/alias` was recorded as `.git/alias/config`).
  // Verbs that run a program of their own, whose writes are not in the text.
  const RUNS_CODE = new Set([
    'bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'node', 'nodejs', 'deno', 'bun',
    'python', 'python3', 'python2', 'perl', 'ruby', 'php', 'osascript', 'pwsh',
  ])
  let ranProgram = false
  // An archive decides what is inside the directory it is unpacked into, and a
  // program run afterwards is decided by that too: `tar -xzf evil.tgz -C sub &&
  // bash write.sh && cat x.txt` plants the entry from the script body, which no
  // text shows (r72). Running one and unpacking one do not mix in a single call.
  let extractedAny = false
  // A tree copied or moved from outside the workspace carries names the text
  // does not show, links included: after that, a bare name's winner is decided
  // by the tree, not by the text (r79).
  let wroteTreeFromOutside = false
  // Where a tree that crossed the boundary landed is not in the text: a bare
  // name may be the copy's own program whatever PATH entry it comes from (r85).
  let destUnknown = false
  // Whether the copy's destination is outside the workspace. Set by the copy
  // branch below, read by the bare-name rule above it in the source (r87).
  let destOutside = false
  // A program the same command runs writes what it likes, and the text does not
  // say where: `cp -R plain/. .` onto a PATH entry followed by `bash write.sh`,
  // `node …` or `tclsh …` that links an outside program there is one call
  // (r60, r61). Listing the interpreters is endless (tclsh, lua, awk, R …), so
  // the copy rule below asks the other way round: the copy onto an entry is
  // judged only when everything else in the command is file plumbing. Anything
  // the guard cannot read is refused instead of allowed.
  // Read-only commands that may follow an unpack: they write nothing, so the
  // archive's contents cannot decide anything through them (`ls` after a tar is
  // ordinary). Anything that can write or run stays out (r73).
  const AFTER_UNPACK_READS = new Set([
    'ls', 'pwd', 'stat', 'file', 'wc', 'head', 'tail', 'cat', 'less', 'more',
    'diff', 'cmp', 'sort', 'uniq', 'jq', 'md5', 'shasum', 'sha256sum', 'xxd',
    'od', 'strings', 'grep', 'rg', 'tree', 'du', 'df',
  ])
  const PLUMBING = new Set([
    'cp', 'mv', 'ln', 'mkdir', 'rm', 'rmdir', 'touch', 'chmod',
    'echo', 'printf', 'cat', 'tee', 'cd', 'pushd', 'popd',
  ])
  const onlyPlumbing = shellSegments(rawCommand).every((seg) => {
    const words = shellWords(seg).map((t) => cleanWord(t.text))
    let i = 0
    for (; i < words.length; i++) {
      const w = words[i]
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) continue
      if (SHAPE_PREFIX_WORDS.has(w)) {
        while (i + 1 < words.length && /^-/.test(words[i + 1])) i++
        continue
      }
      if (/^\d*[<>]/.test(w)) continue
      break
    }
    const w = words[i]
    if (!w) return true
    return PLUMBING.has((w.split('/').pop() ?? '').toLowerCase())
  })
  const madeDirs = new Set<string>()
  const createdLink = new Set<string>()
  // Names this command links into place, with their targets, so a later segment
  // is judged by what the link will open rather than by a name that is not on
  // disk yet (r21 N1).
  const synth = new Map<string, string>()
  const absKey = (p: string, at: string): string => {
    // `$PWD`, `$HOME` and `~` are how a write names a directory the text spells
    // elsewhere; reading them literally let a copy into a PATH entry go unseen
    // (`cp -R src/. $PWD/dest`) (r90).
    let q = p
    // `$HOME` is the environment value: with no HOME the shell expands it to an
    // empty string, so `$HOME/tmp` is `/tmp`, not the account's home (r95).
    q = q.replace(/\$\{?PWD\}?/g, at).replace(/\$\{?HOME\}?/g, process.env.HOME ?? '')
    if (q === '~+' || q.startsWith('~+/')) q = at + q.slice(2)
    if (q === '~' || q.startsWith('~/')) q = homedir() + q.slice(1)
    const abs = q.startsWith('/') ? q : `${at.replace(/\/+$/, '')}/${q}`
    return stripPrivate(collapseDotDot(abs)).replace(/\/+$/, '')
  }
  const READ_EXEC_VERBS = new Set([
    'cat', 'head', 'tail', 'wc', 'stat', 'file', 'less', 'more', 'diff', 'cmp',
    'sort', 'jq', 'md5', 'shasum', 'sha256sum', 'grep', 'rg', 'sed', 'awk',
    'xxd', 'od', 'strings', 'cp', 'install',
  ])
  const SHELL_BUILTINS = new Set([
    'cd', 'pushd', 'popd', 'dirs', 'echo', 'printf', 'export', 'unset', 'set',
    'pwd', 'true', 'false', 'test', '[', 'exec', 'eval', 'source', '.', 'type',
    'hash', 'alias', 'unalias', 'umask', 'read', 'shift', 'wait', 'exit',
    'return', 'trap', 'jobs', 'bg', 'fg', 'times', 'ulimit', 'command', 'builtin',
  ])
  const SCRIPT_RUNNERS = new Set([
    'bash', 'sh', 'dash', 'ksh', 'zsh', 'node', 'nodejs', 'python', 'python3',
    'ruby', 'perl', 'php', 'deno', 'bun', 'osascript', 'lua', 'tclsh',
  ])
  // A `PATH=` segment stays in effect for the segments after it, exactly as in
  // a shell; carrying it per segment let `PATH=bin && cat` pick up a workspace
  // program (r17 A6).
  let carriedPath: string | undefined
  // A PATH the text sets but does not settle (`$VAR`, a glob) decides which
  // program a bare name runs — the shell's answer, not the text's. Refused
  // rather than guessed; `$PWD` and `$HOME` are the text's own spelling and are
  // resolved (r74).
  let pathUnsettled = false
  // A `cd` whose result the text cannot settle (`cd -`, `popd`, `$VAR`) makes
  // the next segment's directory unknown; git discovery depends on it, so a git
  // segment in that state is refused rather than guessed (r18 N2).
  let baseKnown = true
  for (const seg of shellSegments(rawCommand)) {
    if (/<<-?\s*['"]?[A-Za-z_]/.test(seg)) {
      return refuse('a here-document feeds a program whose body is outside the command text')
    }
    const words = shellWords(seg).map((t) => cleanWord(t.text))
    const assigns: string[] = []
    let i = 0
    // Leading assignments and pass-through wrapper words do not change which
    // program runs, so they are stripped before the shape is judged — but the
    // assignments still decide PATH, hooks and pagers, so they are kept.
    for (; i < words.length; i++) {
      const w = words[i]
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
        assigns.push(w)
        continue
      }
      if (SHAPE_PREFIX_WORDS.has(w)) {
        // skip the wrapper's own numeric/flag arguments
        while (i + 1 < words.length && /^-/.test(words[i + 1])) i++
        continue
      }
      if (/^\d*[<>]/.test(w)) continue
      break
    }
    for (const r of createdByRedirect(seg)) {
      const rk = absKey(r, base)
      if (plantsIntoPath(rk)) return refuse(`${r} is written into a PATH entry inside the workspace, so a later segment runs it by its bare name`)
      createdAny.add(rk)
      // A configuration file is the program git runs next, whether or not this
      // command spells a `git` segment: the write alone decides what a later
      // call reads, and a script the same command is allowed to run can call
      // git itself (r25 N5).
      if (isGitConfigPath(rk, '/', synth)) {
        return refuse('this command writes a git configuration file, so what a later git reads is not the file the check saw')
      }
      // Writing through a name that is not the only name of its inode edits a
      // file the check cannot see: a hard link of `.git/config` reads as an
      // outside path (r19 N1f).
      const rst = statSync(rk, { throwIfNoEntry: false })
      if (rst && rst.isFile() && rst.nlink > 1) {
        return refuse(`${r} has more than one link, so the file this command writes may be a repository file under another name`)
      }
    }
    const pathDetail = pathAssignmentEx(assigns, base)
    const segmentPath = pathDetail.value
    if (pathDetail.unresolved) pathUnsettled = true
    else if (segmentPath !== null) pathUnsettled = false
    if (segmentPath !== null && i >= words.length) carriedPath = segmentPath
    const assignVerdict = checkAssignments(assigns)
    if (!assignVerdict.allow) return refuse(assignVerdict.reason ?? 'an assignment loads code from outside the command text')
    if (i >= words.length) continue   // a bare assignment or redirection
    const word = words[i]
    const verb = (word.split('/').pop() ?? '').toLowerCase()
    if (!verb) continue
    // The shell builtins do not come from PATH, so only a bare program word can
    // be decided by a PATH the text does not settle.
    if (pathUnsettled && !word.includes('/') && !SHELL_BUILTINS.has(verb)) {
      return refuse('this command sets a PATH the text does not settle, so which program a bare name runs is not known')
    }
    // A PATH entry this command itself just produced says nothing about what is
    // in it: the archive decides, links included — `tar -xzf outlink.tar -C
    // /tmp/o` puts `a -> <ws>/sub` there, and `PATH=/tmp/o/a cat` then runs the
    // workspace's `cat` (r75). Judged by where the entry is now; an entry that
    // does not exist yet is the same unknown.
    // After an unpack, or after a tree came in from outside, a bare name's
    // winner is not settled by the text at all — the archive or the tree
    // decides, links included. Such a name is allowed only when it still lands
    // in a system directory the gate trusts; `tar -xzf evil.tgz -C sub && cat`
    // is refused, while `tar -xzf pkg.tgz -C sub && cat sub/README` keeps
    // working because `cat` is `/usr/bin/cat` (r79).
    if ((extractedAny || wroteTreeFromOutside) && !word.includes('/') && !SHELL_BUILTINS.has(verb)) {
      const pv = segmentPath ?? carriedPath ?? process.env.PATH ?? ''
      // Where a tree that crossed out of the workspace landed cannot always be
      // read out of the text: r81–r86 kept finding new spellings (a link that
      // dangles until the command fills it, `$PWD` after `PWD=`, `~+`). Those
      // where the text settles are read precisely below; when it cannot be read
      // at all, the rule does not ask where it landed: if any entry of the PATH
      // is not a system directory, that entry could be the one the copy filled,
      // and a bare name is refused outright (r87). A tree that stays inside the
      // workspace is still read precisely.
      for (const d of destUnknown ? pv.split(':') : []) {
        const dirPath = d === '' ? base : isAbsolute(d) ? d : resolve(base, d)
        if (!trustedSystemDir(dirPath)) {
          return refuse('this command unpacks an archive or copies a tree across the boundary and then runs a bare name, while PATH names a directory that is not a system one, so which program that name runs is not in the text')
        }
      }
      let hit: string | null = null
      let producedBefore = false
      for (const d of pv.split(':')) {
        const dirPath = d === '' ? base : isAbsolute(d) ? d : resolve(base, d)
        const dk = stripPrivate(dirPath.replace(/\/+$/, ''))
        const dkReal = foldCase(stripPrivate(realPath(dk)))
        // A link that dangles now and is filled in by this same command: the
        // spelling of the target is in its text, so it is read lexically (r81).
        const dkLex = foldCase(stripPrivate(resolveLinksLexical(dk)))
        // A directory this command produced comes earlier in PATH than the
        // system one, and the file lands there only at run time: the trusted
        // hit behind it settles nothing (r79).
        if (underCreatedAny(dk) || underUnpacked(dk) || underPlanted(dk) ||
            underCreatedAny(dkReal) || underUnpacked(dkReal) || underPlanted(dkReal) ||
            underCreatedAny(dkLex) || underUnpacked(dkLex) || underPlanted(dkLex)) {
          producedBefore = true
        }
        if (lstatSync(join(dirPath, word), { throwIfNoEntry: false })) { hit = dirPath; break }
      }
      if (hit === null || producedBefore || destUnknown || !trustedSystemDir(hit)) {
        return refuse('this command unpacks an archive or copies a tree from outside and then runs a bare name, so which program that name runs is not in the text')
      }
    }
    if (!word.includes('/') && !SHELL_BUILTINS.has(verb)) {
      const assignedPath = segmentPath ?? carriedPath
      if (assignedPath !== null && assignedPath !== undefined) {
        for (const d of assignedPath.split(':')) {
          const dirKey = absKey(d === '' ? '.' : d, base)
          // The entry is judged by where it opens as well: an outside directory
          // that is a link onto one this command filled (`outer -> /tmp/o`)
          // resolves into the unpacked directory even though the spelling does
          // not (r76).
          const dirReal = foldCase(stripPrivate(realPath(dirKey)))
          // `cp -R tree /tmp/x` makes `/tmp/x` and everything under it, and the
          // archive's link rides along inside: the entry is a directory this
          // command produced even when only its ancestor is in `createdAny`
          // (r77).
          if (underCreatedAny(dirKey) || underUnpacked(dirKey) ||
              underCreatedAny(dirReal) || underUnpacked(dirReal) || !existsSync(dirKey)) {
            return refuse('a PATH this command assigns names a directory it just produced (or one that does not exist), so which program a bare name runs is not in the text')
          }
        }
      }
    }
    // A program this segment runs writes what it likes: a script may link an
    // outside program into a tree the next segment copies, and nothing in the
    // command text says so (r53). Recorded, not guessed.
    // Listing the interpreters is endless (`tclsh`, `lua`, `awk`, `R`, `make`,
    // `npm` …), so after an unpack the question is asked the other way round: only
    // file plumbing may follow, and anything else counts as a program (r61, r73).
    // A second archive beside the first adds nothing the text does not show — it
    // is still an archive, and where it lands is checked below — so extraction
    // itself stays allowed after an unpack.
    if ((extractedAny || wroteTreeFromOutside) && !PLUMBING.has(verb) &&
        !AFTER_UNPACK_READS.has(verb) && !extractsArchive(verb, words.slice(i + 1))) {
      return refuse('this command brings in a tree and then runs a program, so what the program does is decided by that tree, not by the text')
    }
    if (RUNS_CODE.has(verb)) ranProgram = true
    // `cd -`, `pushd` with no operand, `dirs`, an operand the text cannot
    // resolve: where this segment runs is not in the text, so nothing it writes,
    // links, configures or runs can be judged — not only its git discovery
    // (r19 N3).
    if (!baseKnown) {
      return refuse('the directory this command runs in is not settled by the text, so what this segment does cannot be checked')
    }
    const rest = words.slice(i + 1)
    // `~-` is OLDPWD and `~user` another account's home: neither is on disk here,
    // so a name spelled that way lands where the check cannot see it — into a
    // PATH entry as easily as anywhere else. Any segment, not only a write: an
    // unpacker's `-C` writes too (r91).
    if (rest.some((a) => /^~-(?:$|\/)/.test(a) || /^~[A-Za-z_][^/]*(?:$|\/)/.test(a) ||
        /\$(?:\{OLDPWD\}|OLDPWD(?:[^\w]|$))/.test(a))) {
      return refuse('a path named with an OLDPWD or another account home cannot be read, so where it points is not settled (shape allow-list)')
    }
    const createdProgram = [...createdExec].some((p) => p.split('/').pop() === verb)
    if (createdProgram) {
      return refuse(`this command creates a program named ${verb} and then runs it, so what runs is not the file the check saw`)
    }
    // Installing a hook is writing the program git runs next.
    for (const w of words) {
      const k = absKey(w, base)
      if (k === absKey('.git/hooks', base) || k.startsWith(`${absKey('.git/hooks', base)}/`)) {
        return refuse('this command writes into .git/hooks, which git runs outside the command text')
      }
    }
    // `..` after a symlink is applied by the kernel to the link's target, so
    // the path the command reads is not the path it spells (r15 RC7).
    for (const a of rest) {
      if (/\.\.(?:\/|$)/.test(a) && hasDotdotAcrossSymlink(a, base)) {
        return refuse(`${a} crosses a symbolic link with .., so the file the command reaches is not the one it names`)
      }
    }
    if (READ_EXEC_VERBS.has(verb)) {
      for (const a of rest) {
        if (createdLink.has(absKey(a, base))) {
          return refuse(`this command creates a hard link ${a} and then reads it, so the read target is not the file the check saw`)
        }
      }
    }
    if (SCRIPT_RUNNERS.has(verb)) {
      for (const a of rest) {
        if (createdAny.has(absKey(a, base))) {
          return refuse(`this command writes ${a} and then runs it as a script, so the program is not the one the check saw`)
        }
      }
    }
    if (segmentPath !== null) carriedPath = segmentPath
    // A config write in this same command decides what git reads next: the text
    // names both halves, so the git segment is refused (r17 B23).
    // An extraction writes whatever the archive holds, including a file the
    // gate has already read: unpacking a `fsmonitor` config over a clean
    // repository's `.git/config` left the classification looking at the old
    // file (r24 N3). The directory it unpacks into counts as produced, so a
    // following `git` there is refused.
    if (extractsArchive(verb, rest)) {
      if (ranProgram) {
        return refuse('a program runs earlier in this command and then an archive is unpacked, so what that program wrote is not settled by the text')
      }
      extractedAny = true
      // An archive can carry member names that are absolute or rewritten to an
      // absolute path, so the directory `-C` names is not where the files land:
      // `tar -xPzf evil.tar -C sub` writes `<ws>/node_modules/.bin/cat` even
      // though `sub` holds no PATH entry (r48 N1). Nothing in the text says
      // where such an archive writes, so the segment is refused, not guessed.
      // `--strip-components` is left alone: it removes leading directories and
      // cannot produce an absolute path. `unzip -P` is a password, not a mode.
      // bsdtar takes any unambiguous prefix of a long option, so `--absolute`,
      // `--absolut` and `--trans` do what the full spelling does (r49).
      // bsdtar accepts any unambiguous prefix of a long option — `--ab` is
      // `--absolute-names` on this very machine — so a prefix counts as the
      // option it abbreviates, whatever its length (r49, r50).
      const abbreviation = (a: string, full: string): boolean => {
        if (!a.startsWith('--')) return false
        const word = a.slice(2).split('=')[0]
        return word !== '' && full.startsWith(word)
      }
      const renames = (a: string): boolean => {
        if (a === '--') return false
        if (verb === 'tar' || verb === 'bsdtar' || verb === 'gtar') {
          return /^-[A-Za-z]*P/.test(a) || a === '-s' ||
            abbreviation(a, 'absolute-names') || abbreviation(a, 'transform') ||
            abbreviation(a, 'xform')
        }
        if (verb === 'cpio') return abbreviation(a, 'absolute-filenames')
        if (/^7z/.test(verb)) return /^-spf/.test(a)
        return false
      }
      const unsets = rest.filter(renames)
      // Options that run a program the text names: `-I`/`--use-compress-program`,
      // `--to-command`, `--checkpoint-action=exec=…`. The program is a name of
      // its own and is classified nowhere else in the segment.
      const tarRun = (verb === 'tar' || verb === 'bsdtar' || verb === 'gtar') &&
        rest.some((a) => a !== '--' && (/^-I/.test(a) || a.startsWith('--use-compress-program') ||
          a.startsWith('--to-command') || a.startsWith('--checkpoint-action')))
      if (tarRun) {
        return refuse('this command unpacks through a program named by the archive or by an option, so what runs is not settled by the text')
      }
      // Old-style `tar xPf evil.tar` carries the mode letters in a bare operand,
      // with no dash for the flag scan above to see (r48).
      const tarFamily = verb === 'tar' || verb === 'bsdtar' || verb === 'gtar'
      const operands = rest.filter((a) => a !== '--')
      const bundle = tarFamily ? (operands[0] ?? '') : ''
      if (unsets.length === 0 && /^[A-Za-z]*x[A-Za-z]*$/.test(bundle) && /[Ps]/.test(bundle)) unsets.push(`tar ${bundle}`)
      if (unsets.length > 0) {
        return refuse(`this command unpacks with ${unsets[0]}, which lets the archive's own member names decide where the files land, so the directory it writes is not settled by the text`)
      }
      // Every word of the segment, not only the ones the target parser knows:
      // `-C ../work/node_modules/.bin` reaches an entry in a workspace above the
      // directory the command moved into, whatever spelling gets it there (r43).
      for (const a of rest) {
        if (a === '--') continue
        const word = a.startsWith('-')
          ? a.replace(/^--?[A-Za-z-]+=?/, '')
          : a.includes('=') && a.startsWith('--') ? a.slice(a.indexOf('=') + 1) : a
        if (!word || word.startsWith('-')) continue
        const wordLand = landingOf(resolve(base, word))
        if (plantsIntoPath(wordLand)) {
          return refuse(`this command unpacks through ${word}, a PATH entry inside the workspace, so a later segment runs what it holds by its bare name`)
        }
        if (WRITES.has(verb) && underUnpacked(wordLand)) {
          return refuse(`this command writes under a directory an archive was unpacked into, so a link the archive brought decides where the write lands`)
        }
      }
      for (const d of extractionTargets(rest, base, absKey, verb)) {
        const dLand = landingOf(d)
        if (underUnpacked(dLand)) {
          return refuse(`this command unpacks an archive into a directory an earlier segment filled, so a link that archive brought decides where these files land`)
        }
        if (unpacksOverPathEntry(dLand)) {
          return refuse(`this command unpacks into ${d}, and a PATH entry inside the workspace is below it, so the archive may write a program there`)
        }
        // An archive unpacks whatever it holds, so the writing side has to judge
        // the directory it unpacks into as well: `tar -xzf evil.tgz -C
        // node_modules/.bin && cat x.txt` runs the archive's `cat` (r43).
        if (plantsIntoPath(dLand)) return refuse(`this command unpacks into ${d}, a PATH entry inside the workspace, so a later segment runs what it holds by its bare name`)
        createdAny.add(d)
        if (dLand !== d) createdAny.add(dLand)
        unpackedHere.add(foldCase(dLand))
      }
    }
    if (verb === 'git' && !baseKnown) {
      return refuse('the directory this git command runs in is not settled by the text, so the repository it would read cannot be checked')
    }
    if (verb === 'git') {
      const baseLanding = resolveLanding(base, synth)
      if ([...createdAny].some((k) => base === k || base.startsWith(`${k}/`) ||
        baseLanding === k || baseLanding.startsWith(`${k}/`))) {
        return refuse('the directory this git command runs in was produced by this command, so the repository it would read is not settled')
      }
    }
    if (verb === 'git' && [...createdAny].some((k) => isGitConfigPath(k, '/', synth))) {
      return refuse('this command writes a git configuration file, and git would read it next')
    }
    // A program this same command wrote or linked into place: the text names
    // both halves, so the run half is refused (r17 A10).
    const wordKey = absKey(word, base)
    if (wordKey && (createdLink.has(wordKey) || createdExec.has(wordKey))) {
      return refuse('this command creates the program it then runs')
    }
    // A program with more than one link shares its inode with a file somewhere
    // else, and the other name may be inside the workspace: an outward hard link
    // made by an earlier call is caught here by identity, not by name (r18 N5c).
    if (wordKey && word.includes('/')) {
      const st = statSync(wordKey, { throwIfNoEntry: false })
      const dir = wordKey.slice(0, wordKey.lastIndexOf('/')) || '/'
      if (st && st.isFile() && st.nlink > 1 && !trustedSystemDir(dir)) {
        return refuse(`${word} has more than one link, so the program that runs may be a workspace file under another name`)
      }
    }
    // A bare name runs whatever the earlier segment linked into PATH: match the
    // created file by its name, not by the path the text happens to spell out
    // (r18 N5b).
    if (!word.includes('/') &&
        [...createdLink, ...createdExec].some((p) => p.split('/').pop() === word)) {
      return refuse(`this command creates a file named ${word} and then runs that name`)
    }
    const verdict = checkShape(verb, rest, base, word, segmentPath ?? carriedPath, root)
    // `cp x .git/` writes `.git/x`, a file `createdNames` records as the
    // directory; the basename it will carry decides what git reads (r18 N6c).
    const createdList = [...createdNames(verb, rest)]
    // The destination is the last word that is an operand, not the last word:
    // `cp evil .git/config > /dev/null` ends in a redirection (r26 N6).
    const writeWords = rest.filter((a) => !/^\d*[<>]/.test(a) && !/^\/dev\//.test(a))
    if ((verb === 'cp' || verb === 'mv' || verb === 'install' || verb === 'ln' || verb === 'link' || verb === 'tee') && writeWords.length >= 2) {
      const dest = writeWords[writeWords.length - 1]
      const src = writeWords[writeWords.length - 2]
      const destAbs = absKey(dest, base)
      const destIsDir = dest.endsWith('/') || dest.endsWith('/.') ||
        (statSync(destAbs, { throwIfNoEntry: false })?.isDirectory() ?? false) ||
        // Only a link this command recorded can make the difference, and a
        // per-segment `stat` of an unchanged path is most of the perf budget.
        (synth.size > 0 &&
          (statSync(resolveLanding(expandSynth(destAbs, synth), synth), { throwIfNoEntry: false })?.isDirectory() ?? false))
      // `cp x .git` and `ln -s x .git` put the file *inside* .git; the landing
      // name is the source's own basename (r19 N1d/N1e).
      if (destIsDir && !src.endsWith('/')) {
        createdList.push(`${dest.replace(/\/+$/, '').replace(/\/\.$/, '')}/${src.split('/').pop() ?? ''}`)
      }
    }
    // `cp -R /tmp/evil/. .` copies names the text does not spell, the same way
    // an archive carries them: a tree copied from outside into a directory that
    // has a PATH entry below it is refused (r45).
    // `mv` moves a directory whole without any flag, and `cp -a` archives one;
    // a recursive test that only looks for -r/-R misses both (r46).
    const recursive = verb === 'mv' ||
      rest.some((a) => /^-[A-Za-z]*[rRa]/.test(a) || a === '--recursive' || a === '--archive')
    // Outside means outside the workspace once the source is resolved against
    // the directory the segment runs in: after `cd /tmp/x`, the source
    // `evilrel/node_modules` is outside although no prefix says so (r47).
    // `$HOME/dest`, `~/dest` and `$PWD/x` are where the shell puts things, and a
    // destination the text cannot settle is treated as across the boundary: no
    // reading of it at this moment says where the copy lands (r84).
    // `PWD=/tmp/x` or `HOME=/tmp/y` earlier in the same command moves what those
    // names mean, and `$PWD`/`$HOME` in the text then no longer say where the
    // copy lands: `PWD=/tmp/home && cp -R src/. $PWD/dest` writes outside while
    // the expansion here still says inside (r85). Such a name is left unexpanded,
    // which makes the destination unsettled.
    const pinned = (name: string): boolean =>
      new RegExp('(^|[\\s;&|()])' + name + '=').test(rawCommand)
    const homeDir = homedir()
    const expandPath = (a: string): { value: string; settled: boolean } => {
      // `~+` is the shell's name for PWD and `~-` for OLDPWD; `~user` is another
      // account's home. Only the first is readable here, and only when the
      // command has not moved PWD itself (r86).
      let v = a
      if (v === '~' || v.startsWith('~/')) {
        // `~` is HOME, and this command may have moved HOME itself (r87).
        if (pinned('HOME')) return { value: v, settled: false }
        v = homeDir + v.slice(1)
      } else if (v === '~+' || v.startsWith('~+/')) {
        // `~+` is PWD, and a command that reassigns PWD moves it (r86/r87).
        if (pinned('PWD')) return { value: v, settled: false }
        v = base + v.slice(2)
      } else if (v.startsWith('~')) {
        // `~-` is OLDPWD and `~user` is another account's home: neither is
        // readable here, and the text cannot say where they point (r87).
        return { value: v, settled: false }
      }
      // `$HOME` with no HOME is the empty string in the shell (r95).
      if (!pinned('HOME')) v = v.replace(/\$\{?HOME\}?/g, process.env.HOME ?? '')
      if (!pinned('PWD')) v = v.replace(/\$\{?PWD\}?/g, base)
      return { value: v, settled: !v.includes('$') }
    }
    const srcOf = (a: string): string => {
      const e = expandPath(a)
      return e.settled ? realPath(resolve(base, e.value)) : resolve(base, e.value)
    }
    const rootHere = (rootReal ??= realPath(root))
    const fromOutside = rest.filter((a) => !a.startsWith("-")).slice(0, -1)
      .some((a) => { const abs = srcOf(a); return !(abs === rootHere || abs.startsWith(rootHere + "/")) })
    // Only a source that is really a directory can carry names of its own;
    // `mv /tmp/x.txt .` moves the one file the text spells (r46).
    const srcIsTree = rest.filter((a) => !a.startsWith("-")).slice(0, -1).some((a) => {
      const st = statSync(srcOf(a), { throwIfNoEntry: false })
      return st ? st.isDirectory() : false
    })
    // A tree the command writes somewhere else is the same problem whichever
    // side of the boundary it came from: `/tmp` alias -> `/tmp/other`, then
    // `cp -R src/. /tmp/other/ && ls` runs the workspace script the copy left
    // there (r83). What the copy puts there is not in the text, so the
    // destination is judged as well as the source.
    const destOf = rest.filter((a) => !a.startsWith('-')).slice(-1)[0]
    const destExpanded = destOf === undefined ? null : expandPath(destOf)
    destOutside = destExpanded !== null && (() => {
      if (!destExpanded.settled) return true
      const abs = realPath(resolve(base, destExpanded.value))
      return !(abs === rootHere || abs.startsWith(rootHere + '/'))
    })()
    if (recursive && srcIsTree && (fromOutside || destOutside) &&
        (verb === 'cp' || verb === 'mv' || verb === 'install')) {
      wroteTreeFromOutside = true
      // The destination now holds names the text does not show, so a bare name
      // that resolves into it is not the system program it looks like (r83).
      // This is a separate set from `unpackedHere`: it settles which program a
      // bare name runs, not what later writes may touch.
      if (destOutside) {
        if (destExpanded !== null && destExpanded.settled) {
          plantedHere.add(foldCase(stripPrivate(realPath(resolve(base, destExpanded.value)))))
        } else {
          // Unsettled: any PATH entry could be the one the copy fills, so no bare
          // name after it can be trusted (r85).
          destUnknown = true
        }
      }
    }
    // A tree inside the workspace can still carry an outside program: a link in
    // it resolves wherever it points, and `cp -R` copies the link as it is, so
    // `src/node_modules/.bin/cat -> /tmp/evil` copied onto the entry runs EVIL
    // (r51). Following the target is a losing game: the same command can replace
    // the target after the copy (`ln -f`), delete and recreate it (`rmdir` then
    // `ln`), or leave it for whoever gets there first, and every version looked
    // correct at classification time (r55–r59). So a tree that carries any link
    // at all is refused when the copy lands on a directory that holds a PATH
    // entry: what the link will open is decided outside the copy, and no reading
    // of the tree at this moment can settle it. Plain trees are copied as before.
    // A plain tree is not harmless either: its own files are copied to paths
    // under the destination, and one of them may land exactly where the PATH
    // entry is, executable and all (`plain/node_modules/.bin/cat`, mode 755,
    // then a bare `cat`; r62). So every member is checked by where it will land.
    const LINK_BUDGET = 4096
    const carriesLink = (start: string, dest: string): boolean => {
      let budget = LINK_BUDGET
      const stack = [start]
      while (stack.length > 0) {
        const dir = stack.pop() as string
        let entries: string[]
        try { entries = readdirSync(dir) } catch { return true }
        for (const name of entries) {
          if (--budget < 0) return true
          const p = join(dir, name)
          if (plantsIntoPath(`${dest}/${relative(start, p)}`)) return true
          const st = lstatSync(p, { throwIfNoEntry: false })
          if (!st) continue
          // Anything that is not a regular file or a directory names content the
          // tree does not hold: a link, a fifo, a socket, a device.
          if (st.isSymbolicLink()) return true
          if (st.isDirectory()) { stack.push(p); continue }
          if (!st.isFile()) return true
          // A file with more than one link shares its content with a name this
          // tree does not show, so the copy carries whatever that other name is
          // (r54).
          if (st.nlink > 1) return true
        }
      }
      return false
    }
    const srcTrees = rest.filter((a) => !a.startsWith('-')).slice(0, -1)
      .map(srcOf)
      .filter((a) => statSync(a, { throwIfNoEntry: false })?.isDirectory() ?? false)
    for (const n of createdList) {
      const k = absKey(n, base)
      if (!k) continue
      // The destination may be a link this same command makes: `ln -s
      // node_modules link && cp -R plain/. link` names a directory that does
      // not exist yet when the copy is judged, so the copy is judged on where
      // the link will land (r66).
      const kLand = landingOf(k)
      // `tar -xzf symparent.tar -C sub && cp -a rel sub/a/link && cp -R plain/. sub/a/link`
      // is one command: the archive may bring `sub/a -> ..`, so the write lands in
      // the root and the copy reaches the entry (r70).
      // The unpacking verb counts too: a second archive into a directory the
      // first one filled lands wherever the first one's links point (r71).
      if (unpackedHere.size > 0) {
        const kf = foldCase(kLand)
        for (const u of unpackedHere) {
          if (kf === u || kf.startsWith(`${u}/`)) {
            return refuse(`this command unpacks an archive here and then writes into the same directory, so a link the archive brought decides where the write lands`)
          }
        }
      }
      if (recursive && srcIsTree && (verb === 'cp' || verb === 'mv' || verb === 'install') && unpacksOverPathEntry(kLand)) {
        // A tree the same command is still adding to is not the tree on disk: one
        // segment can put a link (or a copy) under `src/` and the next copy it
        // onto the entry, so what the copy carries is not what `carriesLink`
        // can see (r52).
        const grownHere = [...createdAny].some((c) => {
          const r = realPath(c)
          return srcTrees.some((t) => r === t || r.startsWith(`${t}/`))
        })
        if (fromOutside || grownHere || ranProgram || !onlyPlumbing || srcTrees.some((t) => carriesLink(t, kLand))) {
          return refuse(`this command copies a tree into ${k}, and a PATH entry inside the workspace is below it, so the copy may bring a program there`)
        }
      }
      if (plantsIntoPath(kLand)) {
        return refuse(`${n} is written into a PATH entry inside the workspace, so a later segment runs it by its bare name`)
      }
      createdAny.add(k)
      if (verb === 'mkdir') madeDirs.add(k)
      const nst = statSync(k, { throwIfNoEntry: false })
      if (nst && nst.isFile() && nst.nlink > 1) {
        return refuse(`${n} has more than one link, so the file this command writes may be a repository or workspace file under another name`)
      }
      if (verb === 'ln' && !rest.some((a) => a === '-s' || a === '--symbolic' || /^-[A-Za-z]*s/.test(a))) createdLink.add(k)
      if (verb === 'cp' || verb === 'mv' || verb === 'install') createdExec.add(k)
      // Same rule on the name the segment creates: writing git's configuration
      // is refused on the write, not only when a later segment runs git
      // (r25 N5). The link records are not all in place yet, so the landing is
      // resolved without them and against them both.
      // The name is already `stat`ed above, so the cheap half of the
      // configuration test needs no second syscall (r27, perf).
      const mayBeConfig = /config/i.test(k) || nst?.isSymbolicLink() === true || synth.size > 0
      if (mayBeConfig && isGitConfigPath(k, '/', synth.size > 0 ? synth : undefined)) {
        return refuse('this command writes a git configuration file, so what a later git reads is not the file the check saw')
      }
    }
    // A name this command removes is *not* taken out of the record: whether the
    // removal succeeds is decided by the kernel after this classification, and
    // `rm d` on a non-empty directory fails while the file under it stays. A
    // record cleared on a failed `rm` let the next segment write `.git/config`
    // through the link that was still there, and let a produced repository read
    // its config again (r24 N2a/N2b). Keeping the record can over-refuse a name
    // that really is gone; that is the side this gate errs on.
    // A rename moves the link, and the mapping has to move with it: after
    // `ln -s .git tmpalias && mv tmpalias alias`, `alias/config` is the config
    // (r22 N1). A directory rename moves everything recorded under it (r23 N1a).
    if (verb === 'mv') {
      const ops = rest.filter((a) => a !== '--' && !a.startsWith('-'))
      if (ops.length >= 2) {
        const destAbs = absKey(ops[ops.length - 1], base)
        const destDir = ops[ops.length - 1].endsWith('/') ||
          (statSync(resolveLanding(expandSynth(destAbs, synth), synth), { throwIfNoEntry: false })?.isDirectory() ?? false) ||
          madeDirs.has(destAbs)
        for (const src of ops.slice(0, -1)) {
          const srcAbs = absKey(src, base)
          const movedTo = destDir ? `${destAbs}/${srcAbs.split('/').pop() ?? ''}` : destAbs
          const target = synth.get(srcAbs) ?? resolveLanding(srcAbs, synth)
          if (target !== srcAbs && target !== srcAbs) {
            synth.delete(srcAbs)
            synth.set(movedTo, target)
          }
          for (const key of [...synth.keys()]) {
            if (!key.startsWith(`${srcAbs}/`)) continue
            const v = synth.get(key) as string
            synth.delete(key)
            synth.set(`${movedTo}${key.slice(srcAbs.length)}`, v)
          }
        }
      }
    }
    // Any spelling that grants execute counts, symbolic or octal: `chmod u=rwx`
    // adds `x` just as `chmod +x` does (r17 A12).
    // A link out of the workspace carries the workspace file's inode with it, so
    // a later call can run that inode by an outside name (r18 N5c).
    // A copy of a source that is itself a link puts a link at the destination:
    // `cp -a sym link && cp -R plain/. link` writes the entry through `link`,
    // which did not exist when the copy was judged (r68). The link's text is the
    // source's own text, read against the landing's directory.
    const linkTextOf = (a: string): string | null => {
      if (a === '--' || a.startsWith('-') || !a) return null
      const k = absKey(a, base)
      const st = lstatSync(k, { throwIfNoEntry: false })
      if (!st?.isSymbolicLink()) return null
      try { return readlinkSync(k) } catch { return null }
    }
    const copiesALink = (verb === 'cp' || verb === 'install' || verb === 'mv') &&
      rest.some((a) => linkTextOf(a) !== null)
    const linksWhatItNames = verb === 'ln' || verb === 'link' ||
      ((verb === 'cp' || verb === 'install') && copyCreatesLink(rest)) || copiesALink
    if (linksWhatItNames && rest.length > 0) {
      const operands = rest.filter((a) => a !== '--' && !a.startsWith('-'))
      const rootAbs = resolve(root)
      const rootReal = (() => {
        try { return realpathSync(rootAbs) } catch { return rootAbs }
      })()
      const inside_ = (q: string): boolean => q === rootAbs || q.startsWith(`${rootAbs}/`) ||
        (rootReal !== rootAbs && (q === rootReal || q.startsWith(`${rootReal}/`)))
      const inWorkspace = (q: string): boolean => {
        const abs = absKey(q, base)
        if (inside_(abs)) return true
        const real = resolveLanding(abs)
        return inside_(real)
      }
      // With one operand the link lands in the current directory under the
      // source's own name; with several, the last operand is the directory
      // (or, for `cp -l a b`, the new name). Every source has to be judged, not
      // the first one (r20 N2).
      const dest = operands.length > 1 ? operands[operands.length - 1] : undefined
      const destIsDir = dest === undefined
        ? true
        : dest.endsWith('/') || dest.endsWith('/.') ||
          (statSync(absKey(dest, base), { throwIfNoEntry: false })?.isDirectory() ?? false) ||
          (statSync(resolveLanding(expandSynth(absKey(dest, base), synth), synth), { throwIfNoEntry: false })?.isDirectory() ?? false) ||
          madeDirs.has(absKey(dest, base))
      const sources = destIsDir ? operands : operands.slice(0, -1)
      const landingOf = (src: string): string[] => {
        const name = src.split('/').filter(Boolean).pop() ?? ''
        if (dest === undefined) return [absKey(name, base)]
        const destAbs = absKey(dest, base)
        return [destIsDir ? `${destAbs}/${name}` : destAbs]
      }
      const symbolic = rest.some((a) => a === '-s' || a === '--symbolic' || /^-[A-Za-z]*s/.test(a))
      for (const src of sources) {
        for (const landing of landingOf(src)) {
          // The link is recorded whatever it points at: a repository can sit
          // outside the protected root and still be the repository a later `git`
          // segment reads (r22).
          // A symlink stores the text it was given, and the kernel reads that
          // text relative to the link's own directory: `ln -s config .git/alias`
          // names `.git/config`, not `<cwd>/config` (r22 N1).
          const linkDir = landing.slice(0, landing.lastIndexOf('/')) || '/'
          // The kernel resolves a relative link text against the directory the
          // link is made in as it is on disk, and that directory may itself be a
          // link (`sublink -> .`): `cp -a rel sublink/link` then names
          // `<root>/node_modules`, not `<root>/sublink/node_modules` (r69).
          const linkDirReal = resolveLanding(linkDir, synth)
          const srcText = symbolic ? src : linkTextOf(src)
          const linkTarget = srcText !== null
            ? (srcText.startsWith('/') ? stripPrivate(collapseDotDot(srcText)) : stripPrivate(collapseDotDot(`${linkDirReal}/${srcText}`)))
            : resolveLanding(absKey(src, base), synth)
          // The name may sit inside a directory that is itself a link — one the
          // command made (`tmp -> .git`, then `ln -sf x tmp`) or one that was
          // already there (`tmp -> .git`, then `ln -s x tmp`): the kernel then
          // writes `.git/x`, so the record belongs on the resolved directory
          // only. Recording the spelled name as well let the substitution match
          // `tmp/x` first and read it as the link's target file, which is how a
          // pre-set `tmp -> .git` escaped (r24 N1a–N1d, r25).
          const parentReal = linkDirReal
          const leaf = landing.split('/').pop() ?? ''
          if (parentReal !== linkDir) {
            synth.set(`${parentReal.replace(/\/+$/, '')}/${leaf}`, linkTarget)
          } else {
            synth.set(landing, linkTarget)
          }
          if (!inWorkspace(src)) continue
          // The name can be spelled inside the workspace and still land outside,
          // because a directory in the middle is a link out (`W/outlink ->
          // P/outdir`); the landing is judged after every component, not by the
          // spelling that happens to stay inside (r21 N2).
          const real = resolveLanding(expandSynth(landing, synth), synth)
          if (!inside_(landing) || !inside_(real)) {
            return refuse('this command links a workspace file to a path outside it, so a later call could run it by that name')
          }
        }
      }
      // The name a one-operand `ln`/`cp -l` creates is in the text too: running
      // it later in the same command must not read as a plain program word
      // (r20 N2b).
      if (dest === undefined) {
        for (const src of sources) {
          const name = src.split('/').filter(Boolean).pop() ?? ''
          const k = absKey(name, base)
          if (!k) continue
          if (plantsIntoPath(k)) return refuse(`${name} is written into a PATH entry inside the workspace, so a later segment runs it by its bare name`)
          createdAny.add(k)
          if (verb === 'ln' || verb === 'link') {
            if (!rest.some((a) => a === '-s' || a === '--symbolic' || /^-[A-Za-z]*s/.test(a))) createdLink.add(k)
          } else {
            createdExec.add(k)
          }
        }
      }
    }
    if (verb === 'chmod' && /(?:^|[\s,])(?:[ugoa]*[+=][rwxXst]*x|[ugoa]*\+[rwxX]|[0-7]?[1357][0-7]?[0-7]?)/i.test(rest.join(' '))) {
      for (const n of createdNames(verb, rest)) createdExec.add(absKey(n, base))
    }
    if (verdict.allow && (verb === 'cd' || verb === 'pushd' || verb === 'popd' || verb === 'dirs')) {
      const home = process.env.HOME
      const homeKnown = typeof home === 'string' && home.startsWith('/')
      if (verb === 'popd' || verb === 'dirs') {
        // The stack is not modelled, so where the next segment runs is unknown.
        baseKnown = false
      } else if (verb === 'pushd') {
        // With no operand `pushd` swaps the top two entries, and `+N`/`-N`
        // rotate the stack: neither is a directory this text names (r19 N3b).
        const moves = rest.filter((a) => a !== '--' && a !== '-P' && a !== '-L')
        baseKnown = false
        if (moves.length === 1 && !moves[0].startsWith('-') && !/^[+-]\d+$/.test(moves[0]) &&
            !moves[0].includes('$') && !/[*?[]/.test(moves[0])) {
          // `~+`, `~-`, `~user` and a reassigned HOME/PWD are read the same way
          // `cd` reads them, so `pushd ~+` is PWD and not `<home>+` (r90).
          const e = expandPath(moves[0])
          const direct = e.value.startsWith('/') || e.value === '.' || e.value === '..' ||
            e.value.startsWith('./') || e.value.startsWith('../')
          // `pushd` changes directory the way `cd` does, CDPATH search included (r89).
          if (e.settled && !(cdpathSet(rawCommand) && !direct)) {
            base = collapseDotDot(resolve(base, e.value))
            baseKnown = true
          }
        }
      } else {
        // `cd -- dir`, `cd -P dir`, bare `cd`, `cd --` and `cd -` are all legal,
        // and the shell's own reading decides which directory is next: `--` ends
        // the options, so `cd -- -P` enters `-P` (r19 N3c), and no operand at
        // all goes HOME (r19 N3a).
        let target: string | undefined
        let unknown = false
        let endOpts = false
        for (const a of rest) {
          if (!endOpts && a === '--') { endOpts = true; continue }
          // `--` ends the options, but `-` stays OLDPWD in the shell's own
          // reading, so `cd -- -` is not the directory named `-` (r20 N3).
          if (a === '-') { unknown = true; break }
          // Only -L and -P leave the directory settled; `cd -e`/`-n`/`-@` are
          // rejected by the shell and the directory does not move (r21 N4).
          if (!endOpts && /^-[LP]+$/.test(a)) continue
          if (!endOpts && /^-[A-Za-z@]+$/.test(a)) { unknown = true; break }
          if (!endOpts && a.startsWith('-')) { unknown = true; break }  // an option we do not model
          target = a
          break
        }
        if (unknown) {
          baseKnown = false
        } else if (target === undefined) {
          baseKnown = homeKnown
          if (homeKnown) base = collapseDotDot(home)
        } else if (target.includes('$') || /[*?[]/.test(target)) {
          baseKnown = false
        } else if (target === '~') {
          baseKnown = homeKnown
          if (homeKnown) base = collapseDotDot(home)
        } else if (target === '~+') {
          // `~+` is PWD, which is where the shell already is.
        } else if (target === '~-' || target.startsWith('~-/') || target.startsWith('~+')) {
          // `~-` is OLDPWD, and `~+/x` is PWD/x only while PWD is settled; both
          // are refused rather than guessed (r22 N2).
          baseKnown = false
        } else if (target.startsWith('~/')) {
          baseKnown = homeKnown
          if (homeKnown) base = collapseDotDot(target.replace(/^~/, home))
        } else {
          // `CDPATH` makes a relative `cd` search that list first, and the list is
          // either inherited or assigned by this text; neither is read here, so a
          // relative target no longer says where the shell goes (r88).
          const cdpath = cdpathSet(rawCommand)
          // Bash skips CDPATH only for an absolute name, or one whose first
          // component is `.` or `..` — `.foo` is not that (r89).
          const direct = target.startsWith('/') || target === '.' || target === '..' ||
            target.startsWith('./') || target.startsWith('../')
          const cdpathWins = cdpath && !direct
          if (cdpathWins) {
            baseKnown = false
          } else {
            const next = target.startsWith('/') ? collapseDotDot(target) : collapseDotDot(`${base}/${target}`)
            // The shell's `cd` fails and leaves the directory where it was when the
            // target is not a directory, so the next segment still runs in `base`
            // (r22 N2). A directory this same command creates counts.
            const exists = statSync(resolveLanding(expandSynth(next, synth), synth), { throwIfNoEntry: false })?.isDirectory() ?? false
            if (!exists && !createdAny.has(next)) {
              baseKnown = false
            } else {
              base = next
            }
          }
        }
      }
    }
    if (!verdict.allow) return refuse(verdict.reason ?? 'the command does not match an allowed shape')
  }
  return null
}

function classifyBashCommandInner(
  rawCommand: string,
  denyReadPaths: string[] = [],
): ClassifyResult {

  // A startup file or preload hook runs code that is nowhere in this text, so
  // no later check can clear it. Refuse before the category shortcuts do.
  for (const seg of shellSegments(rawCommand)) {
    for (const m of seg.matchAll(/(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=/g)) {
      if (STARTUP_VARS.has(m[1])) {
        return {
          category: 'unknown',
          reason: `${m[1]} loads code the command text does not contain; it cannot be verified`,
          targetPaths: [],
          mutates: false,
        }
      }
    }
  }
  // Commands whose payload is a manifest, Makefile, rc file or name list kept
  // outside this text. Nothing downstream can read those, so refuse here.
  let base: string | null = ACTIVE_CWD
  for (const seg of shellSegments(rawCommand)) {
    const w = shellWords(seg).map((t) => t.text)
    const v = (w[0] ?? '').split('/').pop()!.toLowerCase()
    if (v === 'cd' || v === 'pushd') {
      const t = cleanWord(w[1] ?? '')
      base = t && !/[$`*?[\]{}]/.test(t) ? canonicalForCompare(shellToAbsolute(t, base ?? '/')) : null
      continue
    }
    if (v === 'popd' || v === 'pushd') { base = null; continue }
    if (v === 'npm' || v === 'pnpm' || v === 'yarn' || v === 'bun') {
      if (w.slice(1).some((t) => t === 'run' || t === 'run-script' || t === 'start' || t === 'test')) {
        const why = manifestScriptRefusal(denyReadPaths)
        if (why) {
          return { category: 'unknown', reason: `${v} runs a script ${why}`, targetPaths: [], mutates: false }
        }
      }
    }
    if (v === 'make' || v === 'gmake') {
      for (const t of w.slice(1)) {
        if (t === '-f' || t === '--file' || t === '--makefile' || /^-f./.test(t) ||
            t === '-C' || t === '--directory' || /^-C./.test(t)) {
          const mfIdx = w.findIndex((x) => x === '-f' || x === '--file' || x === '--makefile')
          const mf = mfIdx !== -1 ? w[mfIdx + 1] ?? null : (w.find((x) => /^-f./.test(x))?.slice(2) ?? null)
          const why = makefileRefusal(denyReadPaths, mf)
          if (why) {
            return { category: 'unknown', reason: `make reads a Makefile ${why}`, targetPaths: [], mutates: false }
          }
        }
      }
    }
    if ((v === 'bash' || v === 'sh' || v === 'zsh' || v === 'dash' || v === 'ksh') &&
        w.slice(1).some((t) => t === '--rcfile' || t === '--init-file' || /^--(?:rcfile|init-file)=/.test(t))) {
      return {
        category: 'local_exec',
        reason: `${v} reads a startup file named on the command line; its body cannot be verified`,
        targetPaths: [],
        forceDeny: true,
        mutates: false,
      }
    }
    if (v === 'zip' && w.slice(1).some((t) => t === '-@' || /^-[A-Za-z]*@/.test(t))) {
      return {
        category: 'unknown',
        reason: 'zip reads its member list from stdin; the members cannot be verified',
        targetPaths: [],
        mutates: false,
      }
    }
    if (v === 'cpio') {
      // `-o`/`--create` takes its member list from stdin; extraction from a
      // literal archive operand is an ordinary write.
      const creates = w.slice(1).some((t) => t === '-o' || t === '--create' || /^-[A-Za-z]*o[A-Za-z]*$/.test(t))
      const literalInput = /(?:^|\s)\d*<\s*\S+$/.test(seg.trim())
      if (creates || !literalInput) {
        return {
          category: 'unknown',
          reason: 'cpio reads its member list from stdin; the members cannot be verified',
          targetPaths: [],
          mutates: false,
        }
      }
    }
    if (['gzip', 'gunzip', 'zstd', 'bzip2', 'xz'].includes(v) &&
        w.slice(1).some((t) => /^-[A-Za-z]*[rR]/.test(t))) {
      return {
        category: 'unknown',
        reason: `${v} recurses into a directory and reads whatever it contains`,
        targetPaths: [],
        mutates: false,
      }
    }
  }
  let command = rawCommand
  try {
    // Catastrophic patterns are checked on the WHOLE command before splitting —
  // fork bombs and similar span ; and | characters, so per-segment checks
  // would let them slip through. This also covers `rm -rf /` smuggled inside
  // a heredoc body.
  const catastrophic = matchCatastrophic(command)
  if (catastrophic) return catastrophic

  // f-round-6 B-F5-1: heredoc bodies are opaque code hidden by the collapse
  // below — adjudicate them (exec family / python shell-out / destructive /
  // network) before the body text is lost.
  const heredocDanger = heredocBodyDanger(command)
  if (heredocDanger) {
    return {
      category: 'unknown',
      reason:
        heredocDanger.kind === 'delete'
          ? `heredoc body runs inline code that deletes files; target cannot be resolved statically (${heredocDanger.signal})`
          : `heredoc body reaches the network or executes unverifiable code (${heredocDanger.signal}); cannot prove offline`,
      targetPaths: [],
      mutates: heredocDanger.kind === 'delete',
    }
  }

  // Heredoc bodies are local script code — collapse them into one marker so
  // the ; / | / && inside them don't create false unknown segments.
  command = stripHeredocs(command)

  // B2: normalize ${HOME...} / $H-alias expansions before any path extraction.
  command = normalizeEnvForms(command)
  // B1/B2 round 2: resolve cwd and literal bindings before judging what is left.
  command = resolveStaticallyKnown(command)

  // L5-b 0.3.0 B1/B2: a path built from a variable the gate cannot resolve
  // (`/Users/$USER/…`) or from a command substitution (`$(…)`, backticks,
  // `<(…)`) has an unknown read/write target. Recorded here and adjudicated
  // AFTER per-segment classification, so an explicit sensitive-path hit keeps
  // its forced-deny reason instead of being downgraded to "unknown".
  const dynamicPath = findUnresolvedDynamicPath(command)

  // B4: ex/ed/vim silent-mode editing streams whose payload writes an
  // absolute path or shells out — cross-segment, checked on the whole line.
  const stdinEditor = detectStdinEditorEscape(command)
  if (stdinEditor) return stdinEditor

  // Keep the caller's original text: the normalizers below rewrite `sh -c`
  // bodies and env forms, which would hide `xargs … sh -c 'cat $F'`.
  const rawCommandForLiteralCheck = rawCommand

  const segments = splitCommandSegments(command)

  if (segments.length === 0) {
    return { category: 'read', reason: 'Empty command', targetPaths: [] }
  }

  // H3b/F4: a segment reading interpreter CODE from stdin (`python3 -`,
  // `node /dev/stdin`, …) is unverifiable — the code may arrive from an
  // upstream pipeline (already split away here) or the terminal, neither is
  // on the command line. Fail closed. Heredoc-fed interpreters were collapsed
  // by stripHeredocs and keep their historical scanned path.
  // f-round-2 B6: strip pass-through wrappers per segment first so
  // `… | nohup python3 -`, `… | command python3 -`, `… | (python3 -)`,
  // `… | X=1 nohup python3 -` all hit this rule — splitCommandSegments cut
  // the pipe away before classifySingleCommand, where the wrapper strip
  // alone cannot see the upstream pipe and would return local_exec ALLOW.
  const stdinCode = segments.find((p) =>
    /^(?:ruby|perl|php|python\d*|node|nodejs)\s+(?:\/dev\/(?:stdin|fd\/\d+)|-)\s*$/.test(stripWrappers(p)),
  )
  if (stdinCode) {
    return {
      category: 'unknown',
      reason: `interpreter reads code from stdin (unverifiable): ${stdinCode.trim().slice(0, 60)}`,
      targetPaths: [],
    }
  }

  const results = segments.map((p) => classifySingleCommand(p, denyReadPaths))

  // Track `cd` across segments so relative paths after `cd dir && …` resolve
  // under `dir` instead of the process cwd (prevents false denials for
  // archive/move/truncate chains inside a subdirectory). The extracted paths
  // are re-resolved per segment against the directory in effect there.
  const cdPattern = /^cd\s+(?:--\s+)?(?:"([^"]*)"|'([^']*)'|(\S+))/i
  let baseDir = process.cwd()
  const resolvedReads: string[] = []
  const resolvedWrites: string[] = []
  const denyPrefixes = denyReadPaths.map((p) => expandHome(p).replace(/\/+$/, ''))
  for (let i = 0; i < segments.length; i++) {
    const s = segments[i]
    const cd = s.match(cdPattern)
    if (cd) {
      const target = cd[1] ?? cd[2] ?? cd[3]
      baseDir = resolve(
        target.startsWith('/')
          ? target
          : target.startsWith('~')
            ? expandHome(target)
            : resolve(baseDir, target),
      )
      continue
    }
    const dir = baseDir
    for (const p of extractWritePaths(s)) {
      resolvedWrites.push(toAbsolute(p, dir))
    }
    // Preserve targets the per-segment classifier resolved itself (e.g. the
    // starting directory of `find -delete`/`find -exec rm`) when the generic
    // token extractor cannot read the find grammar.
    const segResult = results[i]
    if (segResult && segResult.category === 'file_write') {
      for (const p of segResult.targetPaths) {
        resolvedWrites.push(toAbsolute(p, dir))
      }
    }
    for (const p of extractReadPaths(s)) {
      resolvedReads.push(toAbsolute(p, dir))
    }
    // Command substitution bodies ($(...) / `…`) are re-classified as their
    // own commands: `echo $(cat ~/.ssh/id_rsa)` must be denied even though
    // the outer segment is just echo + a token. B7: a substitution's verdict
    // is part of the segment — `echo $(cp a /outside)` / `echo $(ruby -e
    // 'File.write(...)')` must not be absorbed as a benign read.
    // F2: bash re-unescapes nested backtick bodies one layer per re-parse
    // (`echo \`echo \\\`id\\\`\`` executes the innermost `id`) — unescape to
    // a fixpoint, re-extract, and re-classify at every layer so a command
    // hidden behind ≥2 escaped backtick layers (gzip -I sh at depth 2) fails
    // closed here just like in index.ts's deep loop.
    for (const { body, bt } of extractCommandSubstitutions(s)) {
      let inner = classifyBashCommand(body, denyReadPaths)
      let cur = body
      for (let g = 0; g < 8; g++) {
        const norm = unescapeSubstitutionBody(cur, bt)
        if (norm === cur) break
        const ci = classifyBashCommand(norm, denyReadPaths)
        if (PRIORITY.indexOf(ci.category) < PRIORITY.indexOf(inner.category)) {
          inner = ci
        }
        const nxt = extractCommandSubstitutions(norm)
        if (nxt.length === 0) break
        cur = nxt[0]!.body
      }
      if (inner.forceDeny) {
        resolvedReads.push(...(inner.targetPaths.length > 0 ? inner.targetPaths : [dir]))
      }
      if (PRIORITY.indexOf(inner.category) < PRIORITY.indexOf(results[i].category)) {
        results[i] = {
          ...inner,
          reason: `Command substitution ${inner.category}: ${inner.reason}`,
        }
        // resolvedWrites was collected before this merge; fold in the
        // substitution's targets so `echo $(cp a /etc/evil2)` reports /etc/evil2.
        for (const p of inner.targetPaths ?? []) {
          resolvedWrites.push(toAbsolute(p, dir))
        }
      } else if (inner.category === 'file_write' && results[i].category === 'file_write') {
        // Same severity: union the write targets. Without this,
        // `cat x > >(tee /etc/evil)` keeps the process-substitution token
        // itself (`>(tee …`) as the target and loses /etc/evil.
        results[i] = {
          ...results[i],
          targetPaths: [...new Set([...(results[i].targetPaths ?? []), ...(inner.targetPaths ?? [])])],
        }
        // resolvedWrites was collected from the pre-merge segment; fold in the
        // substitution's targets so the final path check sees /etc/evil.
        for (const p of inner.targetPaths ?? []) {
          resolvedWrites.push(toAbsolute(p, dir))
        }
      }
    }
    // Interpreter -c/-e code strings: scan for sensitive path references the
    // token extractor cannot see (python3 -c "print(open('/Users/alice/.ssh/id_rsa').read())").
    const firstWordCode = s.trim().split(/\s+/)[0]?.toLowerCase().split('/').pop() ?? ''
    // R11-followup: versioned/ABI python names (python3.12, python3.12m,
    // pypy3) share python3's -c inline-code surface — the hardcoded map only
    // knows the bare literals, so mirror PY_INTERPRETER_RE here or a
    // `python3.12 -c "print(open('/Users/x/.ssh/id_rsa').read())"` would
    // slip the sensitive-path scan entirely.
    const codeFlags =
      PY_INTERPRETER_RE.test(firstWordCode) ? ['-c'] : INTERPRETER_CODE_FLAGS[firstWordCode]
    if (codeFlags) {
      for (const flag of codeFlags) {
        // R14 W1: escape-aware extraction (\" inside an inner quoted string
        // must not truncate the code).
        const codeText = extractFlagArgument(s, flag)
        if (codeText) {
          for (const hit of scanCodeForSensitivePaths(codeText, denyReadPaths)) {
            resolvedReads.push(hit)
          }
        }
      }
    }
    // cd-context: a segment executed inside a denyReadPaths directory exposes
    // that directory even with no path argument (`cd ~/.ssh && ls`) or with a
    // bare relative name (`cd ~/.ssh && cat id_rsa` — `id_rsa` has no '/', so
    // extractReadPaths would not collect it). Treat any non-echo/printf/cd
    // segment running inside a sensitive dir as a sensitive read.
    if (dir !== process.cwd() && denyPrefixes.some((pref) => dir === pref || dir.startsWith(pref + '/'))) {
      const first = s.trim().toLowerCase().split(/\s+/)[0]
      if (!['echo', 'printf', 'cd'].includes(first)) resolvedReads.push(dir)
    }
    // find -exec: `find / -name id_rsa -exec cat {} \;` carries no literal
    // sensitive path — the name is a `-name` pattern and `{}` a placeholder —
    // but find resolves real sensitive files and -exec reads their content.
    // Precise private-key / credential file names only, so generic
    // `find -name "*.ts" -exec cat` and name-only listings stay allowed.
    const findHit = scanFindExecForSensitiveRead(s, denyReadPaths)
    if (findHit) resolvedReads.push(findHit)
  }

  // Priority order for "most restrictive"
  const priority = PRIORITY

  let worst: ClassifyResult = results[0]
  for (const r of results) {
    if (r.forceDeny) return r
    if (priority.indexOf(r.category) < priority.indexOf(worst.category)) {
      worst = r
    }
  }

  // Sensitive-path restriction: ANY extracted path (read or write target)
  // under a denyReadPaths prefix blocks the whole command. Extraction runs
  // per segment (not on the whole string) so that an `echo`/`printf` prefix
  // cannot mask a sensitive read later in a chain.
  const deniedPath = denyHitFor(
    [...resolvedReads, ...resolvedWrites],
    denyReadPaths,
  )
  if (deniedPath) {
    return {
      category: worst.category === 'file_write' ? 'file_write' : 'read',
      reason: `Sensitive path access blocked (denyReadPaths): ${deniedPath}`,
      targetPaths: [deniedPath],
      forceDeny: true,
    }
  }

  // L5-b 0.3.0 B1/B2: unknown target wins over a generic allow, but loses to
  // the forced deny above (a literal sensitive path inside the same command).
  if (dynamicPath) {
    return {
      category: 'unknown',
      reason: `path built from an unresolved variable or substitution (cannot resolve target): ${dynamicPath}`,
      targetPaths: [],
    }
  }

  // L5-b r2 B1/B2 (round 3): a read/write target built by a substitution,
  // `${NAME:?}`-style expansion or `$'…'` cannot be resolved statically, even
  // when the construct looks harmless. Adjudicated after the sensitive-path
  // deny (a literal sensitive path keeps its forced-deny reason) and after the
  // unresolved-variable rule, but before any allow.
  // Only a would-be ALLOW is overridden: an already-denied command keeps its
  // more specific category (e.g. `file_write` for an xargs-fed archive verb).
  // A runtime-built WRITE destination fails closed on its own: the command
  // would otherwise classify as `file_write`, which is allowed inside a
  // protected prefix — exactly where a redirected write is not yet known.
  const dynamicWrite = detectDynamicWriteDestination(rawCommand)
  if (dynamicWrite) {
    return {
      category: 'unknown',
      reason: `${dynamicWrite.reason} (literal-only path rule)`,
      targetPaths: [],
      mutates: true,
    }
  }

  // 0.3.0 strict literal grammar: every command is adjudicated, not only the
  // ones that happened to land in `read`/`local_exec`. Gating this on the
  // generic verdict was the r3 root cause — a mutating verb (`gzip`, `dd`) or a
  // `mixed` verdict skipped the rule entirely.
  // An already-denied verdict keeps its more specific category; the rule only
  // has to close the gap where the generic verdict would have been an allow
  // (including `file_write` inside a protected prefix).
  const alreadyDenied =
    worst.forceDeny ||
    worst.allow === false ||
    !['read', 'vcs_local', 'local_exec', 'local_network', 'file_write'].includes(worst.category)
  const literalOnly = alreadyDenied
    ? null
    : detectLiteralOnlyViolation(rawCommandForLiteralCheck ?? command, denyReadPaths)
  if (literalOnly) {
    return {
      category: 'unknown',
      reason: `${literalOnly.reason} (literal-only path rule)`,
      targetPaths: [],
      mutates: literalOnly.mutates,
    }
  }

  // Merge target paths from all file-write segments (cd-resolved, absolute)
  const allPaths = resolvedWrites

  return {
    category: worst.category,
    reason:
      results.length > 1
        ? `${results.length} command segments; most restrictive: ${worst.reason}`
        : worst.reason,
    targetPaths: [...new Set(allPaths)],
    forceDeny: worst.forceDeny,
    mutates: results.some((r) => r.mutates),
  }
  } catch (e) {
    // f-round-16 B-F16-2: any internal classifier exception must fail CLOSED
    // (DENY) rather than throw through to the caller — a crash in the gate
    // previously let timer-forwarded descVal sources run unblocked.
    return {
      category: 'unknown',
      reason: `classifier internal error; command cannot be proven safe (${(e as Error)?.message ?? 'unknown'})`,
      targetPaths: [],
      mutates: true,
    }
  }
}

/* ------------------------------------------------------------------ */
/* Tool-level classification (for dsh built-in tools)                  */
/* ------------------------------------------------------------------ */

/**
 * Classify a dsh tool call by tool name and arguments.
 *
 * @param toolName - registered tool name (e.g. 'bash', 'fs_write_file')
 * @param args     - tool arguments object
 * @param denyReadPaths - sensitive path prefixes; reads/writes referencing
 *   them are force-denied (see classifyBashCommand)
 */
export function classifyToolCall(
  toolName: string,
  args: Record<string, unknown>,
  denyReadPaths: string[] = [],
  protectedRoot?: string,
): ClassifyResult {
  try {
  const name = toolName.toLowerCase()

  // --- Bash / shell tools ---
  if (name === 'bash' || name === 'shell' || name === 'sh' ||
      name === 'run_command' || name === 'exec' || name === 'terminal') {
    const cmd =
      (args.command as string) ??
      (args.input as string) ??
      (args.cmd as string) ??
      (args.code as string) ??
      ''
    // The shell's directory may arrive as `cwd` or `workdir` depending on the
    // host tool; both move the shell, so both must move the boundary (r17 A15).
    const cwd = [args.cwd, args.workdir, args.dir]
      .find((v): v is string => typeof v === 'string' && v !== '')
    return classifyBashCommand(cmd, denyReadPaths, cwd, protectedRoot)
  }

  // Collect every plausible path/pattern value across the common host
  // conventions: single-string keys AND arrays AND pattern/glob fields.
  // A whitelist of one key name misses `filePath`, `paths[]`, `files[]`,
  // `pattern`, `glob` — each is a working read/write channel on some host.
  const pathArgs: string[] = []
  for (const key of ['path', 'file_path', 'file', 'filePath', 'target',
                     'destination', 'src', 'source', 'pattern', 'glob',
                     'paths', 'files', 'inputs']) {
    const v = args[key]
    if (typeof v === 'string' && v) pathArgs.push(v)
    else if (Array.isArray(v)) {
      for (const item of v) if (typeof item === 'string' && item) pathArgs.push(item)
    }
  }

  // --- Semantically independent tool classes checked BEFORE the generic
  // write/read name table: a tool like `tm_snapshot_create`, `subagent_create`
  // or `todo_create` contains write/create words but is NOT a filesystem write.
  // --- Subagent tools (highest risk: child operations can't be verified)
  if (name.includes('subagent') || name.includes('delegate') ||
      name.includes('spawn') || name.includes('fork')) {
    return {
      category: 'mixed',
      reason: `Subagent tool: ${toolName} (cannot verify child operations)`,
      targetPaths: [],
    }
  }

  // --- Our own TM tools (always allowed)
  if (name.startsWith('tm_')) {
    return {
      category: 'read',
      reason: `TM-Guard internal tool: ${toolName}`,
      targetPaths: [],
    }
  }

  // --- Interactive tools (asking the user a question / confirmation) ---
  // No filesystem or network side effects; dsh's autoApprove already gates
  // the approval waterfall, so blocking these only prevents the agent from
  // surfacing a question it is allowed to ask.
  if (name.includes('ask_user') || name.includes('user_question') ||
      name.includes('prompt_user') || name === 'confirm') {
    return {
      category: 'read',
      reason: `Interactive tool: ${toolName}`,
      targetPaths: [],
    }
  }

  // --- Todo / planning tools (no side effects outside session) ---
  if (name.includes('todo') || name.includes('task') ||
      name.includes('plan') || name.includes('goal')) {
    return {
      category: 'read',
      reason: `Session-internal tool: ${toolName}`,
      targetPaths: [],
    }
  }

  // --- Filesystem tools ---
  if (name.includes('write') || name.includes('edit') ||
      name.includes('delete') || name.includes('remove') ||
      name.includes('create') || name.includes('mkdir') ||
      name.includes('move') || name.includes('rename') ||
      name.includes('copy') || name.includes('chmod') ||
      name.includes('chown') || name.includes('touch') ||
      name.includes('append') || name.includes('overwrite')) {
    const hit = denyHitFor(pathArgs, denyReadPaths)
    if (hit) {
      return {
        category: 'file_write',
        reason: `Sensitive path access blocked (denyReadPaths): ${hit}`,
        targetPaths: [hit],
        forceDeny: true,
      }
    }
    return {
      category: 'file_write',
      reason: `Filesystem write tool: ${toolName}`,
      targetPaths: pathArgs,
    }
  }

  if (name.includes('read') || name.includes('cat') ||
      name.includes('view') || name.includes('list') ||
      name.includes('ls') || name.includes('stat') ||
      name.includes('grep') || name.includes('find') ||
      name.includes('search') || name.includes('glob') ||
      name.includes('head') || name.includes('tail') ||
      name.includes('diff')) {
    const hit = denyHitFor(pathArgs, denyReadPaths)
    if (hit) {
      return {
        category: 'read',
        reason: `Sensitive path access blocked (denyReadPaths): ${hit}`,
        targetPaths: [hit],
        forceDeny: true,
      }
    }
    return {
      category: 'read',
      reason: `Filesystem read tool: ${toolName}`,
      targetPaths: pathArgs,
    }
  }

  // --- Web / network tools ---
  if (name.includes('web') || name.includes('http') ||
      name.includes('fetch') || name.includes('request') ||
      name.includes('curl') || name.includes('download') ||
      name.includes('upload') || name.includes('api') ||
      name.includes('get_url') || name.includes('scrape')) {
    return {
      category: 'network',
      reason: `Network tool: ${toolName}`,
      targetPaths: [],
    }
  }

  // --- Unknown tools ---
  return {
    category: 'unknown',
    reason: `Unknown tool: ${toolName}`,
    targetPaths: [],
  }
  } catch (e) {
    // f-round-16 B-F16-2: fail closed on any internal classifier exception.
    return {
      category: 'unknown',
      reason: `classifier internal error; tool call cannot be proven safe (${(e as Error)?.message ?? 'unknown'})`,
      targetPaths: [],
      mutates: true,
    }
  }
}

/* ------------------------------------------------------------------ */
/* Final decision                                                      */
/* ------------------------------------------------------------------ */

export interface GateDecision {
  allow: boolean
  reason: string
  category: OpCategory
  /** When allow=true and this is a write op, whether to snapshot first */
  shouldSnapshot: boolean
  /** True when the write is confined to a disposable temp dir */
  temp: boolean
}

/** macOS temp-dir prefixes — disposable scratch, exempt from the
 *  TM-protection requirement (the files are transient by nature). */
const TEMP_PREFIXES = [
  '/tmp', '/private/tmp', '/var/tmp', '/var/folders',
]

export function isTempPath(abs: string): boolean {
  if (!abs.startsWith('/')) abs = toAbsolute(abs)
  // Same normalization as the sensitive-read / write-protection sides
  // (normalizeForMatch collapses `//`, `.`, `..` and lowercases): a path like
  // `/tmp/../etc/evil.txt` resolves to `/etc/evil.txt` and must NOT be treated
  // as temp — the OS lands it outside /tmp.
  const norm = normalizeForMatch(abs)
  return TEMP_PREFIXES.some(
    (p) => norm === p || norm.startsWith(p + '/'),
  )
}

/**
 * Make the final allow/deny decision based on classification and
 * path protection status.
 */
export function decide(
  classification: ClassifyResult,
  pathsProtected: boolean,
): GateDecision {
  const { category, reason, forceDeny } = classification

  // Sentinel targets (`/.tmguard-dotdot-escape`, `-.tmguard-symlink-loop`,
  // `-.tmguard-symlink-cap`) mean the raw path crossed a symlink component or
  // could not be canonicalised — the OS write would land somewhere the gate
  // cannot see. Deny them unconditionally instead of relying on "the sentinel
  // happens not to be covered by any protectedPaths prefix" (review-l5b O1).
  if (
    forceDeny ||
    classification.targetPaths.some((t) => t.startsWith('/.tmguard-'))
  ) {
    return {
      allow: false,
      reason: `BLOCKED (${category}, forced deny): ${reason}`,
      category,
      shouldSnapshot: false,
      temp: false,
    }
  }

  switch (category) {
    case 'read':
    case 'vcs_local':
    case 'local_exec':
    case 'local_network':
      return {
        allow: true,
        reason: `Allowed (${category}): ${reason}`,
        category,
        shouldSnapshot: false,
        temp: false,
      }

    case 'file_write':
      if (pathsProtected) {
        return {
          allow: true,
          reason: `Allowed (file_write on TM-protected path): ${reason}`,
          category,
          shouldSnapshot: true,
          temp: false,
        }
      }
      // Writes confined to disposable temp dirs (/tmp, $TMPDIR, /var/tmp)
      // are scratch — no TM snapshot needed, and blocking them only
      // false-denies syntax-check/temp files.
      if (classification.targetPaths.length > 0 &&
          classification.targetPaths.every((p) => isTempPath(p))) {
        return {
          allow: true,
          reason: `Allowed (file_write in temp dir): ${reason}`,
          category,
          shouldSnapshot: false,
          temp: true,
        }
      }
      return {
        allow: false,
        reason: `BLOCKED (file_write on path NOT protected by Time Machine): ${reason}`,
        category,
        shouldSnapshot: false,
        temp: false,
      }

    case 'network':
    case 'vcs_remote':
    case 'package':
    case 'process':
    case 'system':
      return {
        allow: false,
        reason: `BLOCKED (${category}, not TM-rollback-able): ${reason}`,
        category,
        shouldSnapshot: false,
        temp: false,
      }

    case 'mixed':
    case 'unknown':
    default:
      return {
        allow: false,
        reason: `BLOCKED (${category}, cannot verify TM-rollback-ability): ${reason}`,
        category,
        shouldSnapshot: false,
        temp: false,
      }
  }
}
