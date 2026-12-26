/**
 * Shape allow-list (r14, hardened through r15).
 *
 * Thirteen review rounds closed carriers one at a time — inline code, module
 * flags, manifests, startup files, stdin programs, member lists, exotic
 * interpreters — and every round the reviewer opened a new family, because the
 * set of ways a shell can hide a payload is open-ended. This module flips the
 * first judgement instead: a command segment is allowed only when its program
 * and argument shape are on the list below. Everything else is `unknown`, and
 * the existing literal-path gate still runs afterwards.
 *
 * The list is deliberately small. What is not here — inline code (`-c`, `-e`,
 * `-m`, `-r`), manifest scripts (`npm run`, `make`), stdin programs, heredocs,
 * member lists — is refused structurally rather than enumerated.
 */

import { lstatSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'

export interface ShapeVerdict {
  allow: boolean
  reason?: string
}

const ALLOW: ShapeVerdict = { allow: true }
const deny = (reason: string): ShapeVerdict => ({ allow: false, reason })

/** Verbs that only look at files: the path gate judges what they may read. */
const READ_VERBS = new Set([
  'cat', 'head', 'tail', 'wc', 'stat', 'file', 'less', 'more', 'ls', 'du', 'df',
  'echo', 'printf', 'pwd', 'date', 'which', 'basename', 'dirname', 'realpath',
  'readlink', 'md5', 'md5sum', 'shasum', 'sha256sum', 'sha1sum', 'diff', 'cmp',
  'sort', 'uniq', 'cut', 'nl', 'rev', 'tree', 'jq', 'yq', 'true', 'false', 'type',
  'grep', 'rg', 'ag', 'fd', 'find', 'sed', 'awk', 'gawk', 'split', 'column',
  'paste', 'seq', 'expr', 'test', 'tr', 'xargs'
])

/** Verbs that write: the path gate decides whether the target is protected. */
const WRITE_VERBS = new Set([
  'cp', 'mv', 'rm', 'rmdir', 'mkdir', 'touch', 'tee', 'ln', 'chmod', 'chown',
  'install', 'truncate',
])

/** Commands that move the shell: the caller keeps tracking the directory. */
export const CWD_VERBS = new Set(['cd', 'pushd', 'popd'])

const PACKAGE_VERBS = new Set(['npm', 'pnpm', 'yarn', 'bun'])
const PACKAGE_SUBCOMMANDS = new Set([
  'install', 'i', 'ci', 'ls', 'list', 'add', 'remove', 'rm', 'uninstall',
  'outdated', 'audit', 'view', 'info', '--version', '-v',
])

const INTERPRETERS = new Set([
  'node', 'nodejs', 'python', 'python2', 'python3', 'ruby', 'perl', 'php', 'lua',
  'luajit', 'tclsh', 'deno', 'bun', 'swift', 'osascript', 'rscript',
])

/** Interpreter flags that carry or fetch a program: never on the list. */
const CODE_FLAG = /^(?:-[A-Za-z]*[ceEpmrIW]|--eval|--print|--require|--import|--module|--loader|--inspect|--interactive)/

/** Interpreter flags that load a file the command text does not name (r15). */
const INTERPRETER_FILE_FLAGS = [
  '--env-file', '--env-file-if-exists', '--experimental-config-file',
  '--experimental-default-config-file', '--config', '--policy',
  '--experimental-policy', '--conditions',
]

const SHELLS = new Set(['bash', 'sh', 'dash', 'ksh'])

/** Shells refused outright: they source a startup file the text cannot name. */
const REFUSED_SHELLS = new Set(['zsh'])

/** Compressors and archivers: only explicit single-file forms. */
const ARCHIVE_VERBS = new Set(['tar', 'cpio', 'zip', 'unzip', 'gzip', 'gunzip', 'zstd', 'bzip2', 'xz', '7z'])

/**
 * Archive long options that take their member list, their recursion, their
 * destination or a program from somewhere the command text does not name.
 * Matched as GNU abbreviations too: `--files-fro` and `--dir` are the same
 * options as `--files-from` and `--directory` (r15 RC6).
 */
const ARCHIVE_BAD_LONG = [
  '--files-from', '--use-compress-program', '--to-command', '--rsh-command',
  '--newer', '--newer-mtime', '--exclude-from', '--null',
  '--verbatim-files-from', '--info-script', '--checkpoint-action',
  '--volno-file', '--index-file', '--file',
]

/**
 * Short forms, including the glued spellings (`-Tlist`, `-C/tmp`). A glued
 * value is invisible to the path gate, so it is refused; the spaced spelling
 * (`-C dir`) keeps the destination as its own token, where the gate sees it.
 */
const ARCHIVE_BAD_SHORT = [
  /^-T/, /^-@/, /^-o/, /^-C[^-\s]/, /^-[A-Za-z]*[rR]$/,
  // Danger letters anywhere in a cluster: `tar -cT list`, `tar -cI prog`.
  // `-C` alone stays legal when separated, because the path gate sees the word;
  // inside a cluster (`-cC`) the destination is hidden from it (r17 C3).
  /^-[A-Za-z]*[TIX]/,
  // `-C` alone is a destination the path gate sees; one letter in front of it
  // (`-cC`) makes the cluster opaque to that gate.
  /^-[A-Za-z]+C/, 
]

/**
 * A GNU long option may be abbreviated to any unambiguous prefix: `git rebase
 * --exe` is `--exec`, `tar --dir=` is `--directory`. Exact-string comparison is
 * how r15 walked past every flag this module already knew (RC6).
 */
function flagMatches(a: string, name: string): boolean {
  if (a === name) return true
  if (a.startsWith(`${name}=`)) return true
  if (!name.startsWith('--') || !a.startsWith('--')) return false
  const key = a.split('=')[0]
  // `--e` is a legal abbreviation of `--exec`; three characters is the
  // shortest prefix a user can type and still mean one option.
  return key.length >= 3 && name.startsWith(key)
}

function hasFlag(args: string[], ...names: string[]): boolean {
  return args.some((a) => names.some((n) => flagMatches(a, n)))
}

function checkRead(verb: string, args: string[]): ShapeVerdict {
  // `find` can execute, delete or write through its own flags.
  if (verb === 'find') {
    for (const a of args) {
      if (/^-(?:exec|execdir|ok|okdir|delete|fprint|fprintf|fls)$/.test(a) || a === '-D') {
        return deny(`${verb} ${a} runs or writes outside the read shape`)
      }
    }
    return ALLOW
  }
  if (verb === 'sed') {
    // Only `sed -n <inline program> file…`: no `-i`, no `-f`, no script file.
    const flags = args.filter((a) => a.startsWith('-'))
    if (flags.some((f) => f !== '-n' && f !== '-E' && f !== '-r')) {
      return deny('sed is only allowed as `sed -n <inline program> <file>`')
    }
    const program = args.find((a) => !a.startsWith('-'))
    if (program === undefined) return deny('sed without an inline program reads nothing it can name')
    if (/(?:^|[;{}\s])[rwe](?:\s|$)/.test(program)) {
      return deny('sed program uses r/w/e, which reads or writes a file the text does not name')
    }
    return ALLOW
  }
  if (verb === 'awk') {
    if (hasFlag(args, '-f', '--file')) return deny('awk -f runs a program file')
    const program = args.find((a) => !a.startsWith('-'))
    if (program === undefined) return deny('awk without an inline program reads its program from elsewhere')
    if (/ARGV|ENVIRON|system\s*\(|\|/.test(program)) {
      return deny('awk program reaches a file name it computes or an external program')
    }
    return ALLOW
  }
  if (verb === 'sort' || verb === 'jq' || verb === 'yq') {
    if (hasFlag(args, '-o', '--output', '-i', '--in-place')) {
      return deny(`${verb} writes through a flag; the target is not part of the read shape`)
    }
    if (verb === 'sort' && hasFlag(args, '--compress-program', '--random-source')) {
      return deny('sort spawns a program named by a flag')
    }
    if (verb === 'sort' && args.some((a) => /^-[A-Za-z]*o/.test(a))) {
      return deny('sort -o<file> writes a file the read shape does not name')
    }
    if (verb === 'jq' && args.some((a) => /^-[A-Za-z]*f/.test(a))) {
      return deny('jq -f<file> runs a filter file the command text does not name')
    }
    if (verb === 'jq' && hasFlag(args, '-f', '--from-file')) return deny('jq -f runs a filter file')
    if (verb === 'yq' && hasFlag(args, '-e', '--expression')) return deny('yq evaluates an expression from a file')
    return ALLOW
  }
  if (verb === 'echo' || verb === 'printf') {
    if (verb === 'printf' && hasFlag(args, '-v')) return deny('printf -v assigns into a shell variable')
    return ALLOW
  }
  return ALLOW
}

function checkInterpreter(verb: string, args: string[]): ShapeVerdict {
  for (const a of args) {
    if (CODE_FLAG.test(a)) {
      return deny(`${verb} ${a} carries or fetches a program the command text does not contain`)
    }
    if (a === '-' || a === '--' || a.startsWith('/dev/stdin') || a.startsWith('/dev/fd/')) {
      return deny(`${verb} would read its program from stdin`)
    }
    if (/\.(?:pyc|pyo)$/i.test(a)) return deny(`${verb} runs compiled bytecode`)
    if (INTERPRETER_FILE_FLAGS.some((f) => flagMatches(a, f))) {
      return deny(`${verb} ${a} loads a file the command text does not name`)
    }
    if (verb === 'perl' && /^-[A-Za-z]*d/.test(a)) {
      return deny('perl -d reads a debugger file (~/.perldb) the text does not name')
    }
    if (verb === 'perl' && /^-[A-Za-z]*M/.test(a)) {
      return deny('perl -M loads a module the text does not name')
    }
    if ((verb === 'perl' || verb === 'ruby') && /^-[A-Za-z]*S/.test(a)) {
      return deny(`${verb} -S searches PATH for the program, so the file that runs is not the one the text names`)
    }
    if (verb === 'ruby' && (a === '-C' || a.startsWith('-C') || a === '--chdir' || a.startsWith('--chdir='))) {
      return deny('ruby -C changes directory after the script was resolved')
    }
    if (verb === 'node' || verb === 'nodejs') {
      if (a === '--run' || a.startsWith('--run=') ) return deny('node --run executes a manifest script')
      if (a === '--test' || a.startsWith('--test=') || /^-[A-Za-z]*t$/.test(a)) {
        return deny('node --test executes test files the command text may not name')
      }
      if (a === '--import' || a === '--loader' || a === '--experimental-loader') {
        return deny('node loads a module before the script')
      }
    }
  }
  if (verb === 'deno' || verb === 'bun') {
    // Sub-commands allowed: run / test with an explicit script file.
    const sub = args.find((a) => !a.startsWith('-'))
    if (sub === 'eval' || sub === 'repl') return deny(`${verb} ${sub} runs inline code`)
    if (sub === undefined) return deny(`${verb} without a script file runs a REPL`)
    const rest = args.slice(args.indexOf(sub) + 1)
    if (!rest.some((a) => !a.startsWith('-'))) return deny(`${verb} ${sub} without a script file reads its program elsewhere`)
    return ALLOW
  }
  const operand = args.find((a) => !a.startsWith('-'))
  if (operand === undefined) return deny(`${verb} without a script file reads its program from stdin`)
  return ALLOW
}

function checkShell(verb: string, args: string[]): ShapeVerdict {
  if (args.some((a) => a === '--rcfile' || a === '--init-file' || a.startsWith('--rcfile=') || a.startsWith('--init-file=')) ||
      args.some((a) => /^-/.test(a) && /[csi]/.test(a.replace(/^-+/, '')))) {
    return deny(`${verb} runs code or a startup file named outside the command text`)
  }
  // A login shell reads /etc/profile and ~/.bash_profile: code the text
  // never names (r15 RC4).
  if (args.some((a) => a === '-l' || a === '--login' || /^-[A-Za-z]*l[A-Za-z]*$/.test(a))) {
    return deny(`${verb} starts a login shell, which sources profile files the command text does not name`)
  }
  const operand = args.find((a) => !a.startsWith('-'))
  if (operand === undefined) return deny(`${verb} without a script file reads its program from stdin`)
  return ALLOW
}

export function checkGit(args: string[], base?: string): ShapeVerdict {
  if (hasFlag(args, '-c', '--exec-path', '--config-env')) {
    return deny('git -c/--exec-path injects configuration or code into the invocation')
  }
  // `--git-dir` moves the repository git reads: its configuration is the one
  // that decides what runs, so that directory is checked instead of the cwd
  // (r29 N13). A directory git cannot open is not one this gate can clear.
  const gdAt = args.findIndex((a) => a === '--git-dir' || a.startsWith('--git-dir='))
  if (gdAt >= 0) {
    const gd = args[gdAt] === '--git-dir' ? args[gdAt + 1] : args[gdAt].slice('--git-dir='.length)
    if (gd === undefined || gd === '') return deny('git --git-dir without a directory names nothing this check can read')
    const target = isAbsolute(gd) ? gd : resolve(base ?? process.cwd(), gd)
    const dots = statSync(target, { throwIfNoEntry: false })
    if (!dots) return deny(`git --git-dir=${gd} names a repository this check cannot read`)
    const gitDir = dots.isDirectory() && target.endsWith('.git') ? target : join(target, '.git')
    const why = gitConfigRunsProgram(gitDir)
    if (why !== null) return deny(`git --git-dir=${gd}: ${why}`)
  }
  const sub = args.find((a) => !a.startsWith('-'))
  if (sub === undefined) return deny('git without a subcommand has nothing verifiable to run')
  // Repository-supplied programs are the whole problem: hooks, editors, the
  // sequencer, fsmonitor, filters, external diff. No sub-command that can reach
  // them is on the list, and the read-only ones still need a config that names
  // no program (r16 RG4).
  if (GIT_HOOK_SUBCOMMANDS.has(sub)) {
    return deny(`git ${sub} runs repository-supplied programs (hooks, editors, filters) the command text does not name`)
  }
  if (!GIT_READ_SUBCOMMANDS.has(sub)) {
    return deny(`git ${sub} is not on the allow-list`)
  }
  if (sub === 'remote' && !args.includes('-v') && !args.includes('--verbose')) {
    return deny('git remote without -v can rewrite the remote configuration')
  }
  if (sub === 'clean' && !args.some((a) => a === '-n' || a === '--dry-run')) {
    return deny('git clean deletes untracked files')
  }
  // Options are matched the way git parses them: GNU long options may be
  // abbreviated (`--ann` = `--annotate`), and short options may be clustered
  // (`-nO<file>`). Exact string comparison let `tag --ann`, `branch
  // --edit-desc` and `grep -nO` start an editor, a signer or a pager (r18 N3).
  if (sub === 'grep' && args.some((a) =>
    /^-[A-Za-z]*O/.test(a) || flagMatches(a, '--open-files-in-pager'))) {
    return deny('git grep -O opens a pager program named outside the command text')
  }
  if (sub === 'tag' && args.some((a) =>
    /^-[A-Za-z]*[asu]/.test(a) || flagMatches(a, '--annotate') || flagMatches(a, '--sign') ||
    flagMatches(a, '--edit') || flagMatches(a, '--local-user'))) {
    return deny('git tag would open an editor or launch a signer outside the command text')
  }
  if (sub === 'branch' && args.some((a) => flagMatches(a, '--edit-description'))) {
    return deny('git branch --edit-description opens an editor outside the command text')
  }
  if (sub === 'diff' && args.some((a) =>
    flagMatches(a, '--ext-diff') || flagMatches(a, '--textconv'))) {
    return deny('git diff would run an external diff or textconv program outside the command text')
  }
  if (base) {
    const dir = gitDirOf(base)
    if (dir !== null) {
      const why = gitConfigRunsProgram(dir)
      if (why !== null) return deny(`git ${sub}: ${why}`)
    }
  }
  return ALLOW
}

function checkPackage(verb: string, args: string[]): ShapeVerdict {
  const sub = args.find((a) => !a.startsWith('-') || a === '--version')
  if (sub === undefined) return deny(`${verb} without a subcommand has nothing verifiable to run`)
  if (/^(?:run|run-script|start|test|stop|restart|exec|dlx)$/.test(sub)) {
    return deny(`${verb} ${sub} runs a script whose body lives outside the command text`)
  }
  if (!PACKAGE_SUBCOMMANDS.has(sub)) return deny(`${verb} ${sub} is not on the allow-list`)
  return ALLOW
}

function checkArchive(verb: string, args: string[]): ShapeVerdict {
  for (const a of args) {
    if (ARCHIVE_BAD_LONG.some((f) => flagMatches(a, f))) {
      return deny(`${verb} ${a} takes its member list or program from outside the command text`)
    }
    // `--dir=/tmp` hides the destination inside the option; `--directory /tmp`
    // leaves it as a word the path gate can judge.
    if (a.includes('=') && ARCHIVE_BAD_LONG.concat(['--directory']).some((f) => flagMatches(a, f))) {
      return deny(`${verb} ${a} hides its value inside the option`)
    }
    for (const re of ARCHIVE_BAD_SHORT) {
      if (re.test(a)) {
        return deny(`${verb} ${a} takes its member list or recursion from outside the command text`)
      }
    }
  }
  const operands = args.filter((a) => !a.startsWith('-'))
  if (verb === 'cpio') {
    // Extraction only, from an explicit literal archive operand.
    if (!args.some((a) => a === '-i' || a === '--extract' || /^-[A-Za-z]*i/.test(a))) {
      return deny('cpio only extracts from an explicit archive on the allow-list')
    }
  }
  if (operands.length === 0) return deny(`${verb} names no file`)
  return ALLOW
}

function inside(p: string, dir: string): boolean {
  const a = p.replace(/\/+$/, '')
  const b = dir.replace(/\/+$/, '')
  return a === b || a.startsWith(b + '/')
}

/**
 * A program is identified by where it lives, and the boundary is the protected
 * workspace, not the directory the command happens to run in. A file the
 * workspace supplies — written a moment ago, checked out, extracted, or a
 * symlink to a system binary — is not the program the command text names, so it
 * is refused. This is one rule instead of the name-set and PATH-winner
 * heuristics the earlier rounds kept walking past (r16 RG1/RG2/RG3).
 *
 * Interpreters receiving a script as an operand are unaffected: the program is
 * still `node`/`bash` on the system PATH, and the script is scanned as a file.
 */
const PROGRAM_DIRS = new Map<string, { at: number; dirs: string[] }>()

/**
 * realpath is one of the more expensive syscalls on macOS (every path crosses
 * the /Users firmlink) and PATH here has 25 entries, most of them deep under
 * Application Support, so resolving or even stat-ing them all on every command
 * costs more than every other check combined. A directory's resolution is
 * therefore cached against its own lstat identity: retargeting a link or
 * replacing the directory changes inode or mtime and misses the cache.
 */
const REAL_DIR = new Map<string, string>()

function realDirOf(p: string): string {
  const st = lstatSync(p, { throwIfNoEntry: false })
  if (!st) return p
  const key = `${p}\u0000${st.ino}\u0000${st.mtimeMs}\u0000${st.size}`
  const hit = REAL_DIR.get(key)
  if (hit !== undefined) return hit
  let real = p
  try {
    real = realpathSync(p)
  } catch { /* keep the lexical path */ }
  if (REAL_DIR.size > 256) REAL_DIR.clear()
  REAL_DIR.set(key, real)
  return real
}

/** Resolution of a file path: its directory's cached resolution plus its own
 *  name, unless the file itself is a link (then only a real realpath will do). */
function dirResolved(p: string): string {
  const st = lstatSync(p, { throwIfNoEntry: false })
  if (st?.isSymbolicLink()) {
    try {
      return realpathSync(p)
    } catch {
      return p
    }
  }
  const i = p.lastIndexOf('/')
  return i <= 0 ? p : `${realDirOf(p.slice(0, i))}/${p.slice(i + 1)}`
}

/**
 * PATH entries that could supply a program out of the workspace, for one
 * protected root. The inherited environment is examined once; an entry the
 * command itself assigns is examined on the spot. A directory retargeted into
 * the workspace after that first look is missed — the stated residual.
 */
const WORKSPACE_PATH_DIRS = new Map<string, string[]>()

function workspacePathDirs(pathValue: string, base: string, root: string, assigned: boolean): string[] {
  const key = `${root}\u0000${pathValue}`
  const cached = WORKSPACE_PATH_DIRS.get(key)
  if (cached && !assigned) return cached
  const rootLex = resolve(root).toLowerCase()
  const rootReal = realDirOf(resolve(root)).toLowerCase()
  const dirs: string[] = []
  // An empty PATH component means the current directory, not "nothing"
  // (r18 N1: `PATH=: cat` ran the workspace's cat).
  for (const d of pathValue.split(':')) {
    const abs = d === '' ? resolve(base) : isAbsolute(d) ? d : resolve(base, d)
    if (inside(abs.toLowerCase(), rootLex) || inside(realDirOf(abs).toLowerCase(), rootReal)) {
      dirs.push(abs)
    }
  }
  if (WORKSPACE_PATH_DIRS.size > 32) WORKSPACE_PATH_DIRS.clear()
  WORKSPACE_PATH_DIRS.set(key, dirs)
  return dirs
}

/**
 * The path of the program the segment runs, when that program lives inside the
 * workspace. `word` is the program word as typed.
 */
/** Directories whose programs are the system's, not the agent's. */
export const SYSTEM_PATH_DIRS = new Set([
  '/usr/bin', '/bin', '/usr/sbin', '/sbin', '/usr/local/bin', '/opt/homebrew/bin',
  '/usr/local/sbin', '/opt/homebrew/sbin',
])

/**
 * Conventions, not privileges: a name here is trusted only while the directory
 * is not writable by this user. `/opt/homebrew/bin` is owned by the account on
 * a stock install, so the name alone proves nothing (r19 §3.1); a directory the
 * agent can write needs the same identity checks as any other (r20).
 */
export function trustedSystemDir(dir: string): boolean {
  if (!SYSTEM_PATH_DIRS.has(dir)) return false
  // Three things have to hold, and none of them is `access` (which a tool
  // sandbox answers EPERM for a directory this user can write): the path is the
  // directory itself and not a link to one, root owns it, and no group or other
  // write bit is set. Ownership by root is what makes the mode bits binding: a
  // directory this user owns is one this user can `chmod +w` at any time, and an
  // ACL can grant a write the mode bits do not show (r21 N3).
  const lst = lstatSync(dir, { throwIfNoEntry: false })
  if (!lst || !lst.isDirectory()) return false
  const st = statSync(dir, { throwIfNoEntry: false })
  if (!st || !st.isDirectory()) return false
  if (st.uid !== 0) return false
  if ((st.mode & 0o022) !== 0) return false
  try {
    if (realpathSync(dir) !== dir.replace(/\/+$/, '')) return false
  } catch {
    return false
  }
  return true
}

// Every command that writes anything asks this, and the answer only changes when
// PATH or the workspace does: without the cache the gate spends a syscall per
// PATH entry per command (r48, measured +20% on the perf corpus).
const INHERITED_PATH_CACHE = new Map<string, string[]>()

export function inheritedWorkspacePathDirs(base: string, root: string): string[] {
  const path = process.env.PATH ?? ''
  const key = `${path} ${root} ${base}`
  const hit = INHERITED_PATH_CACHE.get(key)
  if (hit) return hit
  const out = workspacePathDirs(path, base, root, false)
  if (INHERITED_PATH_CACHE.size > 64) INHERITED_PATH_CACHE.clear()
  INHERITED_PATH_CACHE.set(key, out)
  return out
}

function workspaceProgram(
  word: string,
  base: string,
  pathValue: string,
  root: string,
  pathAssigned: boolean,
): string | null {
  const rootLex = resolve(root).toLowerCase()
  const rootReal = realDirOf(resolve(root)).toLowerCase()
  if (word.includes('/')) {
    // An explicit path is judged as written and as resolved: a symlink inside
    // the workspace that points at /bin/sh is still a workspace file.
    const abs = isAbsolute(word) ? word : resolve(base, word)
    const low = abs.toLowerCase()
    if (inside(low, rootLex) || inside(dirResolved(abs).toLowerCase(), rootReal)) return abs
    return null
  }
  const suspects = workspacePathDirs(pathValue, base, root, pathAssigned)
  // A PATH directory outside the workspace can still hold a symlink into it, so
  // the search continues even when no directory is a suspect (r18 N5a).
  // A PATH the command did not write is the inherited environment; resolving it
  // per entry for every bare name cost 3.4 ms per batch (r17's trap). The
  // declared residual covers an inherited entry retargeted into the workspace,
  // so only a PATH the text assigns gets the entry-by-entry scan (r18 N5).
  if (!pathAssigned) {
    // The inherited PATH is the environment, not the text, and it is not scanned
    // entry by entry (r18 N5). Only the entries that sit inside the workspace are
    // examined, and only for the name at hand: `npm run` prepends
    // `node_modules/.bin`, which is a workspace directory, and refusing every
    // bare name because a file *could* appear there denied `cat`, `git` and
    // `echo` inside every npm script — `npm test` included (r42). The shell's
    // rule holds: the entry wins only when the file is there.
    for (const dir of suspects) {
      if (lstatSync(join(dir, word), { throwIfNoEntry: false })) return join(dir, word)
    }
    return null
  }
  const dirs = pathValue.split(':').map((d) => (d === '' ? resolve(base) : isAbsolute(d) ? d : resolve(base, d)))
  // A PATH the text assigns is judged by what it says, in PATH order, and a
  // suspect entry refuses the name even when no such file exists *now*: the same
  // command can put it there, and what runs is then a workspace file
  // (r17 A6–A14).
  for (const dir of dirs) {
    if (suspects.includes(dir)) return join(dir, word)
    const cand = join(dir, word)
    const st = lstatSync(cand, { throwIfNoEntry: false })
    if (!st) continue
    // The winner is judged by the file it is, not by the directory it sits in.
    // A system directory needs no resolving: the agent cannot write there, so
    // its program cannot be a link the agent planted into the workspace.
    if (trustedSystemDir(dir)) return null
    if (st.isSymbolicLink()) {
      // The link is judged by what it opens, not by what it is: a symlink onto a
      // hard link of a workspace file opens the workspace's inode (r19 N2a), and
      // one that dangles now may be filled in by this same command (r19 N2b).
      if (inside(dirResolved(cand).toLowerCase(), rootReal)) return cand
      const target = statSync(cand, { throwIfNoEntry: false })
      if (!target) return cand
      if (target.isFile() && target.nlink > 1) return cand
      return null
    }
    // A link count above one means another name for the same inode exists, and
    // that name may be a workspace file (r18 N5c).
    if (st.isFile() && st.nlink > 1) return cand
    return null // an earlier directory outside the workspace wins
  }
  return null
}

/**
 * Sub-commands that run repository-supplied programs: hooks, editors, the
 * sequencer, the commit-message editor. They are refused outright. The rest run
 * only in a repository whose configuration names no program at all.
 */
const GIT_HOOK_SUBCOMMANDS = new Set([
  'commit', 'merge', 'rebase', 'pull', 'push', 'checkout', 'switch', 'reset',
  'cherry-pick', 'am', 'revert', 'gc', 'clone', 'init', 'submodule',
  'filter-branch', 'notes', 'bisect', 'worktree',
  // staging runs `.git/hooks/post-index-change` (r17 B17), and with commit
  // refused there is nothing useful to stage for.
  'add', 'rm', 'mv', 'restore',
  // `stash` also writes the index, and `stash apply` runs merge drivers: both
  // are repository code (r18 N4/N7).
  'stash',
])

/** Sub-commands that read the repository or stage content without running it. */
const GIT_READ_SUBCOMMANDS = new Set([
  'status', 'diff', 'log', 'show', 'blame', 'shortlog', 'reflog', 'rev-parse',
  'describe', 'ls-files', 'grep', 'tag', 'branch', 'remote', 'clean',
])

/** The repository a segment runs in: discovered upward, like git itself. */
function gitRepoRoot(base: string): string | null {
  let dir = resolve(base)
  for (;;) {
    if (statSync(join(dir, '.git'), { throwIfNoEntry: false })) return dir
    const up = resolve(dir, '..')
    if (up === dir) return null
    dir = up
  }
}

function gitDirOf(base: string): string | null {
  const root = gitRepoRoot(base)
  if (root === null) return null
  const dot = join(root, '.git')
  const st = statSync(dot, { throwIfNoEntry: false })
  if (!st) return null
  if (st.isDirectory()) return dot
  try {
    const m = /gitdir:\s*(.+)/.exec(readFileSync(dot, 'utf8'))
    if (!m) return null
    const rel = m[1].trim()
    return isAbsolute(rel) ? rel : resolve(root, rel)
  } catch {
    return null
  }
}

/** A linked worktree keeps its hooks and config in the common directory. */
function gitCommonDirOf(dir: string): string | null {
  try {
    const p = readFileSync(join(dir, 'commondir'), 'utf8').trim()
    return isAbsolute(p) ? p : resolve(dir, p)
  } catch {
    return null
  }
}

/** Every config file git would read for this repository, in precedence order. */
function gitConfigFiles(dir: string): string[] {
  const files = [join(dir, 'config')]
  const common = gitCommonDirOf(dir)
  if (common !== null) {
    files.push(join(common, 'config'))
    files.push(join(common, 'config.worktree'))
  }
  files.push(join(dir, 'config.worktree'))
  const home = process.env.HOME
  if (home) {
    files.push(join(process.env.XDG_CONFIG_HOME ?? join(home, '.config'), 'git', 'config'))
    files.push(join(home, '.gitconfig'))
  }
  return files
}

/**
 * Keys that make git run a program the command text does not name: hooks, the
 * pager, the editors (commit message, sequence, interactive rebase), the
 * fsmonitor daemon, external diff and textconv, clean/smudge filters, credential
 * and ssh helpers, gpg, merge drivers, and any `!` alias. One match refuses the
 * sub-command. Credential helpers are deliberately absent: they run only for
 * network operations, which are refused before this check.
 */
const GIT_PROGRAM_KEY = /^\s*(hookspath|fsmonitor|pager|askpass|sshcommand|textconv|external|program|clean|smudge|process|editor|command|tool|interactive|driver)\s*=/im
const GIT_SHELL_ALIAS = /^\s*\[[^\]]*alias[^\]]*\][\s\S]*?^\s*[^\s=]+\s*=\s*!/im

function gitConfigRunsProgram(dir: string): string | null {
  // No cache: the answer depends on files the config includes, and a cache keyed
  // on the top-level files alone let an edit to an included file go unseen
  // (r17 B24). Four small reads per git command is the price.
  for (const file of gitConfigFiles(dir)) {
    const why = gitConfigFileRunsProgram(file, 0)
    if (why !== null) return why
  }
  return null
}

/**
 * One config file. `include`/`includeIf` are refused rather than followed: the
 * gate would have to read whatever they name, which makes an include of a
 * credential file a read oracle — the guard reads it, sees no program key, and
 * git then echoes it back in a parse error (r17 D2).
 */
function gitConfigFileRunsProgram(file: string, depth: number): string | null {
  if (depth > 0) return `${file} is included by another config file`
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch {
    return null
  }
  if (/^\s*\[\s*include(?:if)?\s*[\]"']/im.test(text)) {
    return `${file} includes further configuration, which is not followed`
  }
  const m = GIT_PROGRAM_KEY.exec(text)
  if (m) return `${file} sets ${m[1]}, which runs a program outside the command text`
  if (GIT_SHELL_ALIAS.test(text)) return `${file} defines a shell alias, which runs a program outside the command text`
  return null
}

function dirnameOf(p: string): string {
  const i = p.lastIndexOf('/')
  return i <= 0 ? '/' : p.slice(0, i)
}

/**
 * Decide one segment. `verb` is the basename of the program, `args` the words
 * after it, already unquoted. Unknown programs are refused: that is the point.
 * `base` is the directory the segment runs in, `programWord` the word as typed
 * (an explicit path is judged as written), `pathValue` the PATH in effect.
 */
export function checkShape(
  verb: string,
  args: string[],
  base?: string,
  programWord?: string,
  pathValue?: string,
  root?: string,
): ShapeVerdict {
  if (!verb) return deny('empty command segment')
  if (CWD_VERBS.has(verb)) return ALLOW
  if (base && root) {
    // A program that lives in the workspace is refused however it was written:
    // explicit path, bare name on a PATH entry, symlink, or a file this command
    // just created. Whether it existed at classification time is not the
    // question — what will be there when it runs is unknowable.
    const inherited = process.env.PATH ?? ''
    const pathHere = pathValue ?? inherited
    const inside_ = workspaceProgram(programWord ?? verb, base, pathHere, root, pathHere !== inherited)
    if (inside_ !== null) {
      return deny(`${verb} is ${inside_}, inside the workspace; the file that runs is not the program the text names`)
    }
  }
  if (READ_VERBS.has(verb)) return checkRead(verb, args)
  if (WRITE_VERBS.has(verb)) return ALLOW
  if (INTERPRETERS.has(verb)) return checkInterpreter(verb, args)
  if (REFUSED_SHELLS.has(verb)) {
    return deny(`${verb} sources a startup file (~/.zshenv) the command text does not name`)
  }
  if (SHELLS.has(verb)) return checkShell(verb, args)
  if (verb === 'git') return checkGit(args, base)
  if (PACKAGE_VERBS.has(verb)) return checkPackage(verb, args)
  if (ARCHIVE_VERBS.has(verb)) return checkArchive(verb, args)
  return deny(`program ${verb} is not on the shape allow-list`)
}

/** Assignment names that make a program read code or state from elsewhere. */
const DANGEROUS_ASSIGN = /^(?:LESSOPEN|LESSCLOSE|LESSKEY|LESSKEYIN|BASH_ENV|ENV|NODE_OPTIONS|PERL5OPT|PERL5DB|RUBYOPT|PYTHONSTARTUP|GIT_DIR|GIT_WORK_TREE|GIT_COMMON_DIR|GIT_INDEX_FILE|GIT_CONFIG|GIT_CONFIG_COUNT|GIT_CONFIG_KEY_\d+|GIT_CONFIG_VALUE_\d+|GIT_PAGER|MANPAGER|PAGER|EDITOR|VISUAL|GIT_EDITOR|GIT_SEQUENCE_EDITOR|GIT_CONFIG_PARAMETERS|GIT_CONFIG_GLOBAL|GIT_CONFIG_SYSTEM|HOME|XDG_CONFIG_HOME|TAR_OPTIONS|RSYNC_RSH|DYLD_INSERT_LIBRARIES|SSH_ASKPASS|BROWSER)$/

/**
 * Env assignments a segment carries are part of the command text: they decide
 * which code runs. Judged before the program is classified (r15 RC3/RC4).
 */
export function checkAssignments(assignments: string[]): ShapeVerdict {
  for (const a of assignments) {
    const name = a.split('=')[0] ?? ''
    if (DANGEROUS_ASSIGN.test(name)) {
      return deny(`${name}= makes a program read code, config or a pager from outside the command text`)
    }
  }
  return ALLOW
}

/**
 * The PATH one segment runs with, when the text sets one. `base` is the
 * directory the segment runs in, which is what `$PWD` means to the shell: a
 * `PATH=$PWD/sub` names a real directory and used to be read as "no PATH the
 * text sets", letting an archive's `cat` in `./sub` win a bare name (r74).
 * `unresolved` says the value still holds something the text does not settle (a
 * `$VAR`, a glob): which program a bare name runs is then unknown, and the
 * caller refuses rather than guesses.
 */
export function pathAssignmentEx(
  assignments: string[],
  base?: string,
): { value: string | null; unresolved: boolean } {
  for (let i = assignments.length - 1; i >= 0; i--) {
    const a = assignments[i]
    const name = a.split('=')[0]
    if (name === 'PATH') {
      let value = a.slice('PATH='.length)
      // `bin:$PATH` is still a literal prefix in front of the inherited path.
      value = value.replace(/\$\{PATH\}|\$PATH/g, process.env.PATH ?? '')
      if (base) {
        const pwd = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        value = value.replace(/\$\{PWD\}|\$PWD/g, pwd)
      }
      const home = (process.env.HOME ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      value = value.replace(/\$\{HOME\}|\$HOME/g, home)
      if (value === '~' || value.startsWith('~/')) value = home + value.slice(1)
      const unresolved = value.includes('$') || /[*?[]/.test(value)
      return { value: unresolved ? null : value, unresolved }
    }
  }
  return { value: null, unresolved: false }
}

/** The PATH one segment runs with, when the text sets one. */
export function pathAssignment(assignments: string[], base?: string): string | null {
  return pathAssignmentEx(assignments, base).value
}

/**
 * Name a segment creates in the workspace, when the text says so. r15 RC2
 * builds an executable (or a hook, or a hard link) and runs it in the same
 * command; the file-system sample taken before the command cannot see it, so
 * the names the command itself creates are tracked statically.
 */
export function createdNames(verb: string, args: string[]): string[] {
  const out: string[] = []
  // A redirection is its own write (`>` plus the word after it), so it is not
  // an operand: keeping it made the last operand `/dev/null` in
  // `cp evil .git/config > /dev/null` and hid the real destination (r26 N6).
  const operands = args.filter((a) => !a.startsWith('-') && !/^\d*[<>]/.test(a) && !/^\/dev\//.test(a))
  if (operands.length === 0) return out
  if (verb === 'cp' || verb === 'mv' || verb === 'install' || verb === 'ln' || verb === 'link') {
    // Every target counts, not only the last one: `cp a b c` writes both, and
    // `tee a b` writes all of its operands (r26 N6).
    out.push(...operands.slice(1))
  }
  if (verb === 'tee') out.push(...operands)
  if (verb === 'touch') out.push(operands[operands.length - 1])
  if (verb === 'mkdir') {
    out.push(...operands)
  }
  if (verb === 'chmod' || verb === 'chown') {
    out.push(...operands.slice(1))
  }
  if (verb === 'truncate') out.push(operands[operands.length - 1])
  return out.filter((n) => n !== '-')
}

/** `printf … > name`, `cat > name`: redirections create files too. */
export function createdByRedirect(segment: string): string[] {
  const out: string[] = []
  for (const m of segment.matchAll(/(?:^|[^<>&\d])(?:\d?>>?|&>>?)\s*([^\s;|&]+)/g)) {
    const name = m[1]
    if (name !== '/dev/null' && name !== '/dev/stderr') out.push(name)
  }
  return out
}
