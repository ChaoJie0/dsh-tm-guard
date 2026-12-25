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

import { accessSync, constants, readFileSync, readdirSync, realpathSync, statSync } from 'node:fs'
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

const GIT_SUBCOMMANDS = new Set([
  'status', 'diff', 'log', 'show', 'blame', 'add', 'commit', 'push', 'pull',
  'fetch', 'branch', 'switch', 'checkout', 'stash', 'rev-parse', 'describe',
  'tag', 'remote', 'ls-files', 'grep', 'shortlog', 'reflog', 'merge', 'rebase',
  'cherry-pick', 'reset', 'restore', 'clean', 'init', 'clone',
])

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
const ARCHIVE_BAD_SHORT = [/^-T/, /^-@/, /^-o/, /^-I/, /^-C[^-\s]/, /^-[A-Za-z]*[rR]$/]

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

function checkGit(args: string[], base?: string): ShapeVerdict {
  if (hasFlag(args, '-c', '--exec-path', '--config-env')) {
    return deny('git -c/--exec-path injects configuration or code into the invocation')
  }
  const sub = args.find((a) => !a.startsWith('-'))
  if (sub === undefined) return deny('git without a subcommand has nothing verifiable to run')
  if (!GIT_SUBCOMMANDS.has(sub)) {
    return deny(`git ${sub} is not on the allow-list`)
  }
  if (sub === 'remote' && !args.includes('-v') && !args.includes('--verbose')) {
    return deny('git remote without -v can rewrite the remote configuration')
  }
  if (base && GIT_HOOK_SUBCOMMANDS.has(sub)) {
    const hook = gitHookRefusal(base)
    if (hook !== null) return deny(`git ${sub}: ${hook}`)
  }
  if (sub === 'rebase' && (hasFlag(args, '--exec') || args.some((a) => /^-x/.test(a)))) {
    return deny('git rebase --exec runs a shell command after each commit')
  }
  if (sub === 'clean' && !args.some((a) => a === '-n' || a === '--dry-run')) {
    return deny('git clean deletes untracked files')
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
 * A program is identified by where it resolves, not by its name. If the winner
 * on PATH is a file inside the directory the command runs in, the workspace has
 * written its own `ls` and the name proves nothing.
 *
 * `pathValue` is the PATH the segment actually runs with: a leading
 * `PATH=...` assignment replaces the inherited one, and judging the inherited
 * value instead is how r15 RC3 walked past a workspace `bin`.
 */
const SHADOW_DIRS = new Map<string, { at: number; dirs: string[] }>()

/** PATH entries that sit inside `base`: the only places a shadow can come from. */
function shadowDirs(base: string, pathValue: string): string[] {
  const key = `${base}\u0000${pathValue}`
  const cached = SHADOW_DIRS.get(key)
  if (cached && Date.now() - cached.at < 30_000) return cached.dirs
  const baseLex = resolve(base)
  const dirs = pathValue
    .split(':')
    .filter(Boolean)
    .map((d) => (isAbsolute(d) ? d : resolve(base, d)))
    .map((d) => d.replace(/\/+$/, ''))
    .filter((d) => inside(d, baseLex) || inside(realpathOrSelf(d), realpathOrSelf(baseLex)))
  SHADOW_DIRS.set(key, { at: Date.now(), dirs })
  return dirs
}

function realpathOrSelf(p: string): string {
  try {
    return realpathSync(p)
  } catch {
    return p
  }
}

function shadowedProgram(word: string, base: string, pathValue: string): string | null {
  const dirs = shadowDirs(base, pathValue)
  if (dirs.length === 0 && !word.includes('/')) return null
  // Cheap prefilter: a shadow can only come from a directory inside `base`
  // (or a relative PATH entry, which resolves there). Everything else on PATH
  // is system territory and needs no syscall.
  const candidates = word.includes('/')
    ? [isAbsolute(word) ? word : resolve(base, word)]
    : dirs.map((d) => join(d, word))
  if (candidates.length === 0) return null
  const baseReal = realpathOrSelf(resolve(base))
  for (const c of candidates) {
    try {
      if (!statSync(c, { throwIfNoEntry: false })?.isFile()) continue
      accessSync(c, constants.X_OK)
      const real = realpathSync(c)
      if (inside(real, baseReal) || inside(real.toLowerCase(), baseReal.toLowerCase())) return real
    } catch { /* not a runnable candidate */ }
  }
  return null
}

/** Sub-commands that run hooks from the repository or from `core.hooksPath`. */
const GIT_HOOK_SUBCOMMANDS = new Set([
  'commit', 'merge', 'rebase', 'pull', 'checkout', 'switch', 'reset',
  'cherry-pick', 'push', 'am', 'revert', 'gc',
])

function gitDirOf(base: string): string | null {
  const dot = join(base, '.git')
  const st = statSync(dot, { throwIfNoEntry: false })
  if (!st) return null
  if (st.isDirectory()) return dot
  try {
    const m = /gitdir:\s*(.+)/.exec(readFileSync(dot, 'utf8'))
    if (!m) return null
    const rel = m[1].trim()
    return isAbsolute(rel) ? rel : resolve(base, rel)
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

/** `core.hooksPath`, whatever its case and wherever the key sits. */
function hooksPathIn(file: string, depth = 0): string | null {
  if (depth > 3) return null
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch {
    return null
  }
  const m = /^\s*hookspath\s*=\s*(\S*)/im.exec(text)
  if (m && m[1] !== '' && m[1] !== '""') return m[1]
  // include / includeIf pull more config in: follow the literal paths.
  for (const inc of text.matchAll(/^\s*path\s*=\s*(\S+)/gim)) {
    const p = inc[1].replace(/^~(?=\/|$)/, process.env.HOME ?? '')
    if (!isAbsolute(p)) continue
    const nested = hooksPathIn(p, depth + 1)
    if (nested !== null) return nested
  }
  return null
}

function hookConfigFiles(dir: string): string[] {
  const common = gitCommonDirOf(dir)
  const files = [join(dir, 'config')]
  if (common !== null) files.push(join(common, 'config'))
  const home = process.env.HOME
  if (home) {
    files.push(join(home, '.gitconfig'))
    files.push(join(process.env.XDG_CONFIG_HOME ?? join(home, '.config'), 'git', 'config'))
  }
  return files
}

function hookDirs(dir: string): string[] {
  const out = [join(dir, 'hooks')]
  const common = gitCommonDirOf(dir)
  if (common !== null) out.push(join(common, 'hooks'))
  return out
}

/**
 * Hooks are programs the repository supplies and git runs on its own:
 * `commit`, `checkout`, `push` and friends execute `.git/hooks/*` before or
 * after the operation. A hook that exists and is executable is a payload the
 * command text never named, so the sub-command is refused.
 *
 * Nothing here is cached: r15 installed a hook between two classifications and
 * the cached "no hooks" answer let the commit through.
 */
const HOOK_CACHE = new Map<string, { sig: string; verdict: string | null }>()

/**
 * A cache is only safe when it cannot outlive the state it describes: the key
 * carries the mtime/ctime/size of every file and directory consulted, so a hook
 * installed (or a config edited) between two classifications changes the key
 * instead of being masked by a stale "no hooks" answer (r15 RC5).
 */
function hookSignature(dir: string): string {
  const parts: string[] = []
  for (const f of [...hookConfigFiles(dir), ...hookDirs(dir), join(dir, 'commondir')]) {
    const st = statSync(f, { throwIfNoEntry: false })
    parts.push(st ? `${f}:${st.mtimeMs}:${st.ctimeMs}:${st.size}` : `${f}:-`)
  }
  return parts.join('|')
}

function gitHookRefusal(base: string): string | null {
  const dir = gitDirOf(base)
  if (dir === null) return null
  const sig = hookSignature(dir)
  const cached = HOOK_CACHE.get(dir)
  if (cached && cached.sig === sig) return cached.verdict
  const verdict = gitHookRefusalUncached(dir)
  if (HOOK_CACHE.size > 64) HOOK_CACHE.clear()
  HOOK_CACHE.set(dir, { sig, verdict })
  return verdict
}

function gitHookRefusalUncached(dir: string): string | null {
  for (const file of hookConfigFiles(dir)) {
    if (hooksPathIn(file) !== null) {
      return 'the repository sets core.hooksPath, which runs a program outside the command text'
    }
  }
  for (const hooks of hookDirs(dir)) {
    let names: string[]
    try {
      names = readdirSync(hooks)
    } catch {
      continue
    }
    for (const name of names) {
      if (name.endsWith('.sample')) continue
      const p = join(hooks, name)
      const st = statSync(p, { throwIfNoEntry: false })
      if (!st?.isFile()) continue
      try {
        accessSync(p, constants.X_OK)
        return `the repository installs a ${name} hook, which runs outside the command text`
      } catch { /* not executable */ }
    }
  }
  return null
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
): ShapeVerdict {
  if (!verb) return deny('empty command segment')
  if (CWD_VERBS.has(verb)) return ALLOW
  if (base) {
    // An explicit path (`./bin/cat`, `/w/bin/cat`) must be judged as written:
    // reducing it to a basename first is how the r14 F1 form stayed open.
    const shadow = shadowedProgram(programWord ?? verb, base, pathValue ?? process.env.PATH ?? '')
    if (shadow !== null) return deny(`${verb} resolves to ${shadow}, inside the directory being watched`)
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
const DANGEROUS_ASSIGN = /^(?:LESSOPEN|LESSCLOSE|LESSKEY|LESSKEYIN|BASH_ENV|ENV|NODE_OPTIONS|PERL5OPT|PERL5DB|RUBYOPT|PYTHONSTARTUP|GIT_DIR|GIT_WORK_TREE|GIT_COMMON_DIR|GIT_INDEX_FILE|GIT_CONFIG|GIT_CONFIG_COUNT|GIT_CONFIG_KEY_\d+|GIT_CONFIG_VALUE_\d+|GIT_PAGER|MANPAGER|PAGER|EDITOR|VISUAL|TAR_OPTIONS|RSYNC_RSH|DYLD_INSERT_LIBRARIES|SSH_ASKPASS|BROWSER)$/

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

/** The PATH one segment runs with, when the text sets one. */
export function pathAssignment(assignments: string[]): string | null {
  for (let i = assignments.length - 1; i >= 0; i--) {
    const a = assignments[i]
    const name = a.split('=')[0]
    if (name === 'PATH') {
      let value = a.slice('PATH='.length)
      // `bin:$PATH` is still a literal prefix in front of the inherited path.
      value = value.replace(/\$\{PATH\}|\$PATH/g, process.env.PATH ?? '')
      return value.includes('$') || /[*?[]/.test(value) ? null : value
    }
  }
  return null
}

/**
 * Name a segment creates in the workspace, when the text says so. r15 RC2
 * builds an executable (or a hook, or a hard link) and runs it in the same
 * command; the file-system sample taken before the command cannot see it, so
 * the names the command itself creates are tracked statically.
 */
export function createdNames(verb: string, args: string[]): string[] {
  const out: string[] = []
  const operands = args.filter((a) => !a.startsWith('-'))
  if (operands.length === 0) return out
  if (verb === 'cp' || verb === 'mv' || verb === 'install' || verb === 'ln' || verb === 'touch' || verb === 'tee') {
    out.push(operands[operands.length - 1])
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
