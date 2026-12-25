/**
 * Shape allow-list (r14).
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

const SHELLS = new Set(['bash', 'sh', 'dash', 'ksh'])

/** Shells refused outright: they source a startup file the text cannot name. */
const REFUSED_SHELLS = new Set(['zsh'])

/** Compressors and archivers: only explicit single-file forms. */
const ARCHIVE_VERBS = new Set(['tar', 'cpio', 'zip', 'unzip', 'gzip', 'gunzip', 'zstd', 'bzip2', 'xz', '7z'])
const ARCHIVE_LIST_FLAGS = [
  /^-T$/, /^--files-from/, /^-@$/, /^-[A-Za-z]*@/, /^-o$/, /^--create$/, /^-[A-Za-z]*[rR]$/,
  /^--use-compress-program/, /^--to-command/, /^-I$|^--newer/, /^--rsh-command/,
  /^--directory(?:=|$)/, /^--files-from(?:=|$)/,
]

function hasFlag(args: string[], ...names: string[]): boolean {
  return args.some((a) => names.some((n) => a === n || a.startsWith(`${n}=`)))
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
  const operand = args.find((a) => !a.startsWith('-'))
  if (operand === undefined) return deny(`${verb} without a script file reads its program from stdin`)
  return ALLOW
}

function checkGit(args: string[]): ShapeVerdict {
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
  if (sub === 'rebase' && args.some((a) => a === '--exec' || a.startsWith('--exec=') || /^-x/.test(a))) {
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
    for (const re of ARCHIVE_LIST_FLAGS) {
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

/**
 * Decide one segment. `verb` is the basename of the program, `args` the words
 * after it, already unquoted. Unknown programs are refused: that is the point.
 */
export function checkShape(verb: string, args: string[]): ShapeVerdict {
  if (!verb) return deny('empty command segment')
  if (CWD_VERBS.has(verb)) return ALLOW
  if (READ_VERBS.has(verb)) return checkRead(verb, args)
  if (WRITE_VERBS.has(verb)) return ALLOW
  if (INTERPRETERS.has(verb)) return checkInterpreter(verb, args)
  if (REFUSED_SHELLS.has(verb)) {
    return deny(`${verb} sources a startup file (~/.zshenv) the command text does not name`)
  }
  if (SHELLS.has(verb)) return checkShell(verb, args)
  if (verb === 'git') return checkGit(args)
  if (PACKAGE_VERBS.has(verb)) return checkPackage(verb, args)
  if (ARCHIVE_VERBS.has(verb)) return checkArchive(verb, args)
  return deny(`program ${verb} is not on the shape allow-list`)
}
