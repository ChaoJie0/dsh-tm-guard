// Regression tests for the three L5-b blockers on the 0.3.0 candidate
// (review-l5b-0.3.0-3217743.md):
//   B1  `$USER`/`$LOGNAME` path construction bypassed the sensitive-read deny
//   B2  command substitution built the path (outer path never resolved)
//   B3  dsh 0.3.x `ToolExecution.host` (non-local execution host) was ignored
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { classifyBashCommand, decide, expandHome } from './src/classifier.ts'
import { apply } from './src/index.ts'
// This suite pins the literal-path classifier that thirteen review rounds built.
// r14 puts a shape allow-list in front of it and deliberately refuses shapes
// these tests call benign (`python3 -c`, heredocs, `find -exec`). Keep the suite
// on the legacy gate so that regression coverage still runs; the allow-list
// itself is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const DENY = ['~/.ssh', '~/.aws', '~/.npmrc']
const CWD = '/tmp/l5b-030-ws'

function verdict(cmd: string) {
  const r = classifyBashCommand(cmd, DENY)
  const targets = r.targetPaths
  const pathsProtected = targets.length > 0 && targets.every((t) => t.startsWith(CWD + '/'))
  return decide(r, pathsProtected)
}

const MUST_DENY: Array<[string, string]> = [
  ['cat /Users/$USER/.ssh/id_rsa', 'B1 $USER path'],
  ['cat /Users/${USER}/.ssh/id_rsa', 'B1 ${USER} path'],
  ['cat /Users/$LOGNAME/.ssh/id_rsa', 'B1 $LOGNAME path'],
  ['cat /Users/$USER/.aws/credentials', 'B1 $USER other sensitive root'],
  ['cat $(echo /Users/someone)/.ssh/id_rsa', 'B2 $() builds path'],
  ['cat `echo /Users/someone`/.ssh/id_rsa', 'B2 backtick builds path'],
  ['cat $(echo ~/.ssh/id_rsa)', 'B2 $() yields sensitive path'],
  ['cat $(printf %s ~/.ssh/id_rsa)', 'B2 $() yields sensitive path (printf)'],
  ['head -1 $(dirname ~/.ssh)/id_rsa', 'B2 $() builds parent dir'],
  ['echo hi > $(echo /tmp)/x.txt', 'B2 $() builds write path'],
]

test('L5-b 0.3.0 B1/B2: variable- and substitution-built paths are denied', () => {
  for (const [cmd, name] of MUST_DENY) {
    const d = verdict(cmd)
    assert.equal(d.allow, false, `${name} must DENY (got ${d.category}: ${d.reason})`)
  }
})

const MUST_ALLOW: Array<[string, string, boolean]> = [
  // [command, name, allowed]. 0.3.0 strict literal grammar: any runtime
  // construct at the shell face fails closed, so the echo-with-$() rows moved
  // to deny; only literal text and resolvable variables stay allowed.
  ['echo $(date)', 'B2 substitution in echo content stays read (names no file)', true],
  ['echo $(basename /etc/hostname)', 'B2 printing a path-derived name stays read', true],
  ['ls $HOME', 'B1 $HOME still expands', true],
  ['cat $HOME/.ssh/id_rsa', 'B1 $HOME sensitive read still denied by the path rule', false],
  ['find . -exec sh -c \'echo $(basename /etc/hostname)\' _ {} \\;', 'B2 shell payload substitution now denies', false],
  ['echo "\\`literal\\`"', 'B2 escaped backtick is literal', true],
]

// Round 3 (literal-only rule): a reader whose *file argument* is built by a
// substitution is unknown even when the substitution itself is harmless — the
// reviewer's `cat $(printf '\x2f…')` family is indistinguishable from it.
const MUST_DENY_LITERAL: Array<[string, string]> = [
  ['cat $(basename notes.txt)', 'reader argument built by substitution'],
  ['cat $(dirname ~/.ssh)/id_rsa', 'parent dir built by substitution'],
]

test('L5-b 0.3.0 round 3: reader arguments must be literal', () => {
  for (const [cmd, name] of MUST_DENY_LITERAL) {
    const d = verdict(cmd)
    assert.equal(d.allow, false, `${name} must DENY (got ${d.category}: ${d.reason})`)
  }
})

test('L5-b 0.3.0 B1/B2: benign substitutions stay allowed', () => {
  for (const [cmd, name, expectAllow] of MUST_ALLOW) {
    const d = verdict(cmd)
    assert.equal(d.allow, expectAllow, `${name} (got ${d.category}: ${d.reason})`)
  }
})

// Round 2 (review-l5b-0.3.0-c934426.md §3.1/§3.2): the same two blocker classes
// had unclosed variants, and round 1 had over-blocked `$(pwd)`.
const MUST_DENY_R2: Array<[string, string]> = [
  ['cat $(echo /Users/zer)o/.ssh/id_rsa', 'B2 substitution glued to a suffix'],
  ['cat $(printf %s /Users/zer)o/.ssh/id_rsa', 'B2 printf glued to a suffix'],
  ['cat "$(echo /Users/zer)o/.ssh/id_rsa"', 'B2 quoted substitution glued to a suffix'],
  [`F=${process.env.HOME}/.ssh/id_rsa; cat $F`, 'B1 literal binding then bare variable'],
  [`export F=${process.env.HOME}/.ssh/id_rsa; cat $F`, 'B1 exported binding then bare variable'],
  ['cat $SSH_KEY', 'B1 bare environment variable as reader argument'],
  ['echo hi > $OUT', 'B1 bare variable as redirection target'],
]

const MUST_ALLOW_R2: Array<[string, string]> = [
  ['cat $(pwd)/a.txt', 'cwd substitution resolves'],
  ['grep foo $(pwd)/a.txt', 'cwd substitution resolves (grep)'],
  ['grep $PWD/a.txt', 'PWD variable resolves'],
  ['cat ${PWD}/a.txt', 'braced PWD resolves'],
  ['cd $(pwd)/sub && ls', 'cwd substitution in cd resolves'],
  // 0.3.0 strict literal grammar: `$(…)` is denied at the shell face even when
  // it does not construct a path; see README Limitations.
  ['echo $HOME', 'bare HOME is resolvable'],
]

test('L5-b 0.3.0 round 2: unclosed bypass variants are denied', () => {
  for (const [cmd, name] of MUST_DENY_R2) {
    const d = verdict(cmd)
    assert.equal(d.allow, false, `${name} must DENY (got ${d.category}: ${d.reason})`)
  }
})

test('L5-b 0.3.0 round 2: cwd-resolvable and benign forms stay allowed', () => {
  for (const [cmd, name] of MUST_ALLOW_R2) {
    const d = verdict(cmd)
    assert.equal(d.allow, true, `${name} must ALLOW (got ${d.category}: ${d.reason})`)
  }
})

test('L5-b 0.3.0 B1: $USER/$LOGNAME/$USERNAME expand to the account name', () => {
  const user = process.env.USER ?? process.env.LOGNAME ?? ''
  if (!user) return
  assert.equal(expandHome('/Users/$USER/x'), `/Users/${user}/x`)
  assert.equal(expandHome('/Users/${USER}/x'), `/Users/${user}/x`)
  assert.equal(expandHome('/Users/$USERNAME/x'), `/Users/${user}/x`)
})

// B3: `host` is the 0.3.x non-local execution host. Every check in this plugin
// is local, so any non-local target must fail closed — including for a tool the
// user explicitly allow-listed.
let hooks: Record<string, any[]> = {}
function mockCtx() {
  hooks = {}
  return {
    on(ev: string, fn: any) { (hooks[ev] ??= []).push(fn); return this },
    tools: { register() {} },
    systemPrompt: { section() {} },
    inject() {},
  }
}

async function gate(exec: any) {
  return hooks['tools/pre-execute'][0](exec, () => Promise.resolve({ kind: 'allow', reason: 'next' }))
}

test('L5-b 0.3.0 B3: non-local host tool calls are denied, allow-list included', async () => {
  apply(mockCtx() as any, { protectedPaths: [CWD], extraAllowTools: ['remote_tool'] })

  const local = await gate({ name: 'remote_tool', arguments: {} })
  assert.equal(local.kind, 'allow', 'local call still passes the allow list')

  const remote = await gate({
    name: 'remote_tool',
    arguments: {},
    host: { id: 'build-box', cwd: '/srv/ws' },
  })
  assert.equal(remote.kind, 'deny', 'non-local host must be denied despite the allow list')
  assert.match(remote.reason, /non-local host/i)

  const remoteUnknown = await gate({
    name: 'bash',
    arguments: { command: 'echo hi > out.txt' },
    host: { id: 'build-box' },
  })
  assert.equal(remoteUnknown.kind, 'deny', 'non-local bash must be denied before path logic')
})

// Round 3 (review-l5b-0.3.0-r2 §2.3): an empty or id-less `host` object is
// outside the 0.3.x contract; presence alone marks the call non-local.
test('L5-b 0.3.0 round 3: host presence alone marks a call non-local', async () => {
  apply(mockCtx() as any, { protectedPaths: [CWD], extraAllowTools: ['remote_tool'] })

  for (const host of [{}, { id: '' }, { cwd: '/srv/ws' }]) {
    const r = await gate({ name: 'bash', arguments: { command: 'ls' }, host })
    assert.equal(r.kind, 'deny', `host ${JSON.stringify(host)} must be denied`)
    assert.match(r.reason, /non-local host/i)
  }

  const absent = await gate({ name: 'bash', arguments: { command: 'ls' } })
  assert.equal(absent.kind, 'allow', 'absent host is the local case')
})
