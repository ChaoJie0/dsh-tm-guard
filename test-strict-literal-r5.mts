// L5-b r4 blockers B1–B7 (docs/review-l5b-0.3.0-r4-515e962.md §4).
// Every shape below really read a fixture credential file on macOS before the
// r5 fix. They are locked here so the strict literal grammar cannot regress.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const HOME = '/home/tester'
const DENY = [`${HOME}/.npmrc`, `${HOME}/.ssh/id_rsa`, `${HOME}/.aws/credentials`]
const fixture = mkdtempSync(join(tmpdir(), 'tm-r5-'))
const sh = join(fixture, 'read.sh')
const py = join(fixture, 'read.py')
writeFileSync(sh, `cat ${HOME}/.npmrc\n`)
writeFileSync(py, `print(open('${HOME}/.npmrc').read(), end='')\n`)

function denied(cmd: string): boolean {
  return !decide(classifyBashCommand(cmd, DENY), true).allow
}

test('B1: find -exec sh -c "<verb> $VAR" fails closed', () => {
  assert.equal(denied(`find . -exec sh -c 'cat "$F"' _ {} \\;`), true)
  assert.equal(denied(`export F=${HOME}/.npmrc; find . -exec sh -c 'cat "$F"' _ {} \\;`), true)
})

test('B2: bash heredoc with a literal sensitive path fails closed', () => {
  assert.equal(denied(`bash <<'EOF'\ncat ${HOME}/.npmrc\nEOF`), true)
})

test('B3: here-string literal / base64|sh fails closed', () => {
  assert.equal(denied(`bash <<< 'cat ${HOME}/.npmrc'`), true)
  assert.equal(denied(`bash <<< 'base64 -d | sh'`), true)
})

test('B4: a script file handed to a shell or interpreter is scanned', () => {
  assert.equal(denied(`bash ${sh}`), true)
  assert.equal(denied(`sh ${sh}`), true)
  assert.equal(denied(`python3 ${py}`), true)
})

test('B5: glob and brace expansions fail closed', () => {
  assert.equal(denied('cat /tmp/fakehome/.npm*'), true)
  assert.equal(denied('cat /tmp/fakehome/.npmr?'), true)
  assert.equal(denied('cat /tmp/fakehome/.np[m]rc'), true)
  assert.equal(denied(`cat ${HOME}/{.npmrc,.ssh/id_rsa}`), true)
})

test('B6: recursion over a directory that contains sensitive paths fails closed', () => {
  assert.equal(denied(`grep -r token ${HOME}`), true)
  assert.equal(denied(`find ${HOME} -execdir cat {} \\;`), true)
})

test('B7: `..` onto a sensitive path fails closed even under a symlinked root', () => {
  assert.equal(denied(`cat ${HOME}/../tester/.npmrc`), true)
  assert.equal(denied(`cat ${HOME}/sub/../.ssh/id_rsa`), true)
})

test('echo carrier: a command substitution inside echo is still adjudicated', () => {
  assert.equal(denied('echo "$(cat /tmp/fakehome/.npm*)"'), true)
})

test('r5 controls: ordinary work stays allowed', () => {
  const allow = [
    'ls',
    'ls -la',
    'git status',
    'echo hi > out.txt',
    'cat $(pwd)/x',
    `sh -c 'echo hi'`,
    `bash <<'EOF'\necho hi\nEOF`,
    'find . -name x',
    'find . -name "*.ts" -exec cat {} \\;',
    'grep -rn TODO src',
    'cd ..',
    'cat notes.txt',
    `echo ${HOME}/.ssh`,
    'cat $HOME/x',
    `node <<'JS'\nconsole.log(1)\nJS`,
    'curl http://[::1]:8080/',
    `python3 -c 'print(1)'`,
  ]
  for (const cmd of allow) {
    assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, cmd)
  }
})
