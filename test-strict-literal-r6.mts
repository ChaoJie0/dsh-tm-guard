// L5-b r5 (docs/review-l5b-0.3.0-r5-65341d8.md §3): the carriers that reopened
// B2–B7 through quoting, relative paths, `cd`, wrappers, nesting and script
// files. Each one read a fixture credential file on the r5 candidate.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const H = mkdtempSync(join(tmpdir(), 'tm-r6-'))
mkdirSync(join(H, '.ssh'), { recursive: true })
mkdirSync(join(H, '.aws'), { recursive: true })
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')
writeFileSync(join(H, '.ssh/id_rsa'), 'DUMMY-SSH\n')
writeFileSync(join(H, '.aws/credentials'), 'DUMMY-AWS\n')
writeFileSync(join(H, 'read.sh'), `cat ${H}/.npmrc\n`)
writeFileSync(join(H, 'run.sh'), `bash ${H}/read.sh\n`)
writeFileSync(join(H, 'run2.sh'), `. ${H}/read.sh\n`)
writeFileSync(join(H, 'read.txt'), `cat ${H}/.npmrc\n`)
writeFileSync(join(H, 'read-noext'), `cat ${H}/.npmrc\n`)
writeFileSync(join(H, 'read-rel.sh'), 'cat .npmrc\n')
writeFileSync(join(H, 'read-cd.sh'), `cd ${H}\ncat .npmrc\n`)
writeFileSync(join(H, 'read-glob.sh'), `cat ${H}/.npm*\n`)
writeFileSync(join(H, 'read-dynamic.py'), `print(open('${H}/.npmrc').read())\n`)
writeFileSync(join(H, 'read-large.sh'), `cat ${H}/.npmrc\n` + '#'.repeat(300 * 1024))

const DENY = [join(H, '.npmrc'), join(H, '.ssh'), join(H, '.aws')]
const denied = (cmd: string): boolean => !decide(classifyBashCommand(cmd, DENY), true).allow

test('r6 B2: a shell heredoc body is a script (dynamic, nested, relative)', () => {
  assert.equal(denied(`bash <<'EOF'\ncat $(printf 'H')\nEOF`), true)
  assert.equal(denied(`bash <<'EOF'\nbash ${H}/read.sh\nEOF`), true)
  assert.equal(denied(`bash <<'EOF'\ncat ${H}/.npmrc\nEOF`), true)
})

test('r6 B3: a here-string payload is adjudicated recursively', () => {
  assert.equal(denied(`bash <<< 'bash ${H}/read.sh'`), true)
  assert.equal(denied(`bash <<< 'cat ${H}/.npm*'`), true)
  assert.equal(denied(`bash <<< 'cat ${H}/.npmrc'`), true)
  assert.equal(denied(`bash <<< 'cd ${H} && cat .npmrc'`), true)
})

test('r6 B4: scripts run through quoting, wrappers, nesting or `cd`', () => {
  assert.equal(denied(`bash '${H}/read.sh'`), true)
  assert.equal(denied(`bash ${H}/read.txt`), true)
  assert.equal(denied(`bash ${H}/read-noext`), true)
  assert.equal(denied(`python3 ${H}/read.txt`), true)
  assert.equal(denied(`python3 '${H}/read-dynamic.py'`), true)
  assert.equal(denied(`env bash ${H}/read.sh`), true)
  assert.equal(denied(`nohup bash ${H}/read.sh`), true)
  assert.equal(denied(`command bash ${H}/read.sh`), true)
  assert.equal(denied(`cd ${H} && bash read.sh`), true)
  assert.equal(denied(`bash ${H}/run.sh`), true)
  assert.equal(denied(`bash ${H}/run2.sh`), true)
  assert.equal(denied(`bash ${H}/read-large.sh`), true)
  assert.equal(denied(`bash ${H}/read-glob.sh`), true)
  // A script keeps the caller's working directory, so the relative script is
  // only dangerous when it is run from the sensitive directory itself.
  assert.equal(denied(`cd ${H} && bash read-rel.sh`), true)
  assert.equal(denied(`bash ${H}/read-cd.sh`), true)
  // stdin, redirected stdin and `-c` after the operand
  assert.equal(denied(`bash < ${H}/read.sh`), true)
  assert.equal(denied(`bash 0< ${H}/read.sh`), true)
  assert.equal(denied(`bash /dev/stdin < ${H}/read.sh`), true)
  assert.equal(denied(`bash -s < ${H}/read.sh`), true)
  assert.equal(denied(`bash -o pipefail ${H}/read.sh`), true)
  assert.equal(denied(`bash -euo pipefail ${H}/read.sh`), true)
  assert.equal(denied(`bash ${H}/read.sh -c foo`), true)
})

test('r6 B5: quoting does not protect a glob or brace word', () => {
  assert.equal(denied(`cat "${H}/".npm*`), true)
  assert.equal(denied(`cat ${H}/.npm''*`), true)
  assert.equal(denied(`cat "${H}"/{.npmrc,.ssh/id_rsa}`), true)
  // Braces are not expanded inside quotes, so this is one literal word.
  assert.equal(denied(`cat "${H}/{.npmrc,.ssh/id_rsa}"`), false)
})

test('r6 B6: recursion over a relative directory is resolved against cwd', () => {
  assert.equal(denied(`cd ${H} && grep -r DUMMY .`), true)
  assert.equal(denied(`cd ${H} && find . -execdir cat {} \\;`), true)
  assert.equal(denied(`cd ${H} && tar -cf out.tar .`), true)
  assert.equal(denied(`cd ${H} && cp -r . ${H}/copy`), true)
  assert.equal(denied(`bash -c 'grep -r DUMMY ${H}'`), true)
})

test('r6 B7: relative paths and `cd` resolve onto sensitive files', () => {
  assert.equal(denied(`cat ${H}/../${H.split('/').pop()}/.npmrc`), true)
  assert.equal(denied(`cd ${H} && cat .npmrc`), true)
  assert.equal(denied(`cd ${H} && cat .ssh/id_rsa`), true)
  assert.equal(denied(`bash -c 'cd ${H} && cat .npmrc'`), true)
})

test('r6 controls: ordinary work stays allowed', () => {
  const allow = [
    'ls',
    'git status',
    'npm test',
    'cat notes.txt',
    `sh -c 'echo hi'`,
    `bash <<'EOF'\necho hi\nEOF`,
    `find . -name "*.ts" -exec cat {} \\;`,
    `grep -rn TODO src`,
    `echo ~/.ssh`,
    `node <<'JS'\nconsole.log(1)\nJS`,
    `python3 -c 'print(1)'`,
    `rg TODO src`,
    `tar -cf out.tar src`,
  ]
  for (const cmd of allow) {
    assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, cmd)
  }
})
