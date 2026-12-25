// L5-b r7 review (§3 of docs/review-l5b-0.3.0-r6-f004a04.md follow-up): a
// redirect glued to its target (`<f`, `0<f`) and code arriving on a numbered
// fd (`bash /dev/fd/3 3< f`) are still scripts the shell will execute.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const H = mkdtempSync(join(tmpdir(), 'tm-r8-'))
mkdirSync(join(H, '.ssh'), { recursive: true })
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')
writeFileSync(join(H, '.ssh/id_rsa'), 'DUMMY-SSH\n')
writeFileSync(join(H, 'read.sh'), `cat ${H}/.npmrc\n`)

const DENY = [join(H, '.npmrc'), join(H, '.ssh')]
const denied = (cmd: string): boolean => !decide(classifyBashCommand(cmd, DENY), true).allow

test('r8 a redirect glued to its target is still a script', () => {
  assert.equal(denied(`bash <${H}/read.sh`), true)
  assert.equal(denied(`bash <"${H}/read.sh"`), true)
  assert.equal(denied(`bash 0<${H}/read.sh`), true)
  assert.equal(denied(`bash -s <${H}/read.sh`), true)
})

test('r8 a numbered fd carrying the script is followed', () => {
  assert.equal(denied(`bash /dev/fd/3 3< ${H}/read.sh`), true)
  assert.equal(denied(`bash /dev/fd/3 3<${H}/read.sh`), true)
  assert.equal(denied(`source /dev/fd/3 3< ${H}/read.sh`), true)
  assert.equal(denied(`python3 /dev/fd/3 3< ${H}/read.sh`), true)
  assert.equal(denied(`bash /dev/fd/3`), true)
})

test('r8 controls', () => {
  for (const cmd of [
    `bash < /dev/null`,
    `bash script.sh`,
    `npm test`,
    `git commit -m "x" < /dev/null`,
  ]) {
    assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, cmd)
  }
})
