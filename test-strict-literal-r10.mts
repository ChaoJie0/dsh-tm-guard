// L5-b r9 review (§3 of docs/review-l5b-0.3.0-r9-f3d5a04.md): the r9 round
// closed the r8 carriers; the reviewer then read the deny file through five new
// ones -- `cd` inside nested/indirect `source`, relative paths inside an
// interpreter `-c/-e` payload, `trap` action bodies, `awk` `getline <`,
// plus a symlinked plain name in the working directory.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const H = mkdtempSync(join(tmpdir(), 'tm-r10-'))
const WORK = mkdtempSync(join(tmpdir(), 'tm-r10-work-'))
mkdirSync(join(H, 'sub'), { recursive: true })
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')

writeFileSync(join(WORK, 'n1.sh'), `cd ${H}\n`)
writeFileSync(join(WORK, 'n2.sh'), `source ${WORK}/n1.sh\n`)
writeFileSync(join(WORK, 'n3.sh'), `source ${WORK}/n2.sh\n`)
writeFileSync(join(WORK, 'n2b.sh'), `. ${WORK}/n1.sh\n`)
writeFileSync(join(WORK, 'chain-a.sh'), `source ${WORK}/chain-b.sh\n`)
writeFileSync(join(WORK, 'chain-b.sh'), `source ${WORK}/chain-c.sh\n`)
writeFileSync(join(WORK, 'chain-c.sh'), `cd ${H}\n`)
writeFileSync(join(WORK, 'src-cond.sh'), `if true; then source ${WORK}/n1.sh; fi\n`)

const DENY = [join(H, '.npmrc')]
const denied = (cmd: string, cwd = WORK): boolean =>
  !decide(classifyBashCommand(cmd, DENY, cwd), true).allow

test('r10 cd inside a nested or indirect source is tracked', () => {
  assert.equal(denied(`source ${WORK}/n2.sh && cat .npmrc`), true)
  assert.equal(denied(`source ${WORK}/n3.sh && cat .npmrc`), true)
  assert.equal(denied(`source ${WORK}/n2b.sh && cat .npmrc`), true)
  assert.equal(denied(`source ${WORK}/chain-a.sh && cat .npmrc`), true)
  assert.equal(denied(`source ${WORK}/src-cond.sh && cat .npmrc`), true)
})

test('r10 a source target that is not a literal fails closed', () => {
  assert.equal(denied(`f=${WORK}/n1.sh; source $f && cat .npmrc`), true)
})

test('r10 relative paths in an interpreter -c/-e payload follow the working directory', () => {
  assert.equal(denied(`env -C ${H} python3 -c "print(open('.npmrc').read())"`), true)
  assert.equal(denied(`cd ${H} && python3 -c "print(open('.npmrc').read())"`), true)
  assert.equal(
    denied(`env -C ${H} node -e "console.log(require('fs').readFileSync('.npmrc','utf8'))"`),
    true,
  )
  assert.equal(denied(`env -C ${H} ruby -e "puts File.read('.npmrc')"`), true)
  assert.equal(denied(`env -C ${H} python3 -c "print(open('sub/../.npmrc').read())"`), true)
  assert.equal(denied(`env -C ${H} bash -c 'cat .npmrc'`), true)
})

test('r10 trap action bodies are scanned', () => {
  assert.equal(denied(`trap 'cat ${H}/.npmrc' EXIT`), true)
  assert.equal(denied(`trap 'cat .npmrc' EXIT; cd ${H}`), true)
})

test('r10 awk getline reads are reads', () => {
  assert.equal(denied(`awk 'END{while((getline < "${H}/.npmrc")>0) print}' </dev/null`), true)
})

test('r10 a here-string on a numbered fd stays inline code', () => {
  assert.equal(denied(`bash /dev/fd/3 3<<< 'cat ${H}/.npmrc'`), true)
})

test('r10 a symlinked plain name in the working directory is resolved', () => {
  symlinkSync(join(H, '.npmrc'), join(WORK, 'creds'))
  assert.equal(denied('cat creds'), true)
  assert.equal(denied('head creds'), true)
  assert.equal(denied('cat ./creds'), true)
})

test('r10 controls stay allowed', () => {
  for (const cmd of [
    'git status',
    'npm test',
    'cat package.json',
    `bash -c 'echo hi'`,
    `cd ${H} && ls`,
    'source venv/bin/activate',
    `python3 -c "print('hello')"`,
    `trap 'echo done' EXIT`,
    `awk '{print $1}' package.json`,
    `env -C ${WORK} pwd`,
  ]) {
    assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, cmd)
  }
})
