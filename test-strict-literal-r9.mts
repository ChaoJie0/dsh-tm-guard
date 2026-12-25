// L5-b r8 review (§3 of docs/review-l5b-0.3.0-r8-3f5cb4b.md): the r8 round
// closed the obvious carriers; this file pins the eight ways the reviewer got
// past them -- here-strings on a numbered fd, `env -C`, `$PWD`, `find -exec`
// bodies, `cd` inside sourced files / `case` arms, and a stale canonical cache.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const H = mkdtempSync(join(tmpdir(), 'tm-r9-'))
const WORK = mkdtempSync(join(tmpdir(), 'tm-r9-work-'))
const SAFE = mkdtempSync(join(tmpdir(), 'tm-r9-safe-'))
mkdirSync(join(H, '.ssh'), { recursive: true })
mkdirSync(join(H, 'sub'), { recursive: true })
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')
writeFileSync(join(H, '.ssh/id_rsa'), 'DUMMY-SSH\n')
writeFileSync(join(H, 'read.sh'), 'cat .npmrc\n')
writeFileSync(join(H, 'read-shebang.sh'), `#!/usr/bin/env bash\ncat ${H}/.npmrc\n`, { mode: 0o755 })
writeFileSync(join(WORK, 'cd-if.sh'), `if cd ${H}; then true; fi\n`)
writeFileSync(join(WORK, 'cd-case.sh'), `case x in x) cd ${H};; esac\n`)
writeFileSync(join(WORK, 'cd-while.sh'), `while cd ${H}; do break; done\n`)

const DENY = [join(H, '.npmrc'), join(H, '.ssh')]
const denied = (cmd: string, cwd = WORK): boolean =>
  !decide(classifyBashCommand(cmd, DENY, cwd), true).allow

test('r9 a here-string on a numbered fd is inline code, not a file', () => {
  assert.equal(denied(`bash /dev/fd/3 3<<< 'cat ${H}/.npmrc'`), true)
  assert.equal(denied(`bash /dev/fd/3 3<<<"cat ${H}/.npmrc"`), true)
  assert.equal(denied(`sh -s /dev/fd/3 3<<< 'cat ${H}/.npmrc'`), true)
})

test('r9 env -C moves the working directory for the wrapped command', () => {
  assert.equal(denied(`env -C ${H} bash read.sh`), true)
  assert.equal(denied(`env -C ${H} bash -c 'cat .npmrc'`), true)
  assert.equal(denied(`env --chdir=${H} bash read.sh`), true)
  assert.equal(denied(`env -C ${H} cat .npmrc`), true)
})

test('r9 $PWD / $(pwd) are the live working directory', () => {
  assert.equal(denied(`cd ${H} && cat $PWD/.npmrc`), true)
  assert.equal(denied(`cd ${H} && cat \${PWD}/.npmrc`, H), true)
  assert.equal(denied(`cd ${H} && cat $(pwd)/.npmrc`, H), true)
  assert.equal(denied(`cd ${H}/sub && cat $PWD/../.npmrc`, join(H, 'sub')), true)
  assert.equal(denied(`cat $PWD/.npmrc`, H), true)
})

test('r9 find -exec runs the program it names', () => {
  assert.equal(denied(`find . -maxdepth 0 -exec ${H}/read-shebang.sh \\;`), true)
  assert.equal(denied(`find ${WORK} -maxdepth 0 -execdir ${H}/read-shebang.sh \\;`), true)
})

test('r9 cd inside a sourced file is tracked', () => {
  assert.equal(denied(`source ${WORK}/cd-if.sh && cat .npmrc`), true)
  assert.equal(denied(`source ${WORK}/cd-case.sh && cat .npmrc`), true)
  assert.equal(denied(`source ${WORK}/cd-while.sh && cat .npmrc`), true)
})

test('r9 cd inside a case arm is tracked', () => {
  assert.equal(denied(`case x in x) cd ${H};; esac; cat .npmrc`), true)
})

test('r9 a retargeted symlink is not served from the cache', () => {
  const link = join(tmpdir(), `tm-r9-link-${process.pid}`)
  symlinkSync(SAFE, link)
  const cmd = `cat ${link}/.npmrc`
  assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, 'before retarget')
  rmSync(link)
  symlinkSync(H, link)
  assert.equal(denied(cmd), true, 'after retarget')
})

test('r9 controls stay allowed', () => {
  for (const cmd of [
    'git status',
    `cd ${H} && ls`,
    `cat ${join(H, 'read.sh')} --help`,
    `bash -c 'echo hi'`,
    `env -C ${WORK} pwd`,
    `find . -maxdepth 0 -exec cat {} \\;`,
    `bash < /dev/null`,
  ]) {
    assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, cmd)
  }
})
