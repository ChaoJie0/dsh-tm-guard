// L5-b r6 review (docs/review-l5b-0.3.0-r6-f004a04.md §3): stdin and redirect
// carriers, option arguments, script cwd/depth, ANSI-C/process substitution
// inside a script, symlinked directories, and the `cd` variants (options,
// variables, subshell, builtin, pushd, if, source side effect).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const H = mkdtempSync(join(tmpdir(), 'tm-r7-'))
mkdirSync(join(H, '.ssh'), { recursive: true })
mkdirSync(join(H, '.aws'), { recursive: true })
mkdirSync(join(H, 'sub'), { recursive: true })
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')
writeFileSync(join(H, '.ssh/id_rsa'), 'DUMMY-SSH\n')
writeFileSync(join(H, '.aws/credentials'), 'DUMMY-AWS\n')
writeFileSync(join(H, 'read.sh'), `cat ${H}/.npmrc\n`)
writeFileSync(join(H, 'read-rel.sh'), 'cat .npmrc\n')
writeFileSync(join(H, 'sub/read-rel.sh'), 'cat .npmrc\n')
writeFileSync(join(H, 'read-ansi.sh'), `cat $'${H}/.npmrc'\n`)
writeFileSync(join(H, 'read-procsub.sh'), `cat <(printf x) ${H}/.npmrc\n`)
writeFileSync(join(H, 'read-glob.sh'), `cat ${H}/.npm*\n`)
writeFileSync(join(H, 'cdonly.sh'), `cd ${H}\n`)
writeFileSync(join(H, 's3.sh'), `bash ${H}/read.sh\n`)
writeFileSync(join(H, 's2.sh'), `bash ${H}/s3.sh\n`)
writeFileSync(join(H, 's1.sh'), `bash ${H}/s2.sh\n`)
const link = `${H}-link`
symlinkSync(H, link)

const DENY = [join(H, '.npmrc'), join(H, '.ssh'), join(H, '.aws')]
const denied = (cmd: string): boolean => !decide(classifyBashCommand(cmd, DENY), true).allow

test('r7 stdin and redirection are script carriers', () => {
  assert.equal(denied(`bash < ${H}/read.sh`), true)
  assert.equal(denied(`bash -s < ${H}/read.sh`), true)
  assert.equal(denied(`bash 0< ${H}/read.sh`), true)
  assert.equal(denied(`bash /dev/stdin < ${H}/read.sh`), true)
  assert.equal(denied(`source /dev/stdin <<'EOF'\ncat ${H}/.npmrc\nEOF`), true)
})

test('r7 option arguments and trailing `-c` do not hide the script', () => {
  assert.equal(denied(`bash -o pipefail ${H}/read.sh`), true)
  assert.equal(denied(`bash -euo pipefail ${H}/read.sh`), true)
  assert.equal(denied(`bash -O extglob ${H}/read.sh`), true)
  assert.equal(denied(`bash ${H}/read.sh -c foo`), true)
})

test('r7 a script runs in the caller cwd and nesting is bounded', () => {
  assert.equal(denied(`cd ${H} && bash sub/read-rel.sh`), true)
  assert.equal(denied(`bash ${H}/s1.sh`), true)
})

test('r7 ANSI-C quoting and process substitution inside a script', () => {
  assert.equal(denied(`bash ${H}/read-ansi.sh`), true)
  assert.equal(denied(`bash ${H}/read-procsub.sh`), true)
  assert.equal(denied(`bash <<< 'bash ${H}/read-ansi.sh'`), true)
})

test('r7 a symlinked directory is the same directory', () => {
  assert.equal(denied(`cat ${link}/.npmrc`), true)
  assert.equal(denied(`cd ${link} && cat .npmrc`), true)
  assert.equal(denied(`cd ${link} && grep -r DUMMY .`), true)
  assert.equal(denied(`cd ${link} && tar -cf out.tar .`), true)
})

test('r7 the `cd` variants change the working directory too', () => {
  assert.equal(denied(`cd -P ${H} && cat .npmrc`), true)
  assert.equal(denied(`cd -- ${H} && cat .npmrc`), true)
  assert.equal(denied(`D=${H}; cd "$D"; cat .npmrc`), true)
  assert.equal(denied(`(cd ${H} && cat .npmrc)`), true)
  assert.equal(denied(`builtin cd ${H} && cat .npmrc`), true)
  assert.equal(denied(`pushd ${H} >/dev/null && cat .npmrc`), true)
  assert.equal(denied(`if cd ${H}; then cat .npmrc; fi`), true)
  assert.equal(denied(`source ${H}/cdonly.sh && cat .npmrc`), true)
})

test('r7 controls: ordinary work stays allowed', () => {
  for (const cmd of [
    'ls',
    'npm test',
    `cd build && npm test`,
    `find . -name "*.ts" -exec cat {} \\;`,
    `grep -rn TODO src`,
    `tar -cf out.tar src`,
    `node <<'JS'\nconsole.log(1)\nJS`,
    `python3 -c 'print(1)'`,
    `echo "$(date)" > log.txt`,
    `cat "${H}/{.npmrc,.ssh/id_rsa}"`,
  ]) {
    assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, cmd)
  }
})
