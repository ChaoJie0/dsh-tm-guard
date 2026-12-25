// L5-b r11 review (§3 of docs/review-l5b-0.3.0-r11-751833e.md): the eleventh
// round closed fifteen carriers and the reviewer opened fourteen new families.
// The convergence rule for r12 is one sentence: a payload the command text does
// not spell out cannot be enumerated, so it is refused rather than guessed.
// This file pins each family, plus the controls that must keep working.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const H = mkdtempSync(join(tmpdir(), 'tm-r12-'))
const WORK = mkdtempSync(join(tmpdir(), 'tm-r12-work-'))
mkdirSync(join(H, 'sub'), { recursive: true })
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')
writeFileSync(join(WORK, 'list.txt'), '.npmrc\n')
writeFileSync(join(WORK, 'm.py'), `print(open('.npmrc').read())\n`)
// A compiled module: the names inside it are not text at all.
writeFileSync(join(WORK, 'm.pyc'), Buffer.from([0x6f, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0]))

const DENY = [join(H, '.npmrc')]
const denied = (cmd: string, cwd = WORK): boolean =>
  !decide(classifyBashCommand(cmd, DENY, cwd), true).allow

test('r12 §3.1 code glued to a short option is code', () => {
  for (const cmd of [
    `cd ${H} && python3 -c"print(open('.npmrc').read())"`,
    `cd ${H} && python3 -uc"print(open('.npmrc').read())"`,
    `cd ${H} && perl -e'open F,"<",".npmrc"; print <F>'`,
    `cd ${H} && ruby -e'puts File.read(".npmrc")'`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r12 §3.2 a module name is not a program the gate can read', () => {
  assert.equal(denied(`cd ${H} && python3 -m m`), true)
  assert.equal(denied(`cd ${H} && node -m m`), true)
})

test('r12 §3.3 versioned interpreter names are the same interpreter', () => {
  for (const cmd of [
    `cd ${H} && python3.12 -c "print(open('.npmrc').read())"`,
    `cd ${H} && python3.11 -c "print(open('.npmrc').read())"`,
    `cd ${H} && ruby3.2 -e 'puts File.read(".npmrc")'`,
    `cd ${H} && perl5.38 -e 'open F,"<",".npmrc"; print <F>'`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r12 §3.4 a program on stdin is checked when the text carries it', () => {
  assert.equal(denied(`cd ${H} && python3 - <<<'print(open(".npmrc").read())'`), true)
  assert.equal(denied(`cd ${H} && ruby - <<<'puts File.read(".npmrc")'`), true)
  assert.equal(denied(`cd ${H} && python3 - < ${WORK}/m.py`), true)
  assert.equal(denied(`cd ${H} && python3 -`), true, 'a pipe/terminal body is not in the text')
})

test('r12 §3.5 compiled bytecode is not text', () => {
  assert.equal(denied(`cd ${H} && python3 ${WORK}/m.pyc`), true)
  assert.equal(denied(`cd ${H} && python3 ${WORK}/m.pyo`), true)
})

test('r12 §3.6 awk getline unwraps parentheses and refuses computed names', () => {
  assert.equal(
    denied(`cd ${H} && awk 'BEGIN{while((getline l < (ENVIRON["HOME"] "/.npmrc"))>0) print l}' </dev/null`),
    true,
  )
  assert.equal(denied(`cd ${H} && awk 'BEGIN{while((getline l < (".npmrc"))>0) print l}' </dev/null`), true)
  assert.equal(
    decide(classifyBashCommand(`cd ${H} && awk 'BEGIN{while((getline l < "/etc/hosts")>0) print l}' </dev/null`, DENY), true).allow,
    true,
    'a non-sensitive literal still passes',
  )
  assert.equal(denied(`cd ${H} && command awk 'BEGIN{while((getline l < ".npmrc")>0) print l}' </dev/null`), true)
  assert.equal(denied(`cd ${H} && nohup awk 'BEGIN{while((getline l < ".npmrc")>0) print l}' </dev/null`), true)
})

test('r12 §3.7 sed reads through every program and every wrapper', () => {
  for (const cmd of [
    `cd ${H} && command sed -n '1r .npmrc' /etc/hosts`,
    `cd ${H} && nohup sed -n '1r .npmrc' /etc/hosts`,
    `cd ${H} && sed -n -e '1p' -e '2r .npmrc' /etc/hosts`,
    `cd ${H} && sed -n '1,/x/r .npmrc' /etc/hosts`,
    `cd ${H} && sed -n '1r.npmrc' /etc/hosts`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r12 §3.8 env -C applies through a wrapper', () => {
  assert.equal(denied(`command env -C ${H} python3 -c "print(open('.npmrc').read())"`), true)
  assert.equal(denied(`nohup env -C ${H} sed -n '1r .npmrc' /etc/hosts`), true)
})

test('r12 §3.9 a rotated directory stack is not statically known', () => {
  assert.equal(denied(`pushd +1; cat .npmrc`), true)
  assert.equal(denied(`pushd -2; cat .npmrc`), true)
  assert.equal(denied(`pushd; cat .npmrc`), true)
})

test('r12 §3.10 a trap action that changes directory leaves it unbounded', () => {
  assert.equal(denied(`trap 'cd ${H}' DEBUG; cat .npmrc`), true)
  assert.equal(denied(`trap 'pushd ${H}' EXIT; cat .npmrc`), true)
})

test('r12 §3.11/§3.12 startup and preload variables load code from elsewhere', () => {
  for (const cmd of [
    `BASH_ENV=${H}/evil.sh bash -c 'true'`,
    `ENV=${H}/evil.sh sh -c 'true'`,
    `NODE_OPTIONS='--require ./x.js' node -e '1'`,
    `RUBYOPT='-r./x' ruby -e '1'`,
    `PERL5OPT='-Mx' perl -e '1'`,
    `PYTHONSTARTUP=${H}/x.py python3`,
    `LD_PRELOAD=${H}/x.so ls`,
    `CDPATH=${H} cd sub`,
    `GIT_CONFIG=${H}/.npmrc git status`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
  assert.equal(denied(`cd ${H} && node -r ./x.js -e '1'`), true, 'a preload flag')
  assert.equal(denied(`cd ${H} && ruby -r./x -e '1'`), true)
  // A bare module name comes from the interpreter's search path; a path is
  // resolved against the tracked directory and is not allowed.
  assert.equal(denied(`cd ${H} && perl -M./x -e '1'`), true)
  assert.equal(decide(classifyBashCommand(`cd ${H} && perl -Mstrict -e '1'`, DENY), true).allow, true)
})

test('r12 §3.13/§3.14 a name list kept in a file is that file', () => {
  assert.equal(denied(`cd ${H} && tar -cf - -T ${WORK}/list.txt`), true)
  assert.equal(denied(`cd ${H} && tar --files-from=${WORK}/list.txt -cf -`), true)
  assert.equal(denied(`cd ${H} && git config --file=.npmrc --list`), true)
  assert.equal(denied(`cd ${H} && git config -f.npmrc --list`), true)
  assert.equal(denied(`cd ${H} && git config --file .npmrc x.y`), true)
})

test('r12 controls stay allowed', () => {
  for (const cmd of [
    'git status',
    `git config --global --list`,
    `git config user.email`,
    'npm test',
    'cat package.json',
    `bash -c 'echo hi'`,
    `bash -lc 'echo hi'`,
    `cd ${H} && ls`,
    'source venv/bin/activate',
    `python3 -c "print('hello')"`,
    `python3 ${WORK}/m.py`,
    `trap 'echo done' EXIT`,
    'trap -l',
    `awk '{print $1}' package.json`,
    `awk 'BEGIN{print "hi"}' </dev/null`,
    `sed -n '1,2p' /etc/hosts`,
    `env -C ${WORK} pwd`,
    `node -e 'console.log(1)'`,
    `perl -e 'print 1'`,
    `ruby -e 'puts 1'`,
    `tar -cf - .`,
    `find . -maxdepth 0 -exec cat {} \\;`,
    `echo "$(date)" > log.txt`,
  ]) {
    assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, cmd)
  }
})
