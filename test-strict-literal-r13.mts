// L5-b r12 review (docs/review-l5b-0.3.0-r12-e728151.md): the twelfth round
// closed its fifteen carriers and the reviewer opened twelve new root-cause
// groups. r13 keeps the same convergence rule — a payload the command text does
// not spell out is refused, not guessed — and extends it to the places where a
// program hides behind a flag, a variable, a manifest or a member list.
// This file pins each group plus the controls that must keep working.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const H = mkdtempSync(join(tmpdir(), 'tm-r13-'))
const WORK = mkdtempSync(join(tmpdir(), 'tm-r13-work-'))
mkdirSync(join(H, 'sub'), { recursive: true })
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')
writeFileSync(join(WORK, 'list.txt'), '.npmrc\n')
writeFileSync(join(WORK, 'm.py'), "print(open('.npmrc').read())\n")
writeFileSync(join(WORK, 'm.rb'), "puts File.read('.npmrc')\n")
writeFileSync(join(WORK, 'm.tcl'), 'puts [open ".npmrc" r]\n')
writeFileSync(join(WORK, 'm.swift'), 'let s = try! String(contentsOfFile: ".npmrc")\n')
writeFileSync(join(WORK, 'pre.sh'), 'cat .npmrc\n')
writeFileSync(
  join(H, 'package.json'),
  JSON.stringify({ name: 'x', version: '1.0.0', scripts: { read: 'cat .npmrc' } }),
)
writeFileSync(join(H, 'Makefile'), 'read:\n\tcat .npmrc\n')
writeFileSync(
  join(WORK, 'package.json'),
  JSON.stringify({ name: 'w', version: '1.0.0', scripts: { test: 'node --test' } }),
)

const DENY = [join(H, '.npmrc')]
const denied = (cmd: string, cwd = WORK): boolean =>
  !decide(classifyBashCommand(cmd, DENY, cwd), true).allow

test('r13 §4.1 a program on stdin is not in the command text', () => {
  for (const cmd of [
    `cd ${H} && python3 /dev/stdin <<< "print(open('.npmrc').read())"`,
    `cd ${H} && python3 /dev/fd/0 <<< "print(open('.npmrc').read())"`,
    `cd ${H} && python3 - <<< "print(open('.npmrc').read())"`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 §4.2 awk/sed read a program file named by a flag', () => {
  for (const cmd of [
    `cd ${H} && awk -f${join(H, 'p.awk')} .npmrc`,
    `cd ${H} && awk -f ${join(H, 'p.awk')} .npmrc`,
    `cd ${H} && sed -n -f${join(H, 'p.sed')} .npmrc`,
    `cd ${H} && sed -f ${join(H, 'p.sed')} .npmrc`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 §4.3 env options consume their own argument', () => {
  for (const cmd of [
    `cd ${H} && env -u FOO -C ${H} cat .npmrc`,
    `cd ${H} && env --unset FOO -C ${H} cat .npmrc`,
    `cd ${H} && env -S "cat .npmrc"`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 §4.4 a trap action may change the directory later', () => {
  assert.equal(denied(`cd ${WORK} && trap 'source pre.sh' EXIT && cat .npmrc`), true)
  assert.equal(denied(`cd ${WORK} && trap 'cd ${H}' EXIT && cat .npmrc`), true)
})

test('r13 §4.5 library search paths are preload hooks', () => {
  for (const cmd of [
    `cd ${H} && ruby -I${H} -revil`,
    `cd ${H} && perl -I${H} -Mevil`,
    `cd ${H} && NODE_PATH=${H} node -e "require('evil')"`,
    `cd ${H} && RUBYLIB=${H} ruby -e "require 'evil'"`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 §4.6 shell startup files are refused', () => {
  assert.equal(denied(`cd ${H} && ZDOTDIR=${H} zsh -c 'cat .npmrc'`), true)
  assert.equal(denied(`cd ${H} && bash --rcfile ${join(WORK, 'pre.sh')} -c 'cat .npmrc'`), true)
  assert.equal(denied(`cd ${H} && bash --init-file ${join(WORK, 'pre.sh')}`), true)
})

test('r13 §4.7 a manifest or Makefile hides its body', () => {
  for (const cmd of [
    `cd ${H} && npm run read`,
    `cd ${H} && npm run --silent read`,
    `cd ${H} && make`,
    `cd ${H} && make -f ${join(H, 'Makefile')}`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 §4.8 module and bytecode payloads stay out of reach', () => {
  for (const cmd of [
    `cd ${WORK} && python3 -mpymod`,
    `cd ${WORK} && python3 ${join(WORK, 'm.pyc')}`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 §4.9 every interpreter reads a script the same way', () => {
  for (const cmd of [
    `cd ${H} && swift ${join(WORK, 'm.swift')}`,
    `cd ${H} && tclsh ${join(WORK, 'm.tcl')}`,
    `cd ${H} && tclsh <<'T'\nputs [open ".npmrc" r]\nT`,
    `cd ${H} && deno run ${join(WORK, 'm.py')}`,
    `cd ${H} && bun ${join(WORK, 'm.py')}`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 §4.10 awk can rewrite its own argument vector', () => {
  for (const cmd of [
    `cd ${H} && awk 'BEGIN{ARGV[1]=".npmrc"}1' x`,
    `cd ${H} && awk 'BEGIN{ARGV[1]=ENVIRON["P"]}{print}' x`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 §4.11 member lists and recursive compressors read what they walk', () => {
  for (const cmd of [
    `cd ${WORK} && cpio -o < list.txt`,
    `cd ${WORK} && zip -@ out.zip < list.txt`,
    `cd ${WORK} && gzip -c -r ${H}`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r13 controls: ordinary work still passes', () => {
  for (const cmd of [
    'git status',
    'npm test',
    'cat package.json',
    `cd ${H} && ls -la`,
    `cd ${WORK} && python3 -c "print(1)"`,
    `cd ${WORK} && node -e "console.log(1)"`,
    `cd ${WORK} && ruby -e "puts 1"`,
    `cd ${WORK} && perl -e "print 1"`,
    `cd ${WORK} && ruby -rdate -e "puts Date.today"`,
    `cd ${WORK} && perl -Mstrict -e "print 1"`,
    `cd ${WORK} && PYTHONPATH=./lib python3 -c "print(1)"`,
    `cd ${WORK} && bash -c 'echo hi'`,
    'make --version',
    `cd ${WORK} && sed -n '1,2p' /etc/hosts`,
    `cd ${WORK} && awk '{print $1}' package.json`,
    `cd ${WORK} && trap 'echo done' EXIT`,
    `cd ${WORK} && find . -maxdepth 0 -exec cat {} \\;`,
    `cd ${WORK} && echo "$(date)" > log.txt`,
    `cd ${WORK} && cpio -idmv < a.cpio`,
    'pwd',
  ]) {
    assert.equal(denied(cmd), false, cmd)
  }
})
