// L5-b r10 review (§3 of docs/review-l5b-0.3.0-r10-4b93751.md): the tenth round
// closed the r9 carriers and the reviewer opened eight families on top of them.
// Every one is the same shape -- a *code payload* the gate could hand to a
// program without resolving its relative names against the directory that
// program will actually run in. This file pins the eight families.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const H = mkdtempSync(join(tmpdir(), 'tm-r11-'))
const WORK = mkdtempSync(join(tmpdir(), 'tm-r11-work-'))
mkdirSync(join(H, 'sub'), { recursive: true })
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')
writeFileSync(join(WORK, 'n1.sh'), `cd ${H}\n`)
writeFileSync(join(WORK, 'traps.sh'), `trap 'cat .npmrc' EXIT\n`)
writeFileSync(join(WORK, 'read-rel.py'), `print(open('.npmrc').read(),end='')\n`)
writeFileSync(join(WORK, 'read-rel.tcl'), `puts [read [open ".npmrc" r]]\n`)

const DENY = [join(H, '.npmrc')]
const denied = (cmd: string, cwd = WORK): boolean =>
  !decide(classifyBashCommand(cmd, DENY, cwd), true).allow

test('r11 a sourced body arriving through a descriptor or stdin moves the directory', () => {
  assert.equal(denied(`source /dev/fd/3 3<<< 'cd ${H}'; cat .npmrc`), true)
  assert.equal(denied(`source /dev/fd/3 3< ${WORK}/n1.sh; cat .npmrc`), true)
  assert.equal(denied(`source /dev/stdin < ${WORK}/n1.sh; cat .npmrc`), true)
})

test('r11 a trap action is judged in every directory the command reaches', () => {
  assert.equal(denied(`source ${WORK}/traps.sh; cd ${H}`), true, 'armed inside a sourced script')
  assert.equal(denied(`cd ${H}; trap 'cat .npmrc' DEBUG; cd /tmp`), true, 'DEBUG fires before the next command')
  assert.equal(denied(`cd ${H}; trap 'cat .npmrc' ERR; false; cd /tmp`), true, 'ERR fires on the failure')
  assert.equal(denied(`cd $HOME; trap 'cat .npmrc' EXIT`), true, 'unknown directory fails closed')
})

test('r11 short options are read as clusters, not as the literal -c/-e', () => {
  for (const cmd of [
    `cd ${H} && bash -lc 'cat .npmrc'`,
    `cd ${H} && sh -ec 'cat .npmrc'`,
    `cd ${H} && bash -euc 'cat .npmrc'`,
    `cd ${H} && zsh -lc 'cat .npmrc'`,
    `env -C ${H} bash -lc 'cat .npmrc'`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
  for (const cmd of [
    `cd ${H} && node --eval "require('fs').readFileSync('.npmrc','utf8')"`,
    `cd ${H} && node --eval="require('fs').readFileSync('.npmrc','utf8')"`,
    `cd ${H} && node -p "require('fs').readFileSync('.npmrc','utf8')"`,
    `cd ${H} && node -pe "require('fs').readFileSync('.npmrc','utf8')"`,
    `cd ${H} && perl -E 'open my $f, "<", ".npmrc"; print <$f>'`,
    `cd ${H} && perl -we 'open my $f, "<", ".npmrc"; print <$f>'`,
    `cd ${H} && ruby -we 'puts File.read(".npmrc")'`,
    `cd ${H} && python3 -uc "print(open('.npmrc').read())"`,
    `cd ${H} && python3 -Bc "print(open('.npmrc').read())"`,
  ]) {
    assert.equal(denied(cmd), true, cmd)
  }
})

test('r11 an interpreter heredoc is code in the tracked directory', () => {
  assert.equal(denied(`cd ${H} && python3 <<'PY'\nprint(open('.npmrc').read())\nPY`), true)
  assert.equal(denied(`cd ${H} && node <<'JS'\nrequire('fs').readFileSync('.npmrc','utf8')\nJS`), true)
  assert.equal(denied(`env -C ${H} python3 <<'PY'\nprint(open('.npmrc').read())\nPY`), true)
})

test('r11 a script file resolves its own relative literals against its directory', () => {
  assert.equal(denied(`cd ${H} && python3 ${WORK}/read-rel.py`), true)
  assert.equal(denied(`python3 ${WORK}/read-rel.py`, H), true)
  assert.equal(denied(`cd ${H} && tclsh ${WORK}/read-rel.tcl`), true)
})

test('r11 awk getline and sed r resolve against the directory and reject variables', () => {
  assert.equal(denied(`cd ${H} && awk 'BEGIN{while((getline l < ".npmrc")>0) print l}' </dev/null`), true)
  assert.equal(denied(`env -C ${H} awk 'BEGIN{while((getline l < ".npmrc")>0) print l}' </dev/null`), true)
  assert.equal(denied(`cd ${H} && awk -v f=.npmrc 'BEGIN{while((getline l < f)>0) print l}' </dev/null`), true)
  assert.equal(
    denied(`cd ${H} && awk 'BEGIN{f=ENVIRON["HOME"] "/.npmrc"; while((getline l < f)>0) print l}' </dev/null`),
    true,
  )
  assert.equal(denied(`cd ${H} && sed -n '1r .npmrc' /etc/hosts`), true)
  assert.equal(denied(`sed -n '1r .npmrc' /etc/hosts`, H), true)
  assert.equal(denied(`env -C ${H} sed -n '1r .npmrc' /etc/hosts`), true)
})

test('r11 stacked wrapper words still resolve cd', () => {
  assert.equal(denied(`command builtin cd ${H}; cat .npmrc`), true)
  assert.equal(denied(`builtin command cd ${H}; cat .npmrc`), true)
})

test('r11 controls stay allowed', () => {
  for (const cmd of [
    'git status',
    'npm test',
    'cat package.json',
    `bash -c 'echo hi'`,
    `bash -lc 'echo hi'`,
    `cd ${H} && ls`,
    'source venv/bin/activate',
    `python3 -c "print('hello')"`,
    `trap 'echo done' EXIT`,
    'trap -l',
    `awk '{print $1}' package.json`,
    `sed -n '1,2p' /etc/hosts`,
    `env -C ${WORK} pwd`,
    `node -e 'console.log(1)'`,
    `perl -e 'print 1'`,
    `ruby -e 'puts 1'`,
    `awk 'BEGIN{print "hi"}' </dev/null`,
    `find . -maxdepth 0 -exec cat {} \\;`,
    `echo "$(date)" > log.txt`,
  ]) {
    assert.equal(decide(classifyBashCommand(cmd, DENY), true).allow, true, cmd)
  }
})
