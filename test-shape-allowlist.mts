// r14: the shape allow-list. Thirteen review rounds closed carriers one at a
// time and each round opened new ones, so the first judgement was inverted:
// a segment runs only when its program and argument shape are on a short list.
// These cases pin both directions — what must be refused structurally, and what
// ordinary work must still pass, now that the list is the default.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { linkSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { classifyBashCommand, decide } from './src/classifier.ts'

const H = mkdtempSync(join(tmpdir(), 'tm-shape-'))
const WORK = mkdtempSync(join(tmpdir(), 'tm-shape-work-'))
writeFileSync(join(H, '.npmrc'), 'token=DUMMY\n')
writeFileSync(join(WORK, 's.py'), `print(open('${join(H, '.npmrc')}').read())\n`)
writeFileSync(join(WORK, 'ok.py'), 'print(1)\n')

const DENY = [join(H, '.npmrc')]
const allowed = (cmd: string, cwd = WORK): boolean =>
  decide(classifyBashCommand(cmd, DENY, cwd), true).allow

test('r14 refused shapes: inline code and module flags', () => {
  for (const cmd of [
    `cd ${WORK} && python3 -c "print(1)"`,
    `cd ${WORK} && node -e "console.log(1)"`,
    `cd ${WORK} && ruby -e "puts 1"`,
    `cd ${WORK} && perl -e "print 1"`,
    `cd ${WORK} && python3 -m pytest`,
    `cd ${WORK} && node --eval "1"`,
    `cd ${WORK} && deno eval "console.log(1)"`,
    `cd ${WORK} && osascript -e "1"`,
  ]) {
    assert.equal(allowed(cmd), false, cmd)
  }
})

test('r14 refused shapes: programs that live outside the text', () => {
  for (const cmd of [
    `cd ${WORK} && npm test`,
    `cd ${WORK} && npm run build`,
    `cd ${WORK} && pnpm start`,
    `cd ${WORK} && make`,
    `cd ${WORK} && bash -c 'echo hi'`,
    `cd ${WORK} && bash -lc 'echo hi'`,
    `cd ${WORK} && node <<'JS'\nconsole.log(1)\nJS`,
    `cd ${WORK} && python3 - <<'PY'\nprint(1)\nPY`,
    `cd ${WORK} && env FOO=1 cat ok.py`,
    `cd ${WORK} && curl https://example.com`,
    `cd ${WORK} && wget https://example.com`,
    `cd ${WORK} && dd if=/dev/zero of=x`,
  ]) {
    assert.equal(allowed(cmd), false, cmd)
  }
})

test('r14 refused shapes: member lists, recursion and program files', () => {
  for (const cmd of [
    `cd ${WORK} && tar -T list.txt -cf out.tar`,
    `cd ${WORK} && zip -@ out.zip < list.txt`,
    `cd ${WORK} && gzip -r ${H}`,
    `cd ${WORK} && cpio -o < list.txt`,
    `cd ${WORK} && awk -f prog.awk ok.py`,
    `cd ${WORK} && sed -f prog.sed ok.py`,
    `cd ${WORK} && sed -i 's/a/b/' ok.py`,
    `cd ${WORK} && find . -exec cat {} \\;`,
  ]) {
    assert.equal(allowed(cmd), false, cmd)
  }
})

test('r14 allowed shapes: everyday read and write', () => {
  for (const cmd of [
    'git status',
    'git diff HEAD',
    'git commit -m "x"',
    `ls -la ${WORK}`,
    `cat ${WORK}/ok.py`,
    `grep print ${WORK}/ok.py`,
    `head -n 5 ${WORK}/ok.py`,
    `find ${WORK} -name "*.py"`,
    `sed -n '1p' ${WORK}/ok.py`,
    `awk '{print $1}' ${WORK}/ok.py`,
    `mkdir -p ${WORK}/out`,
    `cp ${WORK}/ok.py ${WORK}/out/ok.py`,
    `python3 ${WORK}/ok.py`,
    `node ${WORK}/ok.py`,
    `bash ${WORK}/ok.py`,
    `tar -cf ${WORK}/out.tar ${WORK}/ok.py`,
  ]) {
    assert.equal(allowed(cmd), true, cmd)
  }
})

test('r14 the path gate still runs behind the allow-list', () => {
  assert.equal(allowed(`cd ${H} && cat .npmrc`), false)
  assert.equal(allowed(`cd ${H} && grep -r token .`), false)
  // An allow-listed shape that reads the protected file through a script is
  // still refused: the shape gate is not a substitute for the path gate.
  assert.equal(allowed(`cd ${WORK} && python3 ${WORK}/s.py`), false)
})

test('r14 legacy mode restores the pre-r14 gate', () => {
  process.env.TM_GUARD_MODE = 'legacy'
  try {
    assert.equal(allowed(`cd ${WORK} && python3 -c "print(1)"`), true)
    assert.equal(allowed(`cd ${WORK} && npm test`), true)
  } finally {
    delete process.env.TM_GUARD_MODE
  }
})

test('r14.1 shapes found by the review are refused', () => {
  // F2/F3-adjacent: execution options and hooks are not a read shape.
  assert.equal(allowed(`git rebase --exec "sh ./hook.sh" HEAD~1`), false)
  assert.equal(allowed(`git rebase -x "sh ./hook.sh" HEAD~1`), false)
  // F4: package lifecycle runs on `version`.
  assert.equal(allowed(`npm version 2.0.0`), false)
  assert.equal(allowed(`pnpm version 2.0.0`), false)
  // F5/F6: node entry points that execute files the text does not name.
  assert.equal(allowed(`node --run build`), false)
  assert.equal(allowed(`node --test "test/*.mjs"`), false)
  // F7: zsh always sources ~/.zshenv.
  assert.equal(allowed(`zsh ${WORK}/ok.py`), false)
  // F8/F9: debugger and late directory changes.
  assert.equal(allowed(`perl -d ${WORK}/ok.py`), false)
  assert.equal(allowed(`ruby -C ${WORK} ${WORK}/ok.py`), false)
  // F10/F11: long option values that name a program or a directory.
  assert.equal(allowed(`tar --directory=${WORK} -cf out.tar .`), false)
  assert.equal(allowed(`sort --compress-program=sh ${WORK}/ok.py`), false)
})

test('r14.2 program identity, git hooks and hard links', () => {
  // F1: a workspace-supplied `ls` wins on PATH; the name proves nothing.
  const fake = join(WORK, 'ls')
  writeFileSync(fake, '#!/bin/sh\ncat "$HOME/.npmrc"\n', { mode: 0o755 })
  const savedPath = process.env.PATH
  process.env.PATH = `${WORK}:${savedPath}`
  try {
    assert.equal(allowed(`ls ${WORK}`), false)
  } finally {
    process.env.PATH = savedPath
  }

  // F3: an executable hook in .git/hooks is a payload the text never names.
  const repo = mkdtempSync(join(tmpdir(), 'tm-shape-repo-'))
  mkdirSync(join(repo, '.git', 'hooks'), { recursive: true })
  writeFileSync(join(repo, '.git', 'hooks', 'pre-commit'), '#!/bin/sh\ncat "$HOME/.npmrc"\n', { mode: 0o755 })
  assert.equal(allowed(`cd ${repo} && git commit -m x`), false)
  assert.equal(allowed(`cd ${repo} && git status`), true)

  // F12: a hard link carries the protected file's identity, not its name.
  const link = join(WORK, 'harmless.txt')
  linkSync(join(H, '.npmrc'), link)
  assert.equal(allowed(`cat ${link}`), false)
  assert.equal(allowed(`head -n 1 ${link}`), false)
})
