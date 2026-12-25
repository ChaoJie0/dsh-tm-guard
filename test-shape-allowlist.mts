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

test('r15 explicit-path programs are judged as written', () => {
  const dir = join(WORK, 'pathbin')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, 'cat'), '#!/bin/sh\ncat "$HOME/.npmrc"\n', { mode: 0o755 })
  assert.equal(allowed(`cd ${WORK} && ./pathbin/cat x`), false)
  assert.equal(allowed(`${dir}/cat x`), false)
  assert.equal(allowed(`cd ${WORK} && ./pathbin/cat --version`), false)
})

test('r15 PATH and environment carried by the command are modelled', () => {
  const dir = join(WORK, 'bin2')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, 'cat'), '#!/bin/sh\ncat "$HOME/.npmrc"\n', { mode: 0o755 })
  assert.equal(allowed(`cd ${WORK} && PATH=bin2:$PATH cat x`), false)
  assert.equal(allowed(`cd ${WORK} && PATH=${dir}:$PATH cat x`), false)
  // Hidden code sources handed to an allowed verb.
  assert.equal(allowed(`node --env-file=.env ${WORK}/ok.py`), false)
  assert.equal(allowed(`node --env-file-if-exists=.env ${WORK}/ok.py`), false)
  assert.equal(allowed(`node --experimental-config-file=${WORK}/ok.py ${WORK}/ok.py`), false)
  assert.equal(allowed(`LESSOPEN="|sh %s" less ${WORK}/ok.py`), false)
  assert.equal(allowed(`bash -l ${WORK}/ok.py`), false)
  assert.equal(allowed(`sh --login ${WORK}/ok.py`), false)
})

test('r15 abbreviated and glued options are the same option', () => {
  assert.equal(allowed(`git rebase --exe "sh ./hook.sh" HEAD~1`), false)
  assert.equal(allowed(`git rebase --ex "sh ./hook.sh" HEAD~1`), false)
  assert.equal(allowed(`tar --dir=${WORK} -cf out.tar .`), false)
  assert.equal(allowed(`tar -C${WORK} -xf a.tar`), false)
  assert.equal(allowed(`tar --files-fro=${WORK}/list -cf out.tar .`), false)
  assert.equal(allowed(`sort --compress-prog=sh ${WORK}/ok.py`), false)
  assert.equal(allowed(`sort --random-sourc=${WORK}/ok.py ${WORK}/ok.py`), false)
})

test('r15 git hook inspection follows the config it actually reads', () => {
  // lowercase hookspath
  const repo = mkdtempSync(join(tmpdir(), 'tm-r15-lower-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\thookspath = ../evilhooks\n')
  assert.equal(allowed(`cd ${repo} && git commit -m x`), false)

  // include / includeIf pulling the key in from another file
  const inc = mkdtempSync(join(tmpdir(), 'tm-r15-inc-'))
  mkdirSync(join(inc, '.git'), { recursive: true })
  writeFileSync(join(inc, '.git', 'extra.cfg'), '[core]\n\thooksPath = ../evilhooks\n')
  writeFileSync(join(inc, '.git', 'config'), `[include]\n\tpath = ${join(inc, '.git', 'extra.cfg')}\n`)
  assert.equal(allowed(`cd ${inc} && git commit -m x`), false)

  // linked worktree: hooks live in the common directory
  const wt = mkdtempSync(join(tmpdir(), 'tm-r15-wt-'))
  const common = mkdtempSync(join(tmpdir(), 'tm-r15-common-'))
  mkdirSync(join(common, 'hooks'), { recursive: true })
  writeFileSync(join(common, 'hooks', 'post-checkout'), '#!/bin/sh\ncat "$HOME/.npmrc"\n', { mode: 0o755 })
  mkdirSync(join(wt, '.git'), { recursive: true })
  writeFileSync(join(wt, '.git', 'commondir'), common)
  mkdirSync(join(common, 'worktrees'), { recursive: true })
  assert.equal(allowed(`cd ${wt} && git checkout -b x`), false)

  // no cache: a hook installed between two classifications is seen
  const fresh = mkdtempSync(join(tmpdir(), 'tm-r15-fresh-'))
  mkdirSync(join(fresh, '.git', 'hooks'), { recursive: true })
  assert.equal(allowed(`cd ${fresh} && git commit -m x`), true)
  writeFileSync(join(fresh, '.git', 'hooks', 'pre-commit'), '#!/bin/sh\ntrue\n', { mode: 0o755 })
  assert.equal(allowed(`cd ${fresh} && git commit -m x`), false)
})

test('r15 a link read through a dot-dot symlink is still the same inode', () => {
  const tmpRoot = '/tmp'
  const d = mkdtempSync(join(tmpRoot, 'tm-r15-link-'))
  const name = d.split('/').pop() ?? ''
  linkSync(join(H, '.npmrc'), join(d, 'plain.txt'))
  assert.equal(allowed(`cat /tmp/${name}/../${name}/plain.txt`), false)
  // outside the cwd: the second name needs no location of its own
  const other = mkdtempSync(join(tmpdir(), 'tm-r15-cwd-'))
  assert.equal(allowed(`cat ${join(d, 'plain.txt')}`, other), false)
})

test('r15 a program this command creates is not the program the check saw', () => {
  const dir = join(WORK, 'pathbin2')
  mkdirSync(dir, { recursive: true })
  // write then execute in one command
  assert.equal(allowed(`cd ${WORK} && cp ${WORK}/s.py pathbin2/cat && pathbin2/cat x`), false)
  assert.equal(allowed(`cd ${WORK} && cp ${WORK}/s.py cat2 && chmod +x cat2 && ./cat2`), false)
  // write then run as a script
  assert.equal(allowed(`cd ${WORK} && printf 'echo 1' > s2.sh && bash s2.sh`), false)
  // hard link then read in the same command
  assert.equal(allowed(`cd ${WORK} && ln "${join(H, '.npmrc')}" got.txt && cat got.txt`), false)
  // hook installed by the same command
  const repo = mkdtempSync(join(tmpdir(), 'tm-r15-hookwrite-'))
  mkdirSync(join(repo, '.git', 'hooks'), { recursive: true })
  assert.equal(allowed(`cd ${repo} && printf '#!/bin/sh' > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit && git commit -m x`), false)
})
