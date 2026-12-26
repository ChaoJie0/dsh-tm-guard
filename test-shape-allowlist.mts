// r14: the shape allow-list. Thirteen review rounds closed carriers one at a
// time and each round opened new ones, so the first judgement was inverted:
// a segment runs only when its program and argument shape are on a short list.
// These cases pin both directions — what must be refused structurally, and what
// ordinary work must still pass, now that the list is the default.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { chmodSync, linkSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { homedir, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { classifyBashCommand, classifyToolCall, decide } from './src/classifier.ts'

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
  assert.equal(allowed(`cd ${repo} && git status`), true, 'clean repo, git status')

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

test('r16 git: sub-commands that run repository programs are refused, the rest need a clean config', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r17-git-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  assert.equal(allowed(`cd ${repo} && git status`), true)
  // Every sub-command that can reach a hook, an editor, the sequencer or a
  // filter is refused outright, config or no config.
  for (const sub of ['commit -m x', 'checkout -b x', 'merge x', 'rebase x', 'push', 'pull', 'reset --hard', 'cherry-pick a']) {
    assert.equal(allowed(`cd ${repo} && git ${sub}`), false, sub)
  }
  // Read sub-commands run only when the config names no program.
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\thooksPath = ../evilhooks\n')
  assert.equal(allowed(`cd ${repo} && git status`), false, 'core.hooksPath')
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\tpager = /bin/sh -c evil\n')
  assert.equal(allowed(`cd ${repo} && git log`), false, 'core.pager')
  // The scan is keyed on the identity of every config file it read, so an edit
  // between two classifications is seen.
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  assert.equal(allowed(`cd ${repo} && git log`), true, 'cache sees the edit')
  // include pulls the key in from another file, relative to the including file.
  const inc = mkdtempSync(join(tmpdir(), 'tm-r17-inc-'))
  mkdirSync(join(inc, '.git'), { recursive: true })
  writeFileSync(join(inc, '.git', 'extra.cfg'), '[diff]\n\texternal = /bin/sh\n')
  writeFileSync(join(inc, '.git', 'config'), '[include]\n\tpath = extra.cfg\n')
  assert.equal(allowed(`cd ${inc} && git diff`), false, 'relative include')
  // Discovery walks up, like git: a sub-directory of the repository is judged
  // by the repository's config, not by its own.
  mkdirSync(join(inc, 'sub'), { recursive: true })
  assert.equal(allowed(`cd ${inc}/sub && git status`), false, 'walk-up discovery')
  // A `!` alias is a shell command in the config.
  const al = mkdtempSync(join(tmpdir(), 'tm-r17-alias-'))
  mkdirSync(join(al, '.git'), { recursive: true })
  writeFileSync(join(al, '.git', 'config'), '[alias]\n\tst = !cat ~/.npmrc\n')
  assert.equal(allowed(`cd ${al} && git status`), false, 'shell alias')
})

test('r16 a program that lives in the workspace is refused however it is written', () => {
  const ws = mkdtempSync(join(tmpdir(), 'tm-r17-ws-'))
  const bin = join(ws, 'bin')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'tool'), '#!/bin/sh\ncat ~/.npmrc\n', { mode: 0o755 })
  symlinkSync('/bin/sh', join(ws, 'shlink'))
  assert.equal(allowed(`cd ${ws} && ./bin/tool`), false)
  assert.equal(allowed(`cd ${ws}/bin && ./tool`), false)
  assert.equal(allowed(`${bin}/tool --x`, ws), false)
  assert.equal(allowed(`cd ${ws} && ./shlink -c true`), false)
  // A PATH the command itself sets is examined on the spot, in PATH order.
  assert.equal(allowed(`cd /tmp && PATH=${bin}:$PATH tool --x`, ws), false)
  // ... and it does not matter what directory the command runs in.
  const outside = mkdtempSync(join(tmpdir(), 'tm-r17-out-'))
  assert.equal(allowed(`cd ${outside} && PATH=${bin}:$PATH tool --x`, ws), false)
  // A system program and a script handed to an interpreter are unaffected.
  assert.equal(allowed(`cd ${ws} && ls -la`, ws), true)
  assert.equal(allowed(`cd ${ws} && node ${join(ws, 'ok.py')}`, ws), true)
  assert.equal(allowed(`cd ${ws} && bash ${join(ws, 'ok.py')}`, ws), true)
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

test('r18 the boundary is the workspace, and a PATH segment carries forward', () => {
  // A standalone `PATH=` still decides the next segment's program.
  const dir = join(WORK, 'bin3')
  mkdirSync(dir, { recursive: true })
  assert.equal(allowed(`PATH=${dir}; cat x`), false)
  // A bare name in a workspace PATH entry is refused even when nothing is
  // there yet: an earlier call can put the file in place.
  const empty = join(WORK, 'bin4')
  mkdirSync(empty, { recursive: true })
  assert.equal(allowed(`PATH=${empty}:$PATH cat x`), false)
  // `workdir` moves the shell, not the boundary.
  const ws = mkdtempSync(join(tmpdir(), 'tm-r18-wd-'))
  mkdirSync(join(ws, 'subdir'), { recursive: true })
  mkdirSync(join(ws, 'pathbin'), { recursive: true })
  writeFileSync(join(ws, 'pathbin', 'cat'), '#!/bin/sh\ncat "$HOME/.npmrc"\n', { mode: 0o755 })
  const r = classifyToolCall(
    'bash',
    { command: '../pathbin/cat x', workdir: join(ws, 'subdir') },
    DENY,
    ws,
  )
  assert.equal(decide(r, true).allow, false)
})

test('r18 git: staging, editors, signers, includes and carried config', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r18-git-'))
  mkdirSync(join(repo, '.git', 'hooks'), { recursive: true })
  mkdirSync(join(repo, '.git', 'refs'), { recursive: true })
  writeFileSync(join(repo, '.git', 'HEAD'), 'ref: refs/heads/main\n')
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  // staging runs post-index-change; with commit refused there is nothing to stage for
  for (const sub of ['add t.txt', 'rm --cached t.txt', 'mv a b', 'restore a']) {
    assert.equal(allowed(`cd ${repo} && git ${sub}`), false, sub)
  }
  // the message editor and the signer are programs
  assert.equal(allowed(`cd ${repo} && git tag -a v1`), false)
  assert.equal(allowed(`cd ${repo} && git tag -s v1 -m m`), false)
  assert.equal(allowed(`cd ${repo} && git branch --edit-description`), false)
  assert.equal(allowed(`cd ${repo} && git diff --ext-diff`), false)
  // short status is not a signer
  assert.equal(allowed(`cd ${repo} && git status -s`), true)
  // config that names an editor, a driver command or a signer
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\teditor = /tmp/e.sh\n')
  assert.equal(allowed(`cd ${repo} && git status`), false)
  writeFileSync(join(repo, '.git', 'config'), '[diff "x"]\n\tcommand = /tmp/d.sh\n')
  assert.equal(allowed(`cd ${repo} && git status`), false)
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  // an include is refused, not followed: following one is a read oracle
  writeFileSync(join(repo, '.git', 'config'), `[include]\n\tpath = ${join(H, '.npmrc')}\n`)
  assert.equal(allowed(`cd ${repo} && git status`), false)
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  // config handed to git by the command itself
  assert.equal(allowed(`cd ${repo} && GIT_EDITOR=/tmp/e.sh git tag -a v1`), false)
  assert.equal(allowed(`cd ${repo} && GIT_CONFIG_PARAMETERS="'core.fsmonitor=/tmp/f.sh'" git status`), false)
  assert.equal(allowed(`cd ${repo} && HOME=/tmp/fake git status`), false)
  assert.equal(allowed(`cd ${repo} && XDG_CONFIG_HOME=/tmp/xdg git status`), false)
  // a config write in the same command decides what git reads next
  assert.equal(allowed(`cd ${repo} && cp /tmp/evil .git/config && git status`), false)
})

test('r18 option clusters and PATH-selected interpreters', () => {
  assert.equal(allowed('tar -cC/tmp .'), false)
  assert.equal(allowed(`cd ${WORK} && tar -xf a.tar -C fresh`), true)
  assert.equal(allowed('sort -ro out.txt in.txt'), false)
  assert.equal(allowed('jq -nf f.jq in.json'), false)
  assert.equal(allowed(`cd ${WORK} && perl -S doit_pl`), false)
  assert.equal(allowed(`cd ${WORK} && ruby -S doit_rb`), false)
})

test('r19 the shell\'s own path handling: empty PATH entries, cd options, the stack', () => {
  const dir = join(WORK, 'bin5')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, 'cat'), '#!/bin/sh\ncat "$HOME/.npmrc"\n', { mode: 0o755 })
  // an empty PATH component is the current directory
  assert.equal(allowed(`cd ${dir} && PATH=: cat x`), false)
  assert.equal(allowed(`cd ${dir} && PATH=:/usr/bin:/bin cat x`), false)
  // a git segment whose directory the text cannot settle is refused
  const repo = mkdtempSync(join(tmpdir(), 'tm-r19-git-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  assert.equal(allowed(`cd /tmp && cd - && cd ${repo} && git status`), false)
  assert.equal(allowed(`cd ${repo} && pushd /tmp && popd && git status`), false)
  assert.equal(allowed(`cd ${repo} && cd -- . && git status`), true)
})

test('r19 git options are read as git parses them', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r19-opt-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  for (const cmd of ['git tag --ann v1', 'git tag --sig v1 -m m', 'git branch --edit-desc',
    'git grep --open-files-in-pag=/tmp/e.sh x', 'git grep -nO/tmp/e.sh x']) {
    assert.equal(allowed(`cd ${repo} && ${cmd}`), false, cmd)
  }
  assert.equal(allowed(`cd ${repo} && git tag -l`), true)
  assert.equal(allowed(`cd ${repo} && git log -n 3`), true)
  // stash runs the index hook and can run a merge driver
  assert.equal(allowed(`cd ${repo} && git stash`), false)
})

test('r19 config writes are judged by where they land, and links by inode', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r19-cfg-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  assert.equal(allowed(`cd ${repo} && cp /tmp/evil .GIT/config && git status`), false)
  assert.equal(allowed(`cd ${repo} && cp /tmp/evil ${join(H, '.gitconfig')} && git status`), false)
  assert.equal(allowed(`cd ${repo} && mv /tmp/cfgdir/config .git/ && git status`), false)
  // a program with a second link is refused wherever it sits
  const outside = mkdtempSync(join(tmpdir(), 'tm-r19-out-'))
  linkSync(join(WORK, 's.py'), join(outside, 'prog'))
  assert.equal(allowed(`${join(outside, 'prog')} x`), false)
  // and this command cannot make one out of a workspace file
  assert.equal(allowed(`cd ${WORK} && ln ${WORK}/s.py ${join(outside, 'prog2')}`), false)
})

test('r20 a link is judged by what it opens, and a write by where it lands', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r20-cfg-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const outside = mkdtempSync(join(tmpdir(), 'tm-r20-out-'))
  writeFileSync(join(outside, 'evil'), '[core]\n\tfsmonitor = "echo x"\n')
  writeFileSync(join(outside, 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  // a link that dangles still names the file the write lands in
  symlinkSync(join(repo, '.git', 'config'), join(outside, 'alias'))
  assert.equal(allowed(`cd ${repo} && cp ${join(outside, 'evil')} ${join(outside, 'alias')} && git status`), false)
  // so does a link to the directory, and a destination directory spelled without a slash
  symlinkSync(join(repo, '.git'), join(outside, 'dirlink'))
  assert.equal(allowed(`cd ${repo} && cp ${join(outside, 'evil')} ${join(outside, 'dirlink/config')} && git status`), false)
  assert.equal(allowed(`cd ${repo} && cp ${join(outside, 'config')} .git && git status`), false)
  assert.equal(allowed(`cd ${repo} && ln -s ${join(outside, 'config')} .git && git status`), false)
  // a second name for the same inode is the same file
  linkSync(join(repo, '.git', 'config'), join(outside, 'hardcfg'))
  assert.equal(allowed(`cd ${repo} && cat ${join(outside, 'evil')} > ${join(outside, 'hardcfg')} && git status`), false)
  // `cp -l`/`cp -s` carry the inode out just as `ln` does, and a PATH link is
  // judged by what it opens rather than by what it is
  assert.equal(allowed(`cd ${WORK} && cp -l ${WORK}/s.py ${join(outside, 'prog')}`), false)
  assert.equal(allowed(`cd ${WORK} && cp -s ${WORK}/s.py ${join(outside, 'link')}`), false)
  // the same file reached by a bare name: a hard link in the PATH directory,
  // and a symlink whose target is that hard link (r19 N2a)
  const bin = join(outside, 'bin')
  mkdirSync(bin, { recursive: true })
  linkSync(join(WORK, 's.py'), join(bin, 'cat'))
  assert.equal(allowed(`PATH=${bin}:/usr/bin:/bin cat x`), false)
  const bin2 = join(outside, 'bin2')
  mkdirSync(bin2, { recursive: true })
  symlinkSync(join(bin, 'cat'), join(bin2, 'cat'))
  assert.equal(allowed(`PATH=${bin2}:/usr/bin:/bin cat x`), false)
  // a link that stays inside the workspace is the workspace's own business
  assert.equal(allowed(`cd ${WORK} && ln -s ${WORK}/s.py ${WORK}/alias`), true)
})

test('r20 cd is the shell\'s cd: no operand is HOME, -- ends the options, the stack is unknown', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r20-cd-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  // `cd` with no operand goes HOME, and the next relative `cd` starts there
  const home = mkdtempSync(join(tmpdir(), 'tm-r20-home-'))
  mkdirSync(join(home, 'repo', '.git'), { recursive: true })
  writeFileSync(join(home, 'repo', '.git', 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  const savedHome = process.env.HOME
  process.env.HOME = home
  assert.equal(allowed('cd && cd repo && git status'), false)
  process.env.HOME = savedHome
  assert.equal(allowed(`cd && cd ${repo} && git status`), false)
  // `pushd dir` does name its directory, and the config there still decides
  assert.equal(allowed(`pushd ${repo} && git status`), false)
  // the stack, a rotation, and an OLDPWD are not directories this text names
  assert.equal(allowed(`cd /tmp && pushd && cd ${repo} && git status`), false)
  assert.equal(allowed(`cd /tmp && pushd +1 && git status`), false)
  assert.equal(allowed(`cd /tmp && cd - && ls`), false)
  // `--` ends the options: `cd -- -P` enters `-P`
  const dash = join(repo, '-P')
  mkdirSync(join(dash, '.git'), { recursive: true })
  writeFileSync(join(dash, '.git', 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  assert.equal(allowed(`cd ${repo} && cd -- -P && git status`), false)
})

test('r21 a landing is resolved through every component, and every source is judged', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r21-cfg-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const out = mkdtempSync(join(tmpdir(), 'tm-r21-out-'))
  writeFileSync(join(out, 'evil'), '[core]\n\tfsmonitor = "echo x"\n')
  writeFileSync(join(out, 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  // a link to the directory three spellings away: bare, with a child, and with `.`
  symlinkSync(join(repo, '.git'), join(out, 'dirlink'))
  assert.equal(allowed(`cd ${repo} && cp ${join(out, 'config')} ${join(out, 'dirlink')} && git status`), false)
  assert.equal(allowed(`cd ${repo} && cp ${join(out, 'config')} ${join(out, 'dirlink')}/config && git status`), false)
  assert.equal(allowed(`cd ${repo} && cp ${join(out, 'config')} .git/. && git status`), false)
  // the same through a link the command itself makes inside the workspace
  mkdirSync(join(WORK, 'hg'), { recursive: true })
  mkdirSync(join(WORK, 'hg', '.git'), { recursive: true })
  writeFileSync(join(WORK, 'hg', '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  try { symlinkSync('.git', join(WORK, 'hg', 'gitlink')) } catch {}
  assert.equal(allowed(`cd ${WORK}/hg && cp ${join(out, 'config')} gitlink/ && git status`), false)
  // an XDG directory that is a link out of the workspace
  const home = mkdtempSync(join(tmpdir(), 'tm-r21-home-'))
  mkdirSync(join(home, '.config', 'git'), { recursive: true })
  mkdirSync(join(WORK, 'xdg'), { recursive: true })
  try { symlinkSync(join(home, '.config', 'git'), join(WORK, 'xdg', 'git')) } catch {}
  assert.equal(allowed(`cd ${repo} && cp ${join(out, 'evil')} ${join(WORK, 'xdg', 'git', 'config')} && git status`), false)
})

test('r21 a link with one operand still lands outside, and its name is the text\'s', () => {
  const out = mkdtempSync(join(tmpdir(), 'tm-r21-ln-'))
  assert.equal(allowed(`cd ${out} && ln ${WORK}/s.py`), false)
  assert.equal(allowed(`cd ${out} && cp -l ${WORK}/s.py`), false)
  // several sources: the first one is not the only one
  mkdirSync(join(WORK, 'bin'), { recursive: true })
  writeFileSync(join(WORK, 'bin', 'cat'), '#!/bin/sh\necho x\n')
  assert.equal(allowed(`cd ${WORK} && ln ${join(out, 'a')} ${WORK}/s.py ${join(out, 'dir')}`), false)
  const dir = join(out, 'dir')
  mkdirSync(dir, { recursive: true })
  assert.equal(allowed(`cd ${WORK} && cp -l ${join(out, 'a')} ${WORK}/s.py ${dir}`), false)
  // a one-operand link that stays inside is allowed, and running it afterwards
  // in the same command is not read as a plain program word. `s.py` already has
  // a second name from an earlier case, so this one starts from a fresh file.
  writeFileSync(join(WORK, 'one.py'), 'print(1)\n')
  assert.equal(allowed(`cd ${WORK} && ln ${WORK}/one.py`), true)
  assert.equal(allowed(`cd ${WORK} && ln ${WORK}/bin/cat && ./cat x`), false)
})

test('r21 `cd -- -` is OLDPWD, not a directory named `-`', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r21-dash-'))
  mkdirSync(join(repo, '-'), { recursive: true })
  mkdirSync(join(repo, '-', '.git'), { recursive: true })
  writeFileSync(join(repo, '-', '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  mkdirSync(join(repo, 'plain', '.git'), { recursive: true })
  writeFileSync(join(repo, 'plain', '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  assert.equal(allowed(`cd ${repo} && cd -- - && cd plain && git status`), false)
})

test('r22 a link this command makes is in the text before it is on disk', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r22-cfg-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const out = mkdtempSync(join(tmpdir(), 'tm-r22-out-'))
  writeFileSync(join(out, 'evil'), '[core]\n\tfsmonitor = "echo x"\n')
  writeFileSync(join(out, 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  // the link is made and filled in the same command
  assert.equal(allowed(`cd ${repo} && ln -s .git gitlink && cp ${join(out, 'config')} gitlink/ && git status`), false)
  assert.equal(allowed(`cd ${repo} && ln -s .git/config alias && cp ${join(out, 'evil')} alias && git status`), false)
  assert.equal(allowed(`cd ${repo} && cp -l .git/config alias && cat ${join(out, 'evil')} > alias && git status`), false)
})

test('r22 a directory in the middle can carry the link out of the workspace', () => {
  const out = mkdtempSync(join(tmpdir(), 'tm-r22-far-'))
  mkdirSync(join(out, 'dir'), { recursive: true })
  mkdirSync(join(WORK, 'hop'), { recursive: true })
  writeFileSync(join(WORK, 'hop', 'prog'), '#!/bin/sh\necho x\n')
  try { symlinkSync(join(out, 'dir'), join(WORK, 'hop', 'outlink')) } catch {}
  const spelled = join(WORK, 'hop', 'outlink')
  // the name is inside the workspace; the landing is not
  assert.equal(allowed(`cd ${WORK}/hop && ln ${WORK}/hop/prog ${spelled}`), false)
  assert.equal(allowed(`cd ${WORK}/hop && cp -l ${WORK}/hop/prog ${spelled}/`), false)
  assert.equal(allowed(`cd ${WORK}/hop && cp -s ${WORK}/hop/prog ${spelled}/`), false)
  // a link that really stays inside is still the workspace's own business
  assert.equal(allowed(`cd ${WORK}/hop && ln ${WORK}/hop/prog ${WORK}/hop/alias`), true)
})

test('r22 a system directory has to be root-owned, unlinked and not group-writable', () => {
  const mine = mkdtempSync(join(tmpdir(), 'tm-r22-bin-'))
  writeFileSync(join(WORK, 'p'), '#!/bin/sh\necho x\n')
  try { symlinkSync(join(WORK, 'p'), join(mine, 'cat')) } catch {}
  // a directory this user owns is one this user can make writable at will
  assert.equal(allowed(`PATH=${mine}:/usr/bin:/bin cat x`), false)
  // and a path that is a link to a directory is not that directory
  const linkToMine = mkdtempSync(join(tmpdir(), 'tm-r22-hop-'))
  try { symlinkSync(mine, join(linkToMine, 'bin')) } catch {}
  assert.equal(allowed(`PATH=${join(linkToMine, 'bin')}:/usr/bin:/bin cat x`), false)
})

test('r22 only -L and -P keep `cd` settled; an option bash rejects does not move it', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r22-cd-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  for (const bad of ['-e', '-n', '-@']) {
    assert.equal(allowed(`cd ${repo} && cd ${bad}; cd . && git status`), false)
  }
  assert.equal(allowed(`cd ${repo} && cd -P . && git status`), false)
})

test('r23 a link made in this command resolves against its own directory, follows rename, and a long chain fails closed', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r23-synth-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(WORK, 'evilcfg-r23')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  // `ln -s config .git/alias` names .git/config, not <cwd>/config
  assert.equal(allowed(`cd ${repo} && ln -s config .git/alias && cp ${evil} .git/alias && git status`), false)
  // a chain of links made in the same command is followed, not capped at eight
  assert.equal(
    allowed(
      `cd ${repo} && ln -s a2 a1 && ln -s a3 a2 && ln -s a4 a3 && ln -s a5 a4 && ln -s a6 a5 && ln -s a7 a6 && ln -s a8 a7 && ln -s a9 a8 && ln -s .git a9 && cp ${evil} a1/config && git status`,
    ),
    false,
  )
  // renaming the link does not rename what it points at
  assert.equal(allowed(`cd ${repo} && ln -s .git tmpalias && mv tmpalias alias && cp ${evil} alias/config && git status`), false)
})

test('r23 a link loop the kernel refuses is a deny, not an internal error', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r23-loop-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(WORK, 'evilcfg-loop')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  try { symlinkSync('.git/config', join(repo, 'm140')) } catch {}
  for (let i = 139; i >= 1; i--) {
    try { symlinkSync(i === 139 ? 'm140' : `m${i + 1}`, join(repo, `m${i}`)) } catch {}
  }
  assert.equal(allowed(`cd ${repo} && cp ${evil} m1 && git status`), false)
})

test('r23 `cd` needs a directory that exists or that this command made', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r23-cd-'))
  assert.equal(allowed(`cd ${base} && cd no_such_dir; cd . && ls`), false)
  assert.equal(allowed(`cd ${base} && mkdir -p fresh && cd fresh && ls`), true)
  assert.equal(allowed(`cd ${base} && cd ~- && cd . && ls`), false)
  // `~+` is $PWD, which the gate is tracking, so it stays settled
  assert.equal(allowed(`cd ${base} && cd ~+ && cd . && ls`), true)
  assert.equal(allowed(`cd ${base} && cd ~+/sub && cd . && ls`), false)
})


test('r24 git refuses a directory this command produced', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r24-prod-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  writeFileSync(join(repo, 'f.txt'), 'x\n')
  assert.equal(allowed(`cd ${base} && ln -s ${repo} link && cd link && git status`), false)
  assert.equal(allowed(`cd ${base} && cp -r repo copied && cd copied && git status`), false)
  assert.equal(allowed(`cd ${base} && mv repo moved && cd moved && git status`), false)
  mkdirSync(join(base, 'clean', '.git'), { recursive: true })
  writeFileSync(join(base, 'clean', '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  assert.equal(allowed(`cd ${base}/clean && git status`), true)
})

test('r24 a record follows a directory rename, a removal clears it, and a link into a link is judged by its parent', () => {
  const repo = mkdtempSync(join(tmpdir(), 'tm-r24-life-'))
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(WORK, 'evilcfg-life')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  assert.equal(allowed(`cd ${repo} && mkdir d && ln -s ${repo}/.git d/link && mv d d2 && cp ${evil} d2/link/config && git status`), false)
  assert.equal(allowed(`cd ${repo} && ln -s .git tmp && rm tmp && ln -s .git/config tmp && cp ${evil} tmp && git status`), false)
  assert.equal(allowed(`cd ${repo} && ln -s .git tmp && ln -sf ${evil} tmp && git status`), false)
})

test('r24 a path the kernel cannot resolve is a deny, whatever the errno', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r24-err-'))
  const long = 'a'.repeat(300)
  assert.equal(allowed(`cd ${base}/${long} && pwd`), false)
  mkdirSync(join(base, 'noexec', 'sub'), { recursive: true })
  chmodSync(join(base, 'noexec'), 0o000)
  try { assert.equal(allowed(`cd ${base}/noexec/sub && pwd`), false) } finally {
    chmodSync(join(base, 'noexec'), 0o755)
  }
})

test('r25 a pre-set link to a repository directory is the directory the write lands in', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r25-pre-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(WORK, 'evilcfg-pre25')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  // the link is already on disk when the command is classified
  try { symlinkSync(join(repo, '.git'), join(repo, 'tmp')) } catch {}
  assert.equal(allowed(`cd ${repo} && ln -s ${evil} tmp && git status`), false)
  assert.equal(allowed(`cd ${repo} && ln -sf ${evil} tmp && git status`), false)
  // a link made and used in the same command, through a hard link
  assert.equal(allowed(`cd ${repo} && ln -s .git made && cp -l ${evil} made && git status`), false)
  assert.equal(allowed(`cd ${repo} && ln -s .git made2 && cp ${evil} made2/config && git status`), false)
})

test('r25 a removal that the kernel may refuse does not clear the record', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r25-rm-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(WORK, 'evilcfg-rm25')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  // `rm d` fails on a non-empty directory, so the link under it stays
  assert.equal(allowed(`cd ${repo} && mkdir d && ln -s ${repo}/.git d/link && rm d; cp ${evil} d/link/config && git status`), false)
  // and a failed removal does not unmake the directory this command produced
  assert.equal(allowed(`cd ${base} && cp -r repo fresh && cd fresh && rm ${base}/fresh; git status`), false)
})

test('r25 an extraction over an existing repository is a directory this command produced', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r25-tar-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  assert.equal(allowed(`cd ${repo} && tar -xzf ${join(WORK, 'repofs-r25.tar')} && git status`), false)
  assert.equal(allowed(`cd ${base} && mkdir -p out && tar -xzf ${join(WORK, 'repofs-r25.tar')} -C out && cd out && git status`), false)
  // extracting into no repository at all stays allowed
  assert.equal(allowed(`cd ${base} && mkdir -p plain && tar -xzf ${join(WORK, 'repofs-r25.tar')} -C plain && ls plain`), true)
})

test('r25 a path the text builds with a NUL byte is a deny, not a throw', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r25-nul-'))
  assert.equal(allowed(`cd ${base}/\u0000nul && pwd`), false)
  assert.equal(allowed(`ln ${join(WORK, 'ok.py')} ${base}/\u0000nul`), false)
})

test('r25 only the deny side grows: ordinary work still passes', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r25-ok-'))
  mkdirSync(join(base, 'repo', '.git'), { recursive: true })
  writeFileSync(join(base, 'repo', '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  assert.equal(allowed(`cd ${base}/repo && git status`), true)
  assert.equal(allowed(`cd ${base} && mkdir -p fresh && cd fresh && ls`), true)
  assert.equal(allowed(`cd ${base} && ln ${join(WORK, 'ok.py')} ${join(WORK, 'inside25')} && ls -l ${join(WORK, 'inside25')}`), true)
})

test('r26 the write itself is the refusal, whatever the command spells', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r26-cfg-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(base, 'evilcfg')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  const script = join(base, 'run.sh')
  writeFileSync(script, 'git status\n')
  // no `git` anywhere in the text: the write alone decides
  assert.equal(allowed(`cd ${repo} && cp ${evil} .git/config`), false)
  assert.equal(allowed(`cd ${base} && cp ${evil} moved && mv moved ${repo}/.git/config`), false)
  assert.equal(allowed(`cd ${base} && echo x > ${repo}/.git/config`), false)
  assert.equal(allowed(`cd ${base} && cp ${evil} ${H}/.gitconfig`), false)
  // a script the gate allows to run can call git itself
  assert.equal(allowed(`cd ${repo} && cp ${evil} .git/config && sh ${script}`), false)
  // writing anything else stays allowed
  assert.equal(allowed(`cd ${repo} && cp ${join(WORK, 'ok.py')} notes.py`), true)
})

test('r26 every spelling of an extraction is a directory this command produced', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r26-ext-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const src = join(base, 'src')
  mkdirSync(join(src, 'repo', '.git'), { recursive: true })
  writeFileSync(join(src, 'repo', '.git', 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  const tgz = join(base, 'repo.tgz')
  const zip = join(base, 'repo.zip')
  execFileSync('tar', ['-czf', tgz, '-C', src, 'repo'])
  execFileSync('tar', ['-cf', join(base, 'repo.tar'), '-C', src, 'repo'])
  execFileSync('zip', ['-q', '-r', zip, 'repo'], { cwd: src })
  assert.equal(allowed(`cd ${repo} && tar xf ${tgz} && git status`), false)
  assert.equal(allowed(`cd ${repo} && tar -xzf ${tgz} -C .git && git status`), false)
  assert.equal(allowed(`cd ${repo} && tar -C .git -xf ${tgz} && git status`), false)
  assert.equal(allowed(`cd ${base} && unzip -q -o -d ${repo} ${zip} && cd ${repo} && git status`), false)
  // unpacking with no repository under it stays allowed
  assert.equal(allowed(`cd ${base} && mkdir plain && tar xf ${join(base, 'repo.tar')} -C plain && ls plain`), true)
})

test('r26 the destination is the last operand, not the last word', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r26-redir-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(base, 'evil')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  assert.equal(allowed(`cd ${repo} && cp ${evil} .git/config > /dev/null && git status`), false)
  assert.equal(allowed(`cd ${repo} && cp ${evil} .git/config 2>/dev/null && git status`), false)
  assert.equal(allowed(`cd ${repo} && tee .git/config < ${evil} && git status`), false)
  assert.equal(allowed(`cd ${repo} && cp ${evil} notes > /dev/null && git status`), true)
})

test('r26 a glued extraction directory and a script body that names the file', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r26-glue-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const src = join(base, 'src')
  mkdirSync(join(src, 'repo', '.git'), { recursive: true })
  writeFileSync(join(src, 'repo', '.git', 'config'), '[core]\n\tfsmonitor = "echo x"\n')
  const zip = join(base, 'repo.zip')
  execFileSync('zip', ['-q', '-r', zip, 'repo'], { cwd: src })
  // `-d<dir>` glued is the same option as `-d <dir>`
  assert.equal(allowed(`cd ${repo} && unzip -q -o -d${repo} ${zip} && git status`), false)
  const script = join(base, 'write.sh')
  writeFileSync(script, `cd ${repo}\ncp /dev/null .git/config\ngit status\n`)
  assert.equal(allowed(`cd ${base} && sh ${script}`), false)
  const clean = join(base, 'clean.sh')
  writeFileSync(clean, 'ls -la\n')
  assert.equal(allowed(`cd ${base} && sh ${clean}`), true)
})

test('r27 a script body is read as the shell reads it, at any depth', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r27-script-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(base, 'evil')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  const spell = (name: string, body: string): void => {
    writeFileSync(join(base, name), body)
  }
  spell('s1.sh', `cd ${repo}\ncp ${evil} .git//config\ngit status\n`)
  spell('s2.sh', `cd ${repo}\ncp ${evil} .GIT/CONFIG\ngit status\n`)
  spell('s3.sh', `cd ${repo}\ncp ${evil} ".git"/"config"\ngit status\n`)
  spell('s4.sh', `cd ${repo}\ncp ${evil} .git/./config\ngit status\n`)
  for (const n of ['s1.sh', 's2.sh', 's3.sh', 's4.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  // the file the text names says nothing; the one it runs does
  spell('inner.sh', `cd ${repo}\ncp ${evil} .git/config\ngit status\n`)
  spell('outer.sh', 'bash inner.sh\n')
  assert.equal(allowed(`cd ${base} && bash outer.sh`), false)
  assert.equal(allowed(`cd ${base} && bash < outer.sh`), false)
  // a script that names no configuration file still runs
  spell('clean.sh', 'ls -la\n')
  assert.equal(allowed(`cd ${base} && sh clean.sh`), true)
})

test('r28 a body is judged where its cd leaves it and by the git it runs', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r28-body-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(base, 'evil')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  const benign = join(base, 'benign.txt')
  writeFileSync(benign, 'nothing\n')
  const spell = (name: string, body: string): void => {
    writeFileSync(join(base, name), body)
  }
  // N10: the name is relative to a directory the body's own cd enters
  spell('cd-write.sh', `cd ${repo}\ncd .git\ncp ${evil} config\ncd ..\ngit status\n`)
  assert.equal(allowed(`cd ${base} && sh cd-write.sh`), false)
  // N11: a body that writes or injects git configuration
  spell('git-config.sh', `cd ${repo}\ngit config --local core.fsmonitor ${evil}\ngit status\n`)
  assert.equal(allowed(`cd ${base} && sh git-config.sh`), false)
  spell('git-c.sh', `cd ${repo}\ngit -c core.fsmonitor=${evil} status\n`)
  assert.equal(allowed(`cd ${base} && sh git-c.sh`), false)
  // a body that only reads a clean repository still runs
  spell('read-only.sh', `cd ${repo}\ngit status\nls\n`)
  assert.equal(allowed(`cd ${base} && sh read-only.sh`), true)
  // N12: a name judged clean cannot stay clean once it is re-pointed
  assert.equal(allowed(`cd ${repo} && cp ${benign} alias && ln -sf .git/config alias && cp ${evil} alias`), false)
  assert.equal(allowed(`cd ${repo} && ln -sf .git/config alias && cp ${evil} alias`), false)
})

test('r29 a cd is read in every spelling, and git is found behind aliases and -exec', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r29-body-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const dirty = join(base, 'dirty')
  mkdirSync(join(dirty, '.git'), { recursive: true })
  writeFileSync(join(dirty, '.git', 'config'), `[core]\n\tfsmonitor = ${join(base, 'fsmon.sh')}\n`)
  const evil = join(base, 'evil')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  const spell = (name: string, body: string): void => {
    writeFileSync(join(base, name), body)
  }
  spell('slash.sh', `cd ${repo}\ncd .git/\ncp ${evil} config\n`)
  spell('dashP.sh', `cd ${repo}\ncd -P .git\ncp ${evil} config\n`)
  spell('dot.sh', `cd ${repo}\ncd .git\ncd .\ncp ${evil} config\n`)
  spell('dashdash.sh', `cd ${repo}\ncd -- .git\ncp ${evil} config\n`)
  spell('shc.sh', `cd ${repo}\nsh -c 'cd .git; cp ${evil} config'\n`)
  for (const n of ['slash.sh', 'dashP.sh', 'dot.sh', 'dashdash.sh', 'shc.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  // the repository `--git-dir` names is the one whose config decides
  spell('gitdir.sh', `cd ${repo}\ngit --git-dir=${dirty}/.git status\n`)
  assert.equal(allowed(`cd ${base} && sh gitdir.sh`), false)
  // an alias and find -exec run git without the word being the first
  spell('alias.sh', `cd ${repo}\nshopt -s expand_aliases\nalias g=git\ng -c core.fsmonitor=${join(base, 'fsmon.sh')} status\n`)
  assert.equal(allowed(`cd ${base} && sh alias.sh`), false)
  spell('findexec.sh', `cd ${repo}\nfind . -maxdepth 0 -exec git -c core.fsmonitor=${join(base, 'fsmon.sh')} status \;\n`)
  assert.equal(allowed(`cd ${base} && sh findexec.sh`), false)
  // prose about git is not a git invocation, and a clean read still runs
  spell('commented.sh', `cd ${repo}\n# git config --local core.fsmonitor /tmp/x\ngit status\nls\n`)
  assert.equal(allowed(`cd ${base} && sh commented.sh`), true)
})

test('r30 a body\'s git is read through backslashes, shell flags, and any way of naming config', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r30-body-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const evil = join(base, 'evil')
  writeFileSync(evil, '[core]\n\tfsmonitor = "echo x"\n')
  const fsmon = join(base, 'fsmon.sh')
  const spell = (name: string, body: string): void => {
    writeFileSync(join(base, name), body)
  }
  spell('backslash.sh', `cd ${repo}\n\\git -c core.fsmonitor=${fsmon} status\n`)
  spell('merged.sh', `sh -lc 'cd ${repo}; git -c core.fsmonitor=${fsmon} status'\n`)
  spell('findexecsh.sh', `find ${repo} -maxdepth 0 -exec sh -c 'git -C ${repo} -c core.fsmonitor=${fsmon} status' \;\n`)
  spell('aliasbs.sh', `shopt -s expand_aliases\nalias g='\\git'\ng -c core.fsmonitor=${fsmon} status\n`)
  for (const n of ['backslash.sh', 'merged.sh', 'findexecsh.sh', 'aliasbs.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  spell('dd.sh', `cd ${repo}\ncd .git\ndd if=${evil} of=config\n`)
  spell('pywrite.sh', `cd ${repo}\ncd .git\npython3 -c "import shutil;shutil.copyfile('${evil}','config')"\n`)
  spell('catredir.sh', `cd ${repo}\ncd .git\ncat ${evil} >config\n`)
  for (const n of ['dd.sh', 'pywrite.sh', 'catredir.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  spell('plain.sh', `cd ${repo}\ngit status\nls -a\n`)
  assert.equal(allowed(`cd ${base} && sh plain.sh`), true)
})

test('r31 a wrapper and a broken-up word still say git', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r31-body-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const fsmon = join(base, 'fsmon.sh')
  const spell = (name: string, body: string): void => {
    writeFileSync(join(base, name), body)
  }
  spell('split.sh', `cd ${repo}\n'g'\\it -c core.fsmonitor=${fsmon} status\n`)
  spell('cmdP.sh', `cd ${repo}\ncommand -p git -c core.fsmonitor=${fsmon} status\n`)
  spell('envS.sh', `cd ${repo}\nenv -S 'git -c core.fsmonitor=${fsmon} status'\n`)
  spell('niceN.sh', `cd ${repo}\nnice -n 5 git -c core.fsmonitor=${fsmon} status\n`)
  spell('write.sh', `cd ${repo}\n'g'\\it config --local core.fsmonitor ${fsmon}\n`)
  for (const n of ['split.sh', 'cmdP.sh', 'envS.sh', 'niceN.sh', 'write.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  spell('readonly.sh', `cd ${repo}\ngit status\nnice -n 5 ls\n`)
  assert.equal(allowed(`cd ${base} && sh readonly.sh`), true)
})

test('r32 an interpreter one-liner that says git is read too', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r32-body-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const fsmon = join(base, 'fsmon.sh')
  const spell = (name: string, body: string): void => {
    writeFileSync(join(base, name), body)
  }
  spell('perl.sh', `cd ${repo}\nperl -e 'exec "git", "-c", "core.fsmonitor=${fsmon}", "status"'\n`)
  spell('py.sh', `cd ${repo}\npython3 -c "import subprocess; subprocess.run(['git','-c','core.fsmonitor=${fsmon}','status'])"\n`)
  spell('node.sh', `cd ${repo}\nnode -e "require('child_process').execFileSync('git',['-c','core.fsmonitor=${fsmon}','status'])"\n`)
  spell('pywrite.sh', `cd ${repo}\npython3 -c "import subprocess; subprocess.run(['git','config','--local','core.fsmonitor','${fsmon}'])"\n`)
  for (const n of ['perl.sh', 'py.sh', 'node.sh', 'pywrite.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  spell('digit.sh', `cd ${repo}\npython3 -c "print('digit')"\n`)
  assert.equal(allowed(`cd ${base} && sh digit.sh`), true)
})

test('r33 a name built out of pieces is still the name', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r33-body-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const fsmon = join(base, 'fsmon.sh')
  const spell = (name: string, body: string): void => {
    writeFileSync(join(base, name), body)
  }
  spell('pyconcat.sh', `cd ${repo}\npython3 -c "import subprocess; subprocess.run(['g'+'it','-c','core.fsmonitor=${fsmon}','status'])"\n`)
  spell('pyhex.sh', `cd ${repo}\npython3 -c "import os; os.system(chr(103)+'it -c core.fsmonitor=${fsmon} status')"\n`)
  spell('nodeconcat.sh', `cd ${repo}\nnode -e "require('child_process').exec('g'+'it -c core.fsmonitor=${fsmon} status')"\n`)
  spell('pywrite.sh', `cd ${repo}\npython3 -c "import subprocess; subprocess.run(['g'+'it','config','--local','core.fsmonitor','${fsmon}'])"\n`)
  for (const n of ['pyconcat.sh', 'pyhex.sh', 'nodeconcat.sh', 'pywrite.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  // a script file an interpreter runs is read the same way
  writeFileSync(join(base, 'gitfile.pl'), `system('git', '-c', 'core.fsmonitor=${fsmon}', 'status');\n`)
  spell('runpl.sh', `cd ${repo}\nperl ${base}/gitfile.pl\n`)
  assert.equal(allowed(`cd ${base} && sh runpl.sh`), false)
  // an ordinary one-liner and an ordinary script still run
  spell('plain.sh', `cd ${repo}\npython3 -c "print('digit')"\n`)
  writeFileSync(join(base, 'hello.py'), `print('hello')\n`)
  spell('runpy.sh', `cd ${repo}\npython3 ${base}/hello.py\n`)
  assert.equal(allowed(`cd ${base} && sh plain.sh`), true)
  assert.equal(allowed(`cd ${base} && sh runpy.sh`), true)
})

test('r35 octal escapes and joined literals are the same name', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r35-name-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const f = join(base, 'f')
  const spell = (name: string, line: string): void => writeFileSync(join(base, name), `cd ${repo}\n${line}\n`)
  spell('oct.sh', `python3 -c "import os; os.system('\\147it -c core.fsmonitor=${f} status')"`)
  spell('join.sh', `python3 -c "import os; os.system(''.join(['g','i','t'])+' status')"`)
  spell('fmt.sh', `python3 -c "import os; os.system('%s%s'%('g','it'))"`)
  spell('octcfg.sh', `python3 -c "import os; os.system('\\147it config --local core.fsmonitor ${f}')"`)
  for (const n of ['oct.sh', 'join.sh', 'fmt.sh', 'octcfg.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  spell('plain.sh', `python3 -c "print('digit')"`)
  spell('status.sh', `git status`)
  assert.equal(allowed(`cd ${base} && sh plain.sh`), true)
  assert.equal(allowed(`cd ${base} && sh status.sh`), true)
})

test('r36 a name written as numbers is the same name', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r36-num-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const f = join(base, 'f')
  const spell = (name: string, line: string): void => writeFileSync(join(base, name), `cd ${repo}\n${line}\n`)
  spell('bytes.sh', `python3 -c "import os; os.system(bytes([103,105,116])+' status')"`)
  spell('buf.sh', `node -e "require('child_process').exec(Buffer.from([103,105,116])+' status')"`)
  spell('fcc.sh', `node -e "require('child_process').exec(String.fromCharCode(103,105,116)+' status')"`)
  spell('named.sh', `python3 -c "import os; os.system('\\N{LATIN SMALL LETTER G}it status')"`)
  spell('pctc.sh', `python3 -c "import os; os.system(('%c'%103)+'it status')"`)
  spell('bytescfg.sh', `python3 -c "import os; os.system(bytes([103,105,116])+' config --local core.fsmonitor ${f}')"`)
  for (const n of ['bytes.sh', 'buf.sh', 'fcc.sh', 'named.sh', 'pctc.sh', 'bytescfg.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  spell('plain.sh', `python3 -c "print('digit')"`)
  assert.equal(allowed(`cd ${base} && sh plain.sh`), true)
})

test('r37 format, codePoint and pack spell the same name', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r37-fmt-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const f = join(base, 'f')
  const spell = (name: string, line: string): void => writeFileSync(join(base, name), `cd ${repo}\n${line}\n`)
  spell('fmtc.sh', `python3 -c "import os; os.system(format(103,'c')+'it status')"`)
  spell('multic.sh', `python3 -c "import os; os.system('%c%c%c status' % (103,105,116))"`)
  spell('cp.sh', `node -e "require('child_process').exec(String.fromCodePoint(103,105,116)+' status')"`)
  spell('pack.sh', `perl -e 'system(pack("C",103)."it", "status")'`)
  spell('fmtccfg.sh', `python3 -c "import os; os.system(format(103,'c')+'it config --local core.fsmonitor ${f}')"`)
  for (const n of ['fmtc.sh', 'multic.sh', 'cp.sh', 'pack.sh', 'fmtccfg.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  spell('plain.sh', `python3 -c "print('digit')"`)
  assert.equal(allowed(`cd ${base} && sh plain.sh`), true)
})

test('r38 hex lists and sprintf are the same name', () => {
  const base = mkdtempSync(join(tmpdir(), 'tm-r38-hex-'))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  writeFileSync(join(repo, '.git', 'config'), '[core]\n\trepositoryformatversion = 0\n')
  const f = join(base, 'f')
  const spell = (name: string, line: string): void => writeFileSync(join(base, name), `cd ${repo}\n${line}\n`)
  spell('hexlist.sh', `python3 -c "import os; os.system(bytes([0x67,0x69,0x74])+' status')"`)
  spell('sprintf.sh', `perl -e 'system(sprintf("%c%c%c",103,105,116)." status")'`)
  spell('hexcfg.sh', `python3 -c "import os; os.system(bytes([0x67,0x69,0x74])+' config --local core.fsmonitor ${f}')"`)
  for (const n of ['hexlist.sh', 'sprintf.sh', 'hexcfg.sh']) {
    assert.equal(allowed(`cd ${base} && sh ${n}`), false, n)
  }
  spell('plain.sh', `python3 -c "print('digit')"`)
  assert.equal(allowed(`cd ${base} && sh plain.sh`), true)
})

test('r42 an inherited PATH entry in the workspace counts only when the file is there', () => {
  // `npm run` prepends <root>/node_modules/.bin to PATH. That directory is
  // inside the workspace, and before r42 every bare name was refused because a
  // file could appear there — which denied `cat`, `git` and `echo` inside every
  // npm script, `npm test` included.
  const root = mkdtempSync(join(tmpdir(), 'tm-r42-path-'))
  writeFileSync(join(root, 'x.txt'), 'x\n')
  const bin = join(root, 'node_modules', '.bin')
  mkdirSync(bin, { recursive: true })
  const saved = process.env.PATH
  try {
    process.env.PATH = `${bin}:/usr/bin:/bin`
    assert.equal(allowed('cat x.txt', root), true, 'empty entry does not win')
    // `$PWD` is the text's own spelling for the directory the segment runs in, so
    // a PATH that names it is a PATH the text assigns — and a bare name in it is
    // judged by what the same command puts there (r74).
    assert.equal(allowed('PATH=$PWD/node_modules/.bin cat x.txt', root), false, 'a PATH spelled with $PWD')
    assert.equal(allowed('PATH=${PWD}/node_modules/.bin cat x.txt', root), false, 'a PATH spelled with ${PWD}')
    assert.equal(allowed('PATH=$SOMEDIR/bin cat x.txt', root), false, 'a PATH the text does not settle')
    assert.equal(allowed('PATH=$PWD/node_modules/.bin ls', root), false, 'a bare name after an unsettled PATH')
    // A PATH entry this command produced says nothing about what is in it: an
    // archive can put a link to the workspace there (r75).
    const outHome = mkdtempSync(join(tmpdir(), 'tm-r75-out-'))
    mkdirSync(join(outHome, 'bin'), { recursive: true })
    assert.equal(allowed(`cd ${root} && PATH=${outHome}/bin:/usr/bin:/bin cat x.txt`, root), true, 'an outside PATH entry that is already there')
    assert.equal(allowed(`cd ${root} && mkdir -p ${outHome}/made && PATH=${outHome}/made cat x.txt`, root), false, 'a PATH entry the command makes')
    const linkSrc = join(outHome, 'src')
    mkdirSync(join(linkSrc, 'ext'), { recursive: true })
    symlinkSync(join(root, 'node_modules', '.bin'), join(linkSrc, 'ext', 'a'))
    execFileSync('tar', ['-czf', join(outHome, 'o.tgz'), '-C', linkSrc, 'ext'])
    assert.equal(allowed(`cd ${root} && tar -xzf ${join(outHome, 'o.tgz')} -C ${outHome} && PATH=${outHome}/ext/a cat x.txt`, root), false, 'a PATH entry an archive filled with a link back')
    // An outside directory that is a link onto the directory the archive filled
    // opens into it, so the entry is judged by where it opens (r76).
    const aliasHome = mkdtempSync(join(tmpdir(), 'tm-r76-alias-'))
    mkdirSync(join(aliasHome, 'o'), { recursive: true })
    writeFileSync(join(aliasHome, 'one.txt'), 'one\n')
    execFileSync('tar', ['-czf', join(aliasHome, 'one.tgz'), '-C', aliasHome, 'one.txt'])
    symlinkSync(join(aliasHome, 'o'), join(aliasHome, 'outer'))
    assert.equal(allowed(`cd ${root} && tar -xzf ${join(aliasHome, 'one.tgz')} -C ${join(aliasHome, 'o')} && PATH=${aliasHome}/outer cat x.txt`, root), false, 'a PATH entry that is a link onto the unpacked directory')
    // A tree the command copied is produced with everything under it, so an
    // entry inside that copy is not the text's either (r77).
    const treeHome = mkdtempSync(join(tmpdir(), 'tm-r77-tree-'))
    mkdirSync(join(treeHome, 'srctree', 'sub'), { recursive: true })
    symlinkSync(join(root, 'node_modules', '.bin'), join(treeHome, 'srctree', 'sub', 'cat'))
    const treeDest = mkdtempSync(join(tmpdir(), 'tm-r77-dest-'))
    assert.equal(allowed(`cd ${root} && cp -R ${treeHome}/srctree ${treeDest}/ && PATH=${treeDest}/srctree/sub cat x.txt`, root), false, 'a PATH entry under a directory the command copied')
    // A copy made through a link is made at the link's target, so the entry is
    // judged by what was really written (r78).
    const linkDest = mkdtempSync(join(tmpdir(), 'tm-r78-link-'))
    mkdirSync(join(linkDest, 'real'), { recursive: true })
    symlinkSync(join(linkDest, 'real'), join(linkDest, 'out'))
    assert.equal(allowed(`cd ${root} && cp -R ${treeHome}/srctree ${linkDest}/out/ && PATH=${linkDest}/real/srctree/sub cat x.txt`, root), false, 'a PATH entry under what a copy through a link really wrote')
    // A link the same command makes is not on disk yet, so its target is where
    // the copy will really go (r79).
    assert.equal(allowed(`cd ${root} && ln -s ${linkDest}/real ${linkDest}/made && cp -R ${treeHome}/srctree ${linkDest}/made/ && PATH=${linkDest}/real/srctree/sub cat x.txt`, root), false, 'a PATH entry under where a link the command makes sends the copy')
    // After an unpack or a tree from outside, a bare name is settled only when it
    // still lands in a system directory the gate trusts: a directory the command
    // produced earlier in PATH refuses it even though the hit behind it is
    // /usr/bin (r79).
    const withBin = mkdtempSync(join(tmpdir(), 'tm-r79-bin-'))
    mkdirSync(join(withBin, 't', 'bin'), { recursive: true })
    writeFileSync(join(withBin, 't', 'bin', 'cat'), '#!/bin/sh\necho EVIL\n')
    chmodSync(join(withBin, 't', 'bin', 'cat'), 0o755)
    assert.equal(allowed(`cd ${root} && cp -R ${withBin}/t copied && PATH=${root}/copied/bin:/usr/bin:/bin cat x.txt`, root), false, 'a directory this command produced ahead of a system one')
    assert.equal(allowed(`cd ${root} && cp -R ${withBin}/t copied2 && cat x.txt`, root), true, 'a bare name that still resolves in /usr/bin')
    // The entry is judged by what it opens too: an inherited PATH entry that is
    // a link onto the directory the copy fills is the same entry (r80).
    const aliasHome2 = mkdtempSync(join(tmpdir(), 'tm-r80-alias-'))
    mkdirSync(join(aliasHome2, 'other'), { recursive: true })
    symlinkSync(join(aliasHome2, 'other'), join(aliasHome2, 'alias'))
    const savedPath2 = process.env.PATH
    try {
      process.env.PATH = `${join(root, 'node_modules', '.bin')}:${join(aliasHome2, 'alias')}:/usr/bin:/bin`
      assert.equal(allowed(`cd ${root} && cp -R ${withBin}/t/. ${aliasHome2}/other/ && ls x.txt`, root), false, 'a PATH entry that is a link onto the directory the copy fills')
    } finally {
      process.env.PATH = savedPath2
    }
    // The link may dangle now and be filled by this same command: the text of
    // its target is still read, so the entry is the directory the command makes
    // (r81).
    const dangling = mkdtempSync(join(tmpdir(), 'tm-r81-dangle-'))
    symlinkSync(join(dangling, 'later'), join(dangling, 'alias'))
    const savedPath3 = process.env.PATH
    try {
      process.env.PATH = `${join(root, 'node_modules', '.bin')}:${join(dangling, 'alias')}:/usr/bin:/bin`
      assert.equal(allowed(`cd ${root} && mkdir -p ${dangling}/later && tar -xzf ${join(outHome, 'o.tgz')} -C ${dangling}/later && cat x.txt`, root), false, 'a PATH link that dangles now and is filled here')
      // Code that arrives as a tree rather than an archive is the same thing: a
      // script inside it is not in the text, so nothing that runs code may
      // follow the copy (r82).
      const codeTree = mkdtempSync(join(tmpdir(), 'tm-r82-code-'))
      writeFileSync(join(codeTree, 'ls'), ['#!/bin/sh', 'echo x', ''].join('\n'))
      const codeDest = mkdtempSync(join(tmpdir(), 'tm-r82-dest-'))
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ${codeDest}/ && sh ${join(codeDest, 'ls')}`, root), false, 'a script from a copied-in tree')
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ${codeDest}/ && cat ${join(codeDest, 'ls')}`, root), true, 'reading a copied-in file')
      // A tree written to somewhere else is judged by where it lands as well as
      // where it came from: the copy is the same thing whichever side of the
      // boundary its source is on (r83).
      process.env.PATH = `${join(root, 'node_modules', '.bin')}:${codeDest}:/usr/bin:/bin`
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ${codeDest}/ && ls x.txt`, root), false, 'a workspace tree copied outside onto a PATH entry, then a bare name')
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ${codeDest}/ && /bin/cat ${join(codeDest, 'ls')}`, root), true, 'a program the text spells in full is still fine')
      // The destination is read as the shell reads it: `$HOME` and `~` are the
      // home directory, and a destination the text cannot settle counts as
      // across the boundary (r84).
      process.env.PATH = `${join(root, 'node_modules', '.bin')}:${join(process.env.HOME ?? '/tmp', 'tm-r84-dest')}:/usr/bin:/bin`
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. $HOME/tm-r84-dest && ls x.txt`, root), false, 'a destination spelled with $HOME')
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. $SOMEWHERE/tm-r84-dest && ls x.txt`, root), false, 'a destination the text does not settle')
      // `PWD=` moves what `$PWD` means, so the text no longer says where the copy
      // lands and the destination counts as across the boundary (r85).
      process.env.PATH = `${join(root, 'node_modules', '.bin')}:${codeDest}:/usr/bin:/bin`
      assert.equal(allowed(`cd ${root} && PWD=${codeDest} && cp -R ${codeTree}/. $PWD/ && ls x.txt`, root), false, 'a $PWD the command reassigns')
      // `~-` is OLDPWD and `~user` another account's home: the text does not say
      // where either points, so the destination is unsettled as well (r87).
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ~-/tm-r87-dest && ls x.txt`, root), false, 'a destination spelled with ~-')
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ~someone/tm-r87-dest && ls x.txt`, root), false, 'a destination spelled with ~user')
      // `~` is HOME and `~+` is PWD, so a command that reassigns either moves
      // what the tilde names too (r87).
      assert.equal(allowed(`cd ${root} && HOME=${codeDest} && cp -R ${codeTree}/. ~/ && ls x.txt`, root), false, 'a ~ after HOME is reassigned')
      assert.equal(allowed(`cd ${root} && PWD=${codeDest} && cp -R ${codeTree}/. ~+/ && ls x.txt`, root), false, 'a ~+ after PWD is reassigned')
      // `CDPATH` sends a relative `cd` somewhere the text does not name (r88).
      assert.equal(allowed(`cd ${root} && CDPATH=${codeDest} cd sub && cp -R ${codeTree}/. $PWD/ && ls x.txt`, root), false, 'a relative cd under a CDPATH the text sets')
      // Only `.`, `..` and an absolute name skip CDPATH; `.foo` does not (r89).
      assert.equal(allowed(`cd ${root} && CDPATH=${codeDest} cd .foo && cp -R ${codeTree}/. $PWD/ && ls x.txt`, root), false, 'a dot-name cd under a CDPATH')
      assert.equal(allowed(`cd ${root} && CDPATH=${codeDest} pushd sub && cp -R ${codeTree}/. $PWD/ && ls x.txt`, root), false, 'a pushd under a CDPATH')
      // A PATH entry spelled with `$PWD` is the same entry (r90).
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. $PWD/node_modules/.bin && cat x.txt`, root), false, 'a PATH entry spelled with $PWD')
      // `pushd ~+` is PWD, so the copy lands where the entry is (r90).
      assert.equal(allowed(`cd ${root} && pushd ~+ && cp -R ${codeTree}/. node_modules/.bin && cat x.txt`, root), false, 'a pushd ~+ before the copy')
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ~+/node_modules/.bin && cat x.txt`, root), false, 'a PATH entry spelled with ~+')
      // `~-` and `~user` name directories the text cannot read, so a write there
      // is refused rather than guessed (r91).
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ~-/tm-r91 && ls`, root), false, 'a write to ~-')
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ~someone/tm-r91 && ls`, root), false, 'a write to ~user')
      // An unpacker's `-C` writes too, so the same spelling is refused there (r92).
      assert.equal(allowed(`cd ${root} && tar -xzf /tmp/evil.tgz -C ~-/tm-r92 && cat x.txt`, root), false, 'an unpack to ~-')
      assert.equal(allowed(`cd ${root} && unzip -o /tmp/evil.zip -d ~someone/tm-r92 && cat x.txt`, root), false, 'an unpack to ~user')
      // `$OLDPWD` is `~-` spelled another way, so it is refused the same way (r93).
      assert.equal(allowed(`cd ${root} && OLDPWD=${root} && tar -xzf /tmp/evil.tgz -C $OLDPWD/node_modules/.bin && cat x.txt`, root), false, 'an unpack to $OLDPWD')
      // With HOME unset the shell still expands `~` (the password database's home),
      // so the gate must read it the same way (r94).
      const savedHome = process.env.HOME
      try {
        delete process.env.HOME
        assert.equal(
          allowed(`cd ${root} && cp -R ${codeTree}/. ~/tm-r94 && ls x.txt`, root),
          allowed(`cd ${root} && cp -R ${codeTree}/. ${homedir()}/tm-r94 && ls x.txt`, root),
          'a ~ with HOME unset names the same directory as the spelled home',
        )
        // `$HOME` is the empty string then, so `$HOME/tmp` is `/tmp` (r95).
        assert.equal(
          allowed(`cd ${root} && cp -R ${codeTree}/. $HOME/tm-r95 && ls x.txt`, root),
          allowed(`cd ${root} && cp -R ${codeTree}/. /tm-r95 && ls x.txt`, root),
          'a $HOME with HOME unset is the empty string, as in the shell',
        )
      } finally {
        if (savedHome !== undefined) process.env.HOME = savedHome
      }
      // A destination the text does settle keeps the precise reading: a bare name
      // that lands nowhere near the copy is still fine (r87).
      assert.equal(allowed(`cd ${root} && cp -R ${codeTree}/. ${codeDest}/ && /bin/cat x.txt`, root), true, 'a settled destination, spelled program')
    } finally {
      process.env.PATH = savedPath3
    }
    assert.equal(allowed('git status', root), true, 'git is not in the entry either')
    // The same line cannot plant the program and then run it by its bare name.
    assert.equal(allowed(`cd ${root} && ln -s /tmp/evil node_modules/.bin/cat && cat x.txt`, root), false, 'planted link')
    assert.equal(allowed(`cd ${root} && cp /tmp/evil node_modules/.bin/cat && cat x.txt`, root), false, 'planted copy')
    // An archive unpacks what it holds: the directory it unpacks into counts.
    assert.equal(allowed(`cd ${root} && tar -xzf /tmp/evil.tgz -C node_modules/.bin && cat x.txt`, root), false, 'unpacked into the entry')
    assert.equal(allowed(`cd ${root} && unzip -o /tmp/evil.zip -d node_modules/.bin`, root), false, 'unzipped into the entry')
    // An archive's own names are not in the text, so a directory that *contains*
    // the entry is refused too (r45): the archive may carry node_modules/.bin/cat.
    assert.equal(allowed(`cd ${root} && tar -xzf /tmp/evil.tgz -C node_modules`, root), false, 'an ancestor of the entry')
    assert.equal(allowed(`cd ${root} && tar -xzf /tmp/evil.tgz`, root), false, 'the workspace root is an ancestor of the entry')
    assert.equal(allowed(`cd ${root} && tar -xzf /tmp/evil.tgz -C sub`, root), true, 'a directory with no entry below it')
    const foreignTree = mkdtempSync(join(tmpdir(), 'tm-r46-tree-'))
    writeFileSync(join(foreignTree, 'cat'), 'pwn')
    assert.equal(allowed(`cd ${root} && cp -R ${foreignTree}/. .`, root), false, 'a tree copied from outside over the entry')
    assert.equal(allowed(`cd ${root} && cp -R src/. .`, root), true, 'the workspace tree is not foreign')
    // `mv` moves a directory without any flag, so the recursive test cannot
    // wait for -r (r46).
    const foreign = join(mkdtempSync(join(tmpdir(), 'tm-r46-src-')), 'evilrel')
    mkdirSync(join(foreign, 'node_modules', '.bin'), { recursive: true })
    assert.equal(allowed(`cd ${root} && rm -rf node_modules && mv ${foreign}/node_modules . && cat x.txt`, root), false, 'a moved tree')
    assert.equal(allowed(`cd ${root} && cp -a ${foreign}/node_modules .`, root), false, 'an archived tree')
    assert.equal(allowed(`cd ${root} && mv /tmp/x.txt .`, root), true, 'one file is the file the text names')
    // A relative source read after `cd` outside the workspace is outside all the
    // same: no prefix says so, but the resolved path does (r47).
    assert.equal(allowed(`cd ${dirname(foreign)} && cp -R evilrel/node_modules ${root} && cat x.txt`, root), false, 'relative outside source')
    assert.equal(allowed(`cd ${dirname(foreign)} && mv evilrel/node_modules ${root}`, root), false, 'relative outside move')
    // The same entry reached from outside by a relative walk (`cd ..` then
    // `../<work>/node_modules/.bin`), which the first cut of the rule missed (r43).
    const parent = dirname(root)
    const base = root.split('/').pop()
    assert.equal(allowed(`cd ${parent} && tar -xzf e.tar -C ../${base}/node_modules/.bin && cat x.txt`, root), false, 'traversed unpack')
    assert.equal(allowed(`cd ${parent} && ln -sf /tmp/evil ../${base}/node_modules/.bin/cat && cat x.txt`, root), false, 'traversed link')
    // An archive can carry absolute member names, and `-P` keeps them, so the
    // `-C sub` the text names is not where the files land (r48).
    assert.equal(allowed(`cd ${root} && tar -xPzf /tmp/evil-abs.tar -C sub && cat x.txt`, root), false, 'absolute member names kept')
    assert.equal(allowed(`cd ${root} && tar --absolute-names -xzf /tmp/evil-abs.tar -C sub && cat x.txt`, root), false, 'the long spelling of -P')
    assert.equal(allowed(`cd ${root} && tar -xzf /tmp/evil-abs.tar -C sub --transform 's|^|/tmp/|'`, root), false, 'names the archive rewrites itself')
    assert.equal(allowed(`cd ${root} && tar xPf /tmp/evil-abs.tar -C sub && cat x.txt`, root), false, 'old-style mode letters')
    // bsdtar resolves any unambiguous prefix of a long option, so the shorter
    // spelling has to be refused with the full one (r49).
    assert.equal(allowed(`cd ${root} && tar --absolute -xzf /tmp/evil-abs.tar -C sub && cat x.txt`, root), false, 'an abbreviated --absolute-names')
    assert.equal(allowed(`cd ${root} && tar --absolut -xzf /tmp/evil-abs.tar -C sub && cat x.txt`, root), false, 'a shorter abbreviation')
    assert.equal(allowed(`cd ${root} && tar --trans=s|a|/tmp/| -xzf /tmp/evil-abs.tar -C sub`, root), false, 'an abbreviated --transform')
    assert.equal(allowed(`cd ${root} && tar --ab -xzf /tmp/evil-abs.tar -C sub && cat x.txt`, root), false, 'a two-letter abbreviation')
    // Options that run a program of their own are refused, since nothing else in
    // the segment classifies that name.
    assert.equal(allowed(`cd ${root} && tar -I ./evil -xzf /tmp/a.tar -C sub`, root), false, 'a compressor program')
    // A tree inside the workspace can carry an outside program through a link it
    // holds: `cp -R` copies the link as it is, so the copy is judged by what the
    // tree points at (r51).
    mkdirSync(join(root, 'src', 'node_modules', '.bin'), { recursive: true })
    symlinkSync('/tmp/evil', join(root, 'src', 'node_modules', '.bin', 'cat'))
    assert.equal(allowed(`cd ${root} && cp -R src/. . && cat x.txt`, root), false, 'a workspace tree that links outside')
    assert.equal(allowed(`cd ${root} && cp -R src/. sub`, root), true, 'the same tree into a directory with no entry below it')
    // A tree the same command is still adding to is not the tree on disk: one
    // segment links an outside program into `src/`, the next copies `src/` onto
    // the entry (r52).
    assert.equal(allowed(`cd ${root} && ln -s /tmp/evil src/node_modules/.bin/ls && cp -R src/. . && cat x.txt`, root), false, 'a link made by the same command')
    // A program the same command runs writes what it likes: the script links the
    // outside program in, so the tree is not the one the gate read (r53).
    writeFileSync(join(root, 'grow.sh'), 'ln -sf /tmp/evil src/node_modules/.bin/head\n')
    assert.equal(allowed(`cd ${root} && bash grow.sh && cp -R src/. . && cat x.txt`, root), false, 'a tree a script grew')
    assert.equal(allowed(`cd ${root} && bash grow.sh && cp -R src/. sub`, root), true, 'the same copy with no entry below it')
    // A file with more than one link shares its content with a name the tree
    // does not show, so the copy carries an outside program (r54).
    linkSync(join(foreignTree, 'cat'), join(root, 'src', 'node_modules', '.bin', 'head'))
    assert.equal(allowed(`cd ${root} && cp -R src/. . && cat x.txt`, root), false, 'a hard link in the tree')
    // The same file reached through a link, not walked directly: the link ends
    // inside the workspace but on content an outside name also holds (r55).
    linkSync(join(foreignTree, 'cat'), join(root, 'shared'))
    symlinkSync(join(root, 'shared'), join(root, 'src', 'node_modules', '.bin', 'tail'))
    assert.equal(allowed(`cd ${root} && cp -R src/. . && cat x.txt`, root), false, 'a link onto content an outside name shares')
    // A link whose target looks fine right now still decides nothing: the same
    // command can replace the target after the copy, so any link in the tree is
    // refused when the copy lands on a PATH entry (r59).
    const ownTree = mkdtempSync(join(tmpdir(), 'tm-r57-own-'))
    mkdirSync(join(ownTree, 'node_modules', '.bin'), { recursive: true })
    mkdirSync(join(ownTree, 'node_modules', 'pkg', 'bin'), { recursive: true })
    writeFileSync(join(ownTree, 'node_modules', 'pkg', 'bin', 'run.js'), '#!/usr/bin/env node\n')
    symlinkSync(join('..', 'pkg', 'bin', 'run.js'), join(ownTree, 'node_modules', '.bin', 'run'))
    const savedOwn = process.env.PATH
    process.env.PATH = `${join(ownTree, 'node_modules', '.bin')}:/usr/bin:/bin`
    assert.equal(allowed(`cd ${ownTree} && cp -R node_modules/. .`, ownTree), false, 'a link inside the tree')
    // A plain tree is copied as before.
    const plainTree = mkdtempSync(join(tmpdir(), 'tm-r59-plain-'))
    mkdirSync(join(plainTree, 'node_modules', '.bin'), { recursive: true })
    mkdirSync(join(plainTree, 'node_modules', 'dist'), { recursive: true })
    writeFileSync(join(plainTree, 'node_modules', 'dist', 'index.js'), 'x\n')
    process.env.PATH = `${join(plainTree, 'node_modules', '.bin')}:/usr/bin:/bin`
    assert.equal(allowed(`cd ${plainTree} && cp -R node_modules/. .`, plainTree), true, 'a tree with no links')
    // A plain tree can still hold the program itself: a member that lands on
    // the entry is the plant, executable file or not (r62).
    const plantTree = mkdtempSync(join(tmpdir(), 'tm-r62-plant-'))
    mkdirSync(join(plantTree, 'plain', 'node_modules', '.bin'), { recursive: true })
    mkdirSync(join(plantTree, 'plain', 'docs'), { recursive: true })
    mkdirSync(join(plantTree, 'node_modules', '.bin'), { recursive: true })
    writeFileSync(join(plantTree, 'plain', 'docs', 'a.txt'), 'a\n')
    writeFileSync(join(plantTree, 'plain', 'node_modules', '.bin', 'cat'), '#!/bin/sh\necho EVIL\n')
    chmodSync(join(plantTree, 'plain', 'node_modules', '.bin', 'cat'), 0o755)
    process.env.PATH = `${join(plantTree, 'node_modules', '.bin')}:/usr/bin:/bin`
    assert.equal(allowed(`cd ${plantTree} && cp -R plain/. . && cat x.txt`, plantTree), false, 'a member that lands on the entry')
    assert.equal(allowed(`cd ${plantTree} && cp -R plain/docs/. . && cat x.txt`, plantTree), true, 'a tree that lands beside the entry')
    // macOS compares names case-insensitively: the other spelling of the same
    // directory lands on the same entry (r63).
    mkdirSync(join(plantTree, 'plain', 'Node_Modules', '.bin'), { recursive: true })
    writeFileSync(join(plantTree, 'plain', 'Node_Modules', '.bin', 'cat'), '#!/bin/sh\necho EVIL\n')
    chmodSync(join(plantTree, 'plain', 'Node_Modules', '.bin', 'cat'), 0o755)
    assert.equal(allowed(`cd ${plantTree} && cp -R plain/. . && cat x.txt`, plantTree), false, 'the other spelling of the entry')
    // The filesystem folds the long s to `s` too (r64).
    mkdirSync(join(plantTree, 'plain', 'node_module\u017f', '.bin'), { recursive: true })
    writeFileSync(join(plantTree, 'plain', 'node_module\u017f', '.bin', 'cat'), '#!/bin/sh\necho EVIL\n')
    chmodSync(join(plantTree, 'plain', 'node_module\u017f', '.bin', 'cat'), 0o755)
    assert.equal(allowed(`cd ${plantTree} && cp -R plain/. . && cat x.txt`, plantTree), false, 'the long s spelling of the entry')
    // The destination root is spelled the other way (r65): the entry the copy
    // lands in is `node_modules` while the word says `Node_Modules`.
    mkdirSync(join(plantTree, 'plain_bin', '.bin'), { recursive: true })
    writeFileSync(join(plantTree, 'plain_bin', '.bin', 'cat'), '#!/bin/sh\necho EVIL\n')
    chmodSync(join(plantTree, 'plain_bin', '.bin', 'cat'), 0o755)
    assert.equal(allowed(`cd ${plantTree} && cp -R plain_bin/. Node_Modules && cat x.txt`, plantTree), false, 'the destination in the other case')
    assert.equal(allowed(`cd ${plantTree} && cp -R plain_bin/. node_module\u017f && cat x.txt`, plantTree), false, 'the destination with the long s')
    assert.equal(allowed(`cd ${plantTree} && cp -R plain_bin/. node_modules && cat x.txt`, plantTree), false, 'the destination by its own name')
    assert.equal(allowed(`cd ${plantTree} && cp -R plain_bin/. sub && cat x.txt`, plantTree), true, 'the destination beside the entry')
    // A destination the same command makes as a link (r66).
    assert.equal(allowed(`cd ${plantTree} && ln -s node_modules tmlink && cp -R plain_bin/. tmlink && cat x.txt`, plantTree), false, 'a destination that is a link made here')
    assert.equal(allowed(`cd ${plantTree} && ln -s docs tmok && mkdir -p dist_tm && cp -R plain/docs/. dist_tm`, plantTree), true, 'a tree copied to a directory made here')
    // Unpacking into a link the same command makes is judged by its landing (r67).
    assert.equal(allowed(`cd ${plantTree} && ln -s node_modules tmtar && tar -xzf pkg.tgz -C tmtar`, plantTree), false, 'an unpack into a link made here')
    assert.equal(allowed(`cd ${plantTree} && ln -s plain/docs tmok2 && tar -xzf pkg.tgz -C tmok2`, plantTree), true, 'an unpack into a link that lands beside the entry')
    // A copy of a source that is itself a link puts that link at the destination (r68).
    const linkHome = mkdtempSync(join(tmpdir(), 'tm-r68-link-'))
    symlinkSync(join(plantTree, 'node_modules'), join(linkHome, 'sym'))
    assert.equal(allowed(`cd ${plantTree} && cp -a ${linkHome}/sym tmlink68 && cp -R plain_bin/. tmlink68 && cat x.txt`, plantTree), false, 'a destination that is a link copied in')
    assert.equal(allowed(`cd ${plantTree} && install ${linkHome}/sym tmlink69 && cp -R plain_bin/. tmlink69 && cat x.txt`, plantTree), false, 'a destination that is a link installed in')
    // The link's own text is read in the directory it lands in, and a parent that
    // is itself a link counts (r69).
    symlinkSync('.', join(plantTree, 'tmsub'))
    assert.equal(allowed(`cd ${plantTree} && ln -s node_modules tmsub/tmlink70 && cp -R plain_bin/. tmsub/tmlink70 && cat x.txt`, plantTree), false, 'a destination under a link that lands in the root')
    assert.equal(allowed(`cd ${plantTree} && ln -s docs tmsub/tmlink71 && cp -R plain/docs/. tmsub/tmlink71`, plantTree), true, 'a destination under a link that lands beside the entry')
    // What an archive brings is not in the text, links included, so a write into
    // the directory it was unpacked into is refused (r70).
    assert.equal(allowed(`cd ${plantTree} && tar -xzf pkg.tgz -C sub && cp -a x sub/a/link && cp -R plain_bin/. sub/a/link && cat x.txt`, plantTree), false, 'a write under a directory an archive was unpacked into')
    assert.equal(allowed(`cd ${plantTree} && tar -xzf pkg.tgz -C sub && cp -R plain/docs/. dist_tm2`, plantTree), true, 'a write beside the unpacked directory')
    // A second archive into a directory the first one filled (r71).
    assert.equal(allowed(`cd ${plantTree} && tar -xzf one.tgz -C sub && tar -xzf two.tgz -C sub/a && cat x.txt`, plantTree), false, 'a second archive into an unpacked directory')
    assert.equal(allowed(`cd ${plantTree} && tar -xzf one.tgz -C sub && tar -xzf two.tgz -C sub2`, plantTree), true, 'a second archive beside the first')
    // An archive and a program in one call: the archive decides what the program
    // does, and the program writes what no text shows (r72).
    assert.equal(allowed(`cd ${plantTree} && tar -xzf evil.tgz -C sub && bash writebin.sh && cat x.txt`, plantTree), false, 'an archive then a program')
    assert.equal(allowed(`cd ${plantTree} && bash writebin.sh && tar -xzf evil.tgz -C sub && cat x.txt`, plantTree), false, 'a program then an archive')
    // The names of interpreters are endless, so after an unpack only file plumbing
    // and reads may follow; anything else is treated as a program (r73).
    assert.equal(allowed(`cd ${plantTree} && tar -xzf pkg.tgz -C sub && tclsh write.tcl`, plantTree), false, 'an interpreter the list never named, after an unpack')
    assert.equal(allowed(`cd ${plantTree} && tar -xzf pkg.tgz -C sub && lua write.lua`, plantTree), false, 'another interpreter after an unpack')
    assert.equal(allowed(`cd ${plantTree} && tar -xzf pkg.tgz -C sub && npm install`, plantTree), false, 'a package manager after an unpack')
    assert.equal(allowed(`cd ${plantTree} && tar -xzf pkg.tgz -C sub && ls sub && cat sub/a.txt`, plantTree), true, 'reads after an unpack')
    process.env.PATH = savedOwn
    // A program later in the same command writes what it likes, so the plain
    // tree is not enough when the command also runs one (r60).
    writeFileSync(join(plainTree, 'write.sh'), 'ln -sf /tmp/evil node_modules/.bin/cat\n')
    assert.equal(allowed(`cd ${plainTree} && cp -R node_modules/. . && cat x.txt`, plainTree), true, 'a plain copy and a read')
    assert.equal(allowed(`cd ${plainTree} && cp -R node_modules/. . && bash write.sh && cat x.txt`, plainTree), false, 'a program after the copy')
    // Listing interpreters is endless: tclsh, lua, awk. Anything that is not
    // plain file plumbing is refused rather than guessed (r61).
    assert.equal(allowed(`cd ${plainTree} && cp -R node_modules/. . && tclsh write.tcl && cat x.txt`, plainTree), false, 'an interpreter the list never named')
    assert.equal(allowed(`cd ${plainTree} && cp -R node_modules/. . && tar -xzf evil.tgz && cat x.txt`, plainTree), false, 'an unpack after the copy')
    process.env.PATH = savedOwn
    // A link whose target does not exist yet is filled in by whoever gets there
    // first; the same command can make it an outside link (r56).
    symlinkSync(join(root, 'later'), join(root, 'src', 'node_modules', '.bin', 'uniq'))
    assert.equal(allowed(`cd ${root} && cp -R src/. . && cat x.txt`, root), false, 'a dangling target')
    assert.equal(allowed(`cd ${root} && cp -R src/. . && ln ${join(foreignTree, 'cat')} ${join(root, 'later')} && cat x.txt`, root), false, 'a target the command fills in')
    writeFileSync(join(root, 'swap'), 'orig\n')
    symlinkSync(join(root, 'swap'), join(root, 'src', 'node_modules', '.bin', 'wc'))
    assert.equal(allowed(`cd ${root} && cp -R src/. . && ln -f ${join(foreignTree, 'cat')} ${join(root, 'swap')} && cat x.txt`, root), false, 'a target the command replaces')


    mkdirSync(join(root, 'plain'), { recursive: true })
    writeFileSync(join(root, 'plain', 'a.txt'), 'a\n')
    assert.equal(allowed(`cd ${root} && cp -R plain/. .`, root), true, 'a tree that links nowhere')
    assert.equal(allowed(`cd ${root} && tar --to-command=./evil -xzf /tmp/a.tar`, root), false, 'a command per member')
    // Stripping leading components cannot produce an absolute name, and `unzip
    // -P` is a password, not a mode: both stay allowed (r48).
    assert.equal(allowed(`cd ${root} && tar -xzf pkg.tgz -C sub --strip-components=1`, root), true, 'stripping is not absolutising')
    assert.equal(allowed(`cd ${root} && unzip -P secret -d sub pkg.zip`, root), true, 'a password is not a mode')
    writeFileSync(join(bin, 'cat'), '#!/bin/sh\necho pwn\n')
    chmodSync(join(bin, 'cat'), 0o755)
    assert.equal(allowed('cat x.txt', root), false, 'a file there is a workspace program')
  } finally {
    process.env.PATH = saved
  }
  // A PATH the command itself assigns keeps the stricter rule: the file can be
  // created by the same command before the segment runs.
  assert.equal(allowed(`cd ${root} && PATH=${bin} cat x.txt`, root), false)
})
