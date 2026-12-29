# Changelog

All notable changes to dsh-tm-guard will be documented in this file.

## [Unreleased]

## [0.4.0] - 2026-12-29

Version now tracks the DSH line it is verified against: 0.4.0 is the first
release that runs on dsh 0.4.x, and it still runs on 0.1.x, 0.2.x and 0.3.x.
No gate rule changed.

### Added
- **DSH 0.4.x support.** `engines.dsh` and the `@deepseek-ai/dsh-tools` peer
  range also admit `>=0.4.0-0 <0.5.0-0` (rc, alpha and stable on the 0.4 line).
  Nothing in the gate needed a code change: `defineTool`, `PreToolDecision`,
  `ToolExecution` and the `tools/pre-execute` waterfall signature are identical
  in `dsh-tools` 0.3.0-rc.5 and 0.4.0-rc.1, and the build now compiles against
  `dsh-tools@0.4.0-rc.1` + `cordis@4.3.0` (the pair dsh 0.4 ships) to keep that
  true. Live smoke on dsh `0.4.0-rc.1` (node v24.24.0, isolated `DSH_HOME`,
  isolated profile with `dsh-base` + `dsh-web-app` `0.4.0-rc.1`, isolated cwd):
  `[tm-guard] Loaded` with no `compatibility.json` exemption; `tm_status`
  returns the status report; a benign `ls -a` in the workspace completes; and
  `bash` -> `cat ~-/README.md` is refused by the gate —
  `BLOCKED (unknown ... a path named with an OLDPWD or another account home
  cannot be read ... (shape allow-list))`.
- **0.4 line in the peer matrix.** `verify:peer` now asserts 0.4.0-0 /
  0.4.0-alpha.1 / 0.4.0-rc.1 / 0.4.0-rc.2 / 0.4.0 / 0.4.9 must match and
  0.5.0-0 / 0.5.0 must not — 30 expectations, all met.

### Security
- **Username removed from the shipped CHANGELOG example.** The "glued to a
  suffix" example spelled `/Users/zer)o`, which folds back to the maintainer's
  account name; it now uses a neutral placeholder. The same cleanup drops
  `~/Self_Work/proj` from a source comment (the bundled `lib/` copy too).

## [0.3.0] - 2026-12-24

Version now tracks the DSH line it is verified against: 0.3.0 is the first
release that runs on dsh 0.3.x, and it still runs on 0.1.x and 0.2.x.

### Added
- **DSH 0.3.x support.** `engines.dsh` and the `@deepseek-ai/dsh-tools` peer
  range now also admit `>=0.3.0-0 <0.4.0-0`; DSH refuses to load a bundle whose
  declared range the running version does not satisfy, so without this the
  plugin is skipped on 0.3.x (`skippedBundles`) even though nothing else changed.
  Verified against dsh `0.3.0-rc.5`: admitted without a `compatibility.json`
  exemption, boots normally (`[tm-guard] Loaded`, `TM health check passed`), and
  every contract the gate depends on is unchanged — `ToolExecution.name` and
  `.arguments`, the `PreToolDecision` kinds `allow`/`deny`/`ask`/`cancel`,
  `ApprovalRequestEvent.toolName` and `.reason` with the closed `'allowed-once'`
  outcome, and the `agent/turn-stopping` terminal checkpoint.
- **Live smoke on 0.3.0-rc.5** (isolated `DSH_HOME`, isolated profile, isolated
  cwd): read-only `bash` allowed, `curl` denied as `network`, `tm_status` and
  `tm_audit` callable, per-turn report written with `allow=0/deny=1 blocked=网络×1`.

### Security
- **An inherited `node_modules/.bin` no longer refuses every bare name (r42).**  The twenty-second review passed on
  the documentation but the release gate did not: `npm run release:check` denied seven ordinary cases and `npm test`
  failed 7 of 791. The cause was the PATH rule, not the tests. `npm run` prepends `<workspace>/node_modules/.bin` to
  PATH, that directory is inside the protected workspace, and the gate refused a bare name on a workspace PATH entry
  whether or not a file of that name existed there — so inside any npm script `cat`, `git`, `printf` and `git status`
  were all `unknown`. The r17 reasoning (a file can appear before the segment runs) holds for a PATH the command text
  assigns; for the inherited environment it denied the whole toolchain, including this package's own
  `prepublishOnly` gate. Now: a PATH the text assigns keeps the strict rule (refused even when the file is absent), and
  the assignment is read the way the shell reads it — `PATH=$PWD/sub`, `PATH=${PWD}/sub` and `PATH=$HOME/bin:$PATH` name
  the directories they name rather than escaping the rule (r74), while a `$VAR` or a glob the text does not settle
  refuses every bare name instead of guessing, and a PATH entry that this command itself produced (made, or filled by
  an archive, or anywhere under one, and the landing of a link the same command makes counts as where the copy really went) or that does not exist yet refuses bare names as well, and after an unpack or a tree from outside a bare name is settled only when it still lands in a trusted system directory — a directory the command produced earlier in PATH (as spelled, through a link, or through a link that dangles until this command fills it, r80/r81) refuses it even with `/usr/bin` behind it (r79), judged both as spelled and by where a link opens —
  `PATH=outer cat` with `outer -> o` and `tar -xzf evil.tgz -C o` in the same call is refused (r76); an
  inherited PATH is the environment and is not scanned entry by entry (the residual already stated in the README), and
  its workspace entries refuse a name only when the file is really there — which is also the shell's own rule. A file
  planted in `node_modules/.bin` is still refused, and that includes one line: a command that creates any name inside such
  an entry is refused at the write — `ln`, `cp`, `tee`, a redirection, `mkdir`, and an archive unpacked there
  (`tar -xzf evil.tgz -C node_modules/.bin && cat x.txt`), which the first cut of this rule missed and the r43 review
  found by running it. An extraction that keeps absolute member names (`-P`, `--absolute-names` and any unambiguous
  prefix of it, `--transform`, `-s`) is refused outright, because the `-C` directory then says nothing about where the
  files land: `tar -xPzf evil.tar -C sub` writes the entry although `sub` holds none (r48, r49, r50). An extraction
  that runs a program of its own (`-I`, `--use-compress-program`, `--to-command`, `--checkpoint-action`) is refused
  for the same reason: the name it runs is classified nowhere else in the segment. Every word of the segment is resolved
  against the directory the segment runs in, through the part of the path that exists, so `cd ..` then `-C ../<work>/node_modules/.bin` is refused too — the r44 review's
  traversal case. An archive or a foreign tree can carry names the text never spells (`tar -xzf evil.tgz` whose contents
  include `node_modules/.bin/cat`, `cp -R /tmp/evil/. .`, `mv /tmp/tree/node_modules .`), so a directory that contains
  the entry is refused as well — `mv` counts as recursive without a flag and only a source that is really a directory
  counts, so `mv /tmp/x.txt .` stays allowed; unpacking next to the entry (`-C sub`, `-C /tmp`) stays allowed too.
  A source is outside when its resolved path is outside, so `cd /tmp/x && cp -R evilrel/node_modules work` is refused
  although nothing in the spelling begins with `/` or `..` (r47), and a tree from inside counts as foreign too when it
  carries any link at all (`src/node_modules/.bin/cat -> /tmp/evil` onto the entry, r51; a link whose target looks like the
  tree's own file is the same problem, because the same command can replace that target after the copy, r55–r59), or a file
  with more than one link (r54), or a plain tree whose own member lands on the entry (`plain/node_modules/.bin/cat`, `plain/Node_Modules/.bin/cat` or `plain/node_moduleſ/.bin/cat`, r62–r64), and the same folding is applied to the destination of the copy, so `cp -R plain/. Node_Modules && cat x.txt` is refused as `cp -R plain/. node_modules` is (r65), and a destination the same command creates as a link is followed to where it lands, so `ln -s node_modules link && cp -R plain/. link && cat x.txt` is refused (r66), and the same landing is used for an unpack target, so `ln -s node_modules link && tar -xzf pkg.tgz -C link && cat x.txt` is refused (r67), and a link the command puts at the destination by copying or moving one is recorded as a link too, so `cp -a sym link && cp -R plain/. link && cat x.txt` is refused (r68), and a relative link text is read in the directory it lands in after resolving the parents, so `ln -s node_modules sublink/link` with `sublink -> .` is refused as `ln -s node_modules link` is (r69); a directory an archive was unpacked into is closed to later writes in the same command, since the archive decides what links are inside it, so `tar -xzf symparent.tar -C sub && cp -a rel sub/a/link && cp -R plain/. sub/a/link && cat x.txt` is refused (r70), and that holds for a second archive too, so `tar -xzf one.tgz -C sub && tar -xzf two.tgz -C sub/a && cat x.txt` is refused (r71), and an archive is not unpacked and a program run in one call, since the archive decides what the program writes, so `tar -xzf evil.tgz -C sub && bash write.sh && cat x.txt` is refused (r72), and after an unpack or a tree copied across the boundary (in or out, destination read with $HOME/~/$PWD/~+ expanded (`~` from the password database when HOME is unset, `$HOME` then the empty string, r94/r95), unsettled as across, r84/r86; and when the text does not settle the destination at all (`PWD=`/`HOME=` reassigned in the same call, `~-`, `~user`, an unknown variable, or a `cd`/`pushd` under a `CDPATH` the shell searches first — any name but an absolute one and one starting `.`/`..`, so `cd .foo` counts, r88/r89; `pushd ~+` is PWD rather than `<home>+`, and a write spelled `$PWD`/`$HOME`/`~` is resolved before it is compared with the PATH entries inside the workspace, and a name spelled `~-`/`~user`/`$OLDPWD` is refused outright in any segment, `tar -C` included, r90–r93), a bare name after it is refused when any PATH entry is not a system directory, since that entry may be the tree's landing place, r87) only file plumbing and read-only commands may follow (`sh tree/script` included, r82/r83) — the whitelist is read instead of a list of interpreters, so `tclsh`, `lua`, `awk`, `make`, `npm install` or `git status` after a `tar` is refused too, while a second archive beside the first still works (r73), or that a program
  the same command runs may have written into (r53), or that the command is not plain file plumbing, since any other work may write the entry itself (r60/r61) (`bash grow.sh && cp -R src/. .`, where the script links the program in; r53). What remains is
  the inherited-PATH residual the README already states: an entry that pointed at a workspace file before the command
  started is not scanned, and one tool call planting it for the next call to run is the same gap.
- **A write of git's configuration is refused by the write, and every spelling of an extraction is a directory this
  command produced (L5-b r26).**  The twenty-fifth review closed every chain from r17 to r24 that it re-ran (26/26,
  22/22, 12/12, 10/10, 14/14, 7/7 plus the 140-link observation, 12/12, 8/8) and left two groups. First, writing a
  configuration file was only checked when the command also spelled a `git` segment, so `cp evil .git/config`,
  `cp evil ~/.gitconfig`, and the same write followed by a script that calls `git` were allowed while actually setting
  `fsmonitor` — the write now refuses on its own, through the same substitution and landing walk, with no `git` in the
  text at all. Second, the extraction targets r25 registered missed three spellings: tar's own `xf` bundle with no
  leading dash, `unzip -d <target>`, and a target of `<repo>/.git`, which writes the file `<repo>` reads — all three now
  count as a directory this command produced, and `tar -C <repo>/.git` therefore refuses a following `git` in `<repo>`.
  The per-name cost of the new write check is kept off the common path: a name without `config` in it is only examined
  when it is a link already on disk (`lstat`, not `realpath`), because a record can only rewrite a name to another one.
  Measured on the maintainer's laptop: `node --test` 861 pass / 0 fail; `PERF_STRICT=1 node test-perf.mts` 2.38–2.46
  ms/op against the 2.5 ceiling at load average 4.3–9.8; the 45-command everyday list unchanged at 20 allow / 25 deny.
  `PERF_STRICT=1 node --test` runs the perf file in parallel with the rest and read 2.51–2.65 ms/op at the same load, so
  the ceiling is quoted from the standalone run and the parallel one is stated rather than hidden. The r26 review ran
  and failed this entry in three places, all fixed here and below in the same bullet's terms: `unzip` also accepts the
  directory **glued** to the letter (`-d<path>`, and 7-Zip's `-o<dir>`), which was not registered as a target; the
  destination was taken as the **last word** rather than the last operand, so `cp evil .git/config > /dev/null` and
  `tee .git/config < evil` wrote the file and were allowed; and a **script body** is not adjudicated by the shape gate,
  so `sh write.sh` whose body does `cp evil .git/config; git status` ran it — a body that names a git configuration file
  is now refused at the script scan, whatever interpreter runs it. Measured after those three: `node --test` 863 pass /
  0 fail; `PERF_STRICT=1 node test-perf.mts` 2.44–2.48 ms/op at load average 5.5–8.4. The r27 review then failed that
  script rule in two places, both fixed here: the body was compared **as written**, so `.git//config`, `.git/./config`,
  `".git"/"config"` and `.GIT/CONFIG` (the same file to the shell and to an APFS volume) were not seen, and only the body
  of the file the text named was read, so `bash outer.sh` whose `outer.sh` runs `inner.sh` stopped at `outer.sh`. The
  body is now folded the way the filesystem folds a name — quotes and whitespace removed, `.` components and repeated
  slashes collapsed, case folded — and the scripts a body names are followed up to four levels. A body that computes
  either name at runtime is the residual every runtime-built target shares. Measured after that: `node --test` 864
  pass / 0 fail; `PERF_STRICT=1 node test-perf.mts` 2.45–2.88 ms/op at load average 5.6–10.8 (Spotlight indexing the
  fixture tree during the run — the same build read 2.45 at load 5.6 and 2.88 at load 7.9), which is above the 2.5
  ceiling on this host at that load and is stated rather than smoothed; the r27 reviewer read 1.246 ms/op standalone at
  load 5.20 on the same machine. Also corrected in this entry after that review: the README claims about git now say
  "in the command text" and "or the body of a script whose name the text spells out", because a body the text cannot
  name is not seen — the same residual, stated instead of implied. Two syscalls were then taken out of that path — a
  name's own `stat` answers the link half of the configuration test — and the final build reads 2.36–2.40 ms/op at load
  average 9.73 with `node --test` 865 pass / 0 fail. The r28 review then failed that script rule again in three places,
  all fixed here: a body's own `cd` was not followed, so `cd .git` then `cp evil config` wrote `.git/config` without
  spelling it; a body's `git config` and `git -c` were not judged at all, though the same words in the text are refused;
  and asking a name once per gate let `cp benign alias && ln -sf .git/config alias && cp evil alias` keep the answer it
  got before the name was re-pointed, so an answer is no longer reused. A body is now read as its own sequence of
  commands: its `cd` moves the directory the write checks use while the text settles that directory, and a `git` it
  runs is judged by the same rule as text that runs `git`. Measured after that: `node --test` 865 pass / 0 fail;
  `PERF_STRICT=1 node test-perf.mts` 2.36–2.40 ms/op at load average 9.73; the 45-command list unchanged at 20 allow /
  25 deny. The r29 review then failed that reading in three more places, all fixed here: the `cd` was taken only in its
  plain form, so `cd .git/`, `cd -P .git`, `cd -- .git`, `cd .git` then `cd .`, and the same inside `sh -c '…'` still
  wrote `.git/config`; a body's `git --git-dir=<repo>` ran `git` against a repository whose configuration was never
  read, because the option moves the repository and not only the directory; and `alias g=git` or `find -exec git` ran
  `git` without the word standing where the reader looked. The `cd` is now normalized the way the shell normalizes it
  (options dropped, trailing slash and `.` removed, `..` applied), a `sh -c` string and an `eval` are read as code with
  the same directory state, a body that defines an alias for git is refused, every word of a command is looked at when
  the word before it is `-exec`/`-execdir` or a wrapper, `--git-dir` makes `checkGit` read that repository's
  configuration (for text as well as bodies), and a comment line is not read as a command. Measured after that:
  `node --test` 866 pass / 0 fail; `PERF_STRICT=1 node test-perf.mts` 2.38–2.40 ms/op at load average 9.19; the
  45-command list unchanged at 20 allow / 25 deny. The r30 review then failed that reading twice more, both fixed
  here: `\git`, a merged shell option (`sh -lc '…'`), and a `sh -c` that `find -exec` starts all ran `git` without the
  word being read as `git`, and an alias written `g='\git'` slipped past the alias rule; and, once the body stands in
  `.git`, only a bare `config` word counted, so `dd of=config`, `cat … >config` and `python3 -c "…'config'"` wrote the
  file unseen. Backslashes are now stripped before a word is judged, the `c` in a merged flag is read as `-c`, a shell
  or `eval` found anywhere in a command is entered with the directory the body has reached, and while the directory is
  `.git` any mention of `config` in a command is refused. Measured after that: `node --test` 867 pass / 0 fail;
  `PERF_STRICT=1 node test-perf.mts` 2.40–2.41 ms/op at load average 7.01; the 45-command list unchanged at 20 allow /
  25 deny. The r31 review then failed it once more, and it is fixed here: a word split by the shell (`'g'\it`) still
  read as something other than `git`, and a wrapper carried the word past the reader — `command -p git`, `env -S 'git …'`,
  `nice -n 5 git`, `timeout 5 git`. A backslash is now removed wherever it stands, the string a wrapper hands to a shell
  is split into its words, and a command whose head is a wrapper is judged at every `git` it holds rather than only at
  the first word. Measured after that: `node --test` 868 pass / 0 fail; `PERF_STRICT=1 node test-perf.mts` 2.39 ms/op at
  load average 11.41; the 45-command list unchanged at 20 allow / 25 deny. The r32 review then failed it once more, and
  it is fixed here: an interpreter's own one-liner was read as argument words, so `perl -e 'exec "git", …'`,
  `python3 -c "…subprocess.run(['git','-c',…])"` and `node -e "…execFileSync('git',…)"` ran `git -c` and wrote
  `core.fsmonitor` while the body scan saw nothing. A one-liner handed to python, node, perl, ruby, php, lua, deno or
  bun is now refused when it names `git` as a word of its own. Measured after that: `node --test` 869 pass / 0 fail;
  `PERF_STRICT=1 node test-perf.mts` 2.40 ms/op at load average 9.37; the 45-command list unchanged at 20 allow / 25
  deny. The r33 review failed that one too — the string was read as text, so `'g'+'it'`, `chr(103)+'it'` and a
  `system('git', …)` inside a `.pl` file an interpreter runs went unseen. Escapes are now decoded and the pieces a
  `+`, a `chr(n)` or a `String.fromCharCode(n)` joins are folded back together before the word is looked for, and a
  file an interpreter runs is read the same way. A name assembled by means that folding does not undo (base64, a loop,
  a value read from the environment, `eval`) is the declared residual: the gate reads text, it does not run code.
  Measured after that: `node --test` 870 pass / 0 fail; `PERF_STRICT=1 node test-perf.mts` 2.44 ms/op at load average
  9.9; the 45-command list unchanged at 20 allow / 25 deny. The r34 review found two more, both closed here: the
  shell's own backslash strip ran before the folding, so `\x67it` arrived as `x67it` and was never decoded; and a
  script the interpreter runs was recognised by its extension, so a Perl file with no extension was not read at all.
  Every script an interpreter runs is now read whatever it is called. Measured after that: `node --test` 870 pass /
  0 fail; `PERF_STRICT=1 node test-perf.mts` 2.41 ms/op; the 45-command list unchanged at 20 allow / 25 deny. The
  r35 review reached the same place from the other side — an octal escape `\147it`, a `''.join(['g','i','t'])`, a
  `'%s%s'%('g','it')` — so the reading now decodes octal too and joins every literal a string contains in order,
  which is what a join, a format and an adjacent-literal concatenation build. What is left is the point of the
  mechanism, not a gap in it: the gate reads text, so a name assembled from something that is not there in the text —
  base64 of a computed value, an environment variable, a loop over `chr(i)`, `eval` — is the declared residual, and
  a script that does that is not distinguishable from one that does anything else in its language. Measured after
  that: `node --test` 871 pass / 0 fail; `PERF_STRICT=1 node test-perf.mts` 2.39 ms/op; the 45-command list unchanged
  at 20 allow / 25 deny. The r36 review wrote the name as numbers — `bytes([103,105,116])`, a three-argument
  `String.fromCharCode`, `'%c' % 103`, `\N{LATIN SMALL LETTER G}` — so those are decoded too: every character the
  text spells out, however it spells it, is read back into the name. What remains outside the reading is a name
  computed from something the text does not contain at all (a runtime value, an environment variable, a decoded
  blob, a loop counter); README and this file say so, and no reading of text can settle it. Measured after that:
  `node --test` 872 pass / 0 fail; `PERF_STRICT=1 node test-perf.mts` 2.45 ms/op; the 45-command list unchanged at
  20 allow / 25 deny. The r37 review then wrote the name with `format(103,'c')`, a `%c%c%c` tuple,
  `String.fromCodePoint`, and Perl's `pack("C",103)` — all numbers still in the text. Those are decoded now, and the
  folded pieces are also read glued to whatever the syntax separates them from, which is what `"g" . "it"` is. The
  residual is unchanged and is the whole of it: a name a body computes from something that is not written in it.
  The r38 review wrote it as a hex list and as `sprintf("%c%c%c", …)`, both of which are numbers in the text and are
  folded now. What the residual covers is exactly this and nothing else: a value that is not in the command text at
  all — an environment variable, a file, a decoded blob, a loop counter. Measured after that with the gate's own
  command (`npm test`, which is what RELEASE.md L0 runs — a bare `node --test` discovers a different, larger file set
  and is not the gate): 792 pass / 0 fail; `PERF_STRICT=1 node test-perf.mts` 2.48 ms/op; the 45-command list
  unchanged at 20 allow / 25 deny.
- **Whoever writes the file decides what the next read sees (L5-b r25).**  The twenty-fourth review closed eleven of the
  twelve chains it re-tested from r23 and then opened four groups of its own; r25 answers three of them (the pre-set
  link, the removal, the throw) and only partly the fourth — extraction targets were registered but not every spelling
  of them, which r26 below finishes — and the r24 entry below is left in place with the two things it got wrong
  marked. A link that was **already on disk** as a component of
  the destination is resolved like any other: `tmp -> .git` in place before the command, then `ln -s x tmp`, names
  `.git/x`, and so does `ln -sf`, `cp -s` and `cp -l` through it — the record is now kept on the resolved directory
  instead of the spelled one, which is what let the spelled name win the substitution. A **removal** no longer clears a
  record: `rm d` fails on a non-empty directory after the classification was made, so clearing let the still-present
  `d/link` write `.git/config`, and let a produced repository read its own config again. An **extraction** counts as a
  directory this command produced — `tar -x`, `unzip`, `cpio -i`, `7z x`, and every `-C`/`--directory` target (as
  written this was incomplete: `tar xf` without a leading dash, `unzip -d` and a target that is `.git` itself still
  escaped; r26 below) — because unpacking a `fsmonitor` config over a clean repository's `.git/config` left the gate
  looking at the file it had already read. Every throw from a path the text built is a deny, not only an `E*` errno: a NUL byte reaches the path API
  as `ERR_INVALID_ARG_VALUE` and used to escape the classification entirely. Every step of a substitution is tested for
  a config name, not only the last one, and a chain past 1024 hops is a deny (1023, 1024 and 1025 now all deny).
  Measured on the maintainer's laptop: `node --test` 859 pass / 0 fail, `PERF_STRICT=1` 2.30 ms/op against a 2.5
  ceiling on an idle host, the 45-command everyday list unchanged at 20 allow / 25 deny, and the r24 chains plus the
  r21/r22/r23 probes as re-run closed. The perf number is host-sensitive: the same build reads 2.44–2.62 ms/op while
  the laptop is under load, so it is quoted with the state of the host. The r25 review has run and failed this entry
  in three places, corrected here: eleven (not ten) of the r23 chains were closed by r24, r25 answered three of the four
  groups it opened rather than all four, and the extraction list above did not cover every spelling. Its remaining
  finding, the unregistered extraction target and the configuration write that needed no `git` segment, is the r26 entry
  below; this entry's own numbers were not re-measured.
- **A record follows the filesystem, and a repository this command produced is not read (L5-b r24).**  The twenty-third
  review closed every earlier chain (r17 26/26, r18 22/22, r19 12/12, r20 10/10, r21 14/14, r22 7/7 plus the 140-link
  observation) and opened three groups. The link record now follows a directory rename (`mv d d2` carries `d/link`) and
  resolves a write through a link that names a directory (`ln -s .git tmp && ln -sf x tmp` writes `.git/x`), which the
  previous round recorded under the link's own name. A directory this same command produced — a link to a repository, a
  `cp -r` copy, a `tar -x` extraction into a fresh directory, a renamed repository — no longer has its config read by a
  following `git`: `git status` after `cd` into it is refused, because the config that would run is not the one on disk
  at classification time. `ENAMETOOLONG` and `EACCES` became denies like `ELOOP` and `ENOTDIR`. Measured on the
  maintainer's laptop: `node --test` 854 pass / 0 fail, `PERF_STRICT=1` 2.28 ms/op against a 2.5 ceiling, the 45-command
  everyday list unchanged at 20 allow / 25 deny. The r24 review found this entry overstated in two places, both fixed
  above: eleven of the twelve r23 chains closed (a pre-set `tmp -> .git` still wrote `.git/config`), and the landing
  walk was still bounded at 256 while the substitution walk was already at 1024.
- **A link names what it opens, a rename does not move it, and a path the kernel refuses is a deny (L5-b r23).**  The
  twenty-second review closed every earlier chain (r17 26/26, r18 22/22, r19 12/12, r20 10/10, r21 14/14) and opened two
  groups; r23 answers both. A link the same command makes now resolves its target against the **link's own directory**, so
  `ln -s config .git/alias` names `.git/config` rather than `<cwd>/config`; a `mv` carries the record with the name, so
  `ln -s .git tmpalias && mv tmpalias alias` still names the repository; the substitution is bounded at 256 hops instead
  of 8; and a chain the kernel will not follow (`ELOOP`, 140 pre-set links) or a component that is not a directory is now
  a **deny** instead of an uncaught throw — an internal error was neither an allow nor a deny, and is now the latter.
  `cd` also has to reach a directory that exists or that this same command created, so `cd missing; cd .; git status` no
  longer runs git in the wrong base; `~+` is `$PWD` and stays settled, `~-` and `~+/x` are refused. Measured on the
  maintainer's laptop: `node --test` 851 pass / 0 fail, `PERF_STRICT=1` 2.23 ms/op against a 2.5 ceiling, the 45-command
  everyday list unchanged at 20 allow / 25 deny, and the seven chains from the r22 review plus its 140-link observation
  all deny. The r23 review has not run. These are the maintainer's numbers on a macOS laptop with a 25-entry PATH; a
  sandbox with a shorter PATH differs (the reviewer measured 1.303 ms/op and 41 `/Users/Shared` `EPERM` failures in the
  same 851 tests).
- **A link is known before it is on disk, and trust in a system directory needs root (L5-b r22).**  The twenty-first
  review closed every earlier chain (r17 26/26, r18 22/22, r19 12/12, r20 10/10) and opened four groups; r22 answers all
  fourteen. A link the same command makes is now substituted from the text, so `ln -s .git gitlink && cp … gitlink/`,
  `ln -s .git/config alias && cp … alias` and `cp -l .git/config alias && cat … > alias` all name the config before the
  link exists, and the record is kept whether or not the repository sits inside the protected root. The outward-link
  check judges the landing after **every** component instead of stopping at a lexical path that is inside: with
  `W/outlink -> P/outdir`, `cp -l`, `ln` and `cp -s` into `W/outlink/` are refused. A directory counts as the system's
  only if root owns it, it is not a link, and no group/other write bit is set — a directory this user owns can be made
  writable at will, and an ACL grants writes the mode bits do not show, so `0555`-owned and ACL'd directories no longer
  pass. `cd -e`/`-n`/`-@` are invalid options in bash and do not move the directory, so only `-L`/`-P` keep it settled.
  Measured on the maintainer's laptop: `node --test` 848 pass / 0 fail, `PERF_STRICT=1` 2.22 ms/op against a 2.5
  ceiling, the 45-command everyday list unchanged at 20 allow / 25 deny, and the fourteen chains from the r21 review all
  deny. The r22 review has not run.
- **Every component of a landing, and every source of a link (L5-b r21).**  The twentieth review closed r17's
  twenty-six items, all 22 of r18's, and 11 of r19's 12, and opened four groups of its own; r21 answers all ten of its
  chains. A git config write is now resolved through **every component**: a write into a link to `.git`
  (`P/cfgdir_link/config`), into a link the command itself makes inside the workspace (`ln -s .git gitlink` then
  `cp … gitlink/`), into `.git/.`, and into an `XDG` directory that is a link out of the workspace all land on the
  config and are refused. An outward link is judged for **every** source and for the **one-operand** form: with one
  operand the link lands in the current directory under the source's own name, so `cd P && ln W/file` is refused, and
  the name it creates is in the command text, so running it in the same command is refused too. `cd -- -` is OLDPWD,
  not a directory named `-` (the `--` ends the options; `-` is still the shell's own OLDPWD). And an explicit program
  path is judged by its directory's **mode bits**, not by the directory's name, so a hard link named `cat` planted in
  `/opt/homebrew/bin` is refused — verified by planting one there and removing it (`which cat` back to `/bin/cat`).
  Measured on the maintainer's laptop (host and batch, not one number elsewhere): `node --test` 844 pass / 0 fail,
  `PERF_STRICT=1` 2.19 ms/op against a 2.5 ceiling on the 39-command batch, the 45-command everyday list unchanged at
  20 allow / 25 deny, and the ten chains from the r20 review all deny. The r21 review has not run.
- **A link is judged by what it opens, and a write by where it lands (L5-b r20).**  The nineteenth review closed r17's
  twenty-six items and 21 of r18's 22, and opened three groups of its own; r20 closed 11 of those 12 (its `N1b` — a
  config write through a link directory — stayed open until r21). A git config write is now
  refused by its **landing place**: the destination is resolved through links — a dangling link included, since it
  already names the file the write becomes — a destination directory counts whether or not it is spelled with a
  trailing slash (`cp x .git`, `ln -s x .git` land *inside* `.git`), and a write into a file that already has more than
  one link is refused because the second name may be the repository's config. `cp -l`, `cp -s` and `install -l` join
  `ln`: a workspace file cannot be carried by any of them to a path outside the workspace (a link that stays inside is
  allowed, and what runs later is judged by identity). A PATH winner that is a symlink is judged by its target, so a
  link onto a hard link of a workspace file — and a link that dangles now and is filled in by this same command — is
  refused. `cd` is read as the shell reads it: no operand goes HOME, `--` ends the options (`cd -- -P` enters `-P`),
  `pushd dir` names its directory while bare `pushd`, `pushd +N`, `popd`, `dirs` and an operand with `$` or a glob do
  not — and when the directory is unsettled the command is refused from that point on, for every segment, not only for
  git. A directory counts as the system's only if this user cannot write it: `/opt/homebrew/bin` is writable on a stock
  install, and a link planted there is now judged like any other (verified by planting one and removing it).
  Measured on the maintainer's laptop (host and batch, not one number elsewhere): `node --test` 841 pass / 0 fail,
  `PERF_STRICT=1` 2.16 ms/op against a 2.5 ceiling on the 39-command batch, the 45-command everyday list unchanged at
  20 allow / 25 deny, and the twenty-two chains from the r19 review all deny. The r20 review has not run.
- **The shell's own path rules, and git read the way git parses (L5-b r19).**  The eighteenth review closed r17's
  twenty-six items but opened seven groups of its own; r19 answers them. A program is now refused by **identity**, not
  only by the name that reaches it: a PATH winner that is a symlink into the workspace, a bare name whose file an
  earlier segment linked into place, and any program file with **more than one link** outside a system directory (the
  other name may be a workspace file) — the outward `ln` that would create the last case is itself refused. Empty PATH
  components are the current directory, as in the shell (`PATH=: cat` ran the workspace's `cat`). `cd` is read like the
  shell — `--`, `-P`, `-L`, an operand, or no operand at all — and `cd -`/`popd` leave the directory **unsettled**, in
  which case a git segment is refused instead of being discovered from the wrong place. git: `stash` joins the refused
  sub-commands (it writes the index and a conflicted `stash apply` runs a merge driver); `driver` joins the refused
  config keys; options are matched like git's parser — GNU long options by unabbreviated prefix, short options as
  clusters — so `tag --ann`, `tag --sig`, `branch --edit-desc` and `grep -nO<file>` are refused, while `git tag -l` and
  `git status -s` stay allowed; a same-command write of a git config file is judged by where it lands (`.GIT/config` in
  any case, a symlink that resolves onto one, `mv …/config .git/`, `~/.gitconfig`, `$XDG_CONFIG_HOME/git/config`).
  Measured on the maintainer's laptop (quote the host and the 39-command batch, not one number): `node --test`
  839 pass / 0 fail; `PERF_STRICT=1` 2.23 ms/op, ceiling 2.5; the 45-command everyday list is 20 allow / 25 deny, less
  `git stash list` (now refused). The r19 review then measured 21 of the twenty-two r18 chains closed and opened the
  three groups r20 answers.
- **The boundary is the workspace, not the call's directory (L5-b r18).**  The seventeenth review re-ran the r16
  design and returned six root-cause groups, twenty-six blocking items. What r18 changed: `classifyToolCall` and the
  deep re-classification read `cwd`/`workdir`/`dir`, and the shape gate takes the protected root as a separate
  argument, so a `workdir` moves the shell and never the boundary (A15/A16 — `cat .npmrc` with `workdir: $HOME` used
  to be allowed); a bare program name whose PATH entry lies in the workspace is refused **before** the file exists
  (A6–A9, A12); a standalone `PATH=` segment carries forward like a shell does (A6); a program the same command
  created, linked, extracted or `chmod`'d executable in any spelling is refused when run (A10, A12); `perl -S` and
  `ruby -S` are refused because PATH picks the script (A13/A14). git: staging (`add`, `rm`, `mv`, `restore`) joins the
  refused sub-commands because it runs `post-index-change` (B17/B18); `tag -a|-s`, `branch --edit-description` and
  `diff --ext-diff|--textconv` are refused per sub-command, so `status -s` stays allowed (B13/B15/B16/B19/B25);
  `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_GLOBAL|SYSTEM`, `HOME` and
  `XDG_CONFIG_HOME` join the refused assignments (B14/B20/B21/B22); `editor`, `command`, `tool`, `interactive` join the
  config keys (B13/B19); an `include` is **refused instead of followed**, which closes the read oracle where the gate
  read a credential file and git then echoed it back (D2/B24); the config cache is gone, because its key never held
  the included files; a command that writes `.git/config` before a git segment is refused (B23). `tar` refuses an
  uppercase `C` inside a short cluster, `sort`/`jq` read `-o`/`-f` as cluster letters (C3). The r18 review found 7 further root-cause groups, so nothing in that entry is a closed surface; the numbers it
  quoted are the maintainer's host only, and the reviewer measured different ones on theirs.
- **Program identity, git hooks, hard links (L5-b r14.1/r14.2).**  The r14 review executed twelve short chains inside
  the allow-list, all of a kind the name does not settle. Now: a program is identified by **where it resolves** — a
  PATH winner that lives inside the directory being watched refuses the segment (a workspace-written `ls` proves
  nothing); `git commit|merge|rebase|pull|checkout|switch|reset|cherry-pick|push|am|revert|gc` inspect `.git/hooks`
  and `core.hooksPath` first and refuse when a hook would run; a read target with more than one link is compared by
  **identity** (dev:ino against the protected files), so a hard link planted in the workspace is caught; `npm|pnpm
  version`, `node --run`, `node --test`, `zsh`, `perl -d|-M`, `ruby -C`, `git rebase --exec|-x`, `tar
  --directory=`, `sort --compress-program` are refused. Perf gate: 2.0–2.2 ms/op on the maintainer's laptop for the
  mixed 39-command batch the suite times (ceiling 2.5); the r15 reviewer measured 0.877 ms/op on their machine, which is
  the same code on a faster host, so quote the batch and the host, not a single number.
- **Identity, PATH, hook config, option spelling and links, second pass (L5-b r15).**  The fifteenth review read the
  r14.2 allow-list through eight root-cause groups; every group was a form this module already claimed to refuse.
  This entry records what r15 changed, not a closed surface: the sixteenth review showed that each fix closed a
  *spelling* and left the root cause open, and r16 replaces the rule (next entry). What r15 changed: an explicit
  program path (`./bin/cat`, `/w/bin/cat`) was reduced to a basename before identity was checked and
  is now judged as written; the PATH a segment runs with is taken from its own `PATH=` assignment (including
  `bin:$PATH`) instead of the gate's environment; a login shell (`bash -l`, `sh --login`) and the assignment-borne code
  sources (`LESSOPEN`, `LESSCLOSE`, `BASH_ENV`, `NODE_OPTIONS`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_CONFIG*`,
  `DYLD_INSERT_LIBRARIES`, …) are refused; interpreter file flags (`node --env-file`, `--env-file-if-exists`,
  `--experimental-config-file`, `--config`, `--policy`) are refused; long options are matched as GNU abbreviations and
  glued spellings (`git rebase --exe`, `tar -C/tmp`, `tar --dir=`, `--files-fro=`, `sort --compress-prog=`,
  `--random-sour=`); hook inspection follows a worktree's `commondir`, `include`/`includeIf`, a lowercase `hookspath`
  and the global/XDG config, and its cache key carries the mtime/ctime/size of everything it read, so a hook installed
  between two classifications is seen; a read target with more than one link is compared by inode wherever it lives, and
  a `..` that crosses a symlink is resolved to the path the kernel lands on. Also refused: a program, script or hard
  link that this same command creates and then runs or reads, and any write into `.git/hooks`.
  Residual as understood at r15: a file created in one tool call and executed in the next looked outside what a
  pre-execution text check can see. r16 removed the need to know: a program that lives in the workspace is refused, so
  the history question does not arise. The shape gate also costs about a third more than the legacy classifier on the
  same batch, because the command text is parsed twice.
- **The identity boundary is the workspace, not the working directory (L5-b r16).**  The sixteenth review executed
  29 chains across seven root-cause groups and found that r15 had closed the naming of each carrier, not the carrier.
  Three structural rules replace the name-set, PATH-winner and hook-inspection machinery:
  1. **A program must live outside the protected workspace.** A segment is refused when its program resolves inside
     the workspace however it is written — `./bin/tool`, `bin/tool`, an absolute path, a bare name on an assigned
     `PATH=` entry, a symlink inside the workspace pointing at `/bin/sh`, or a file an earlier segment of the same
     command created, copied, extracted, linked, `chmod +x`'d or `sort -o`'d. `cd -P` and a changed working directory
     no longer move the boundary. Interpreters are unaffected (`node script.mjs`, `python3 tool.py`, `bash build.sh`),
     because running the workspace's own code is the agent's job; the script is still scanned as a file.
  2. **git runs only where the repository names no program.** Every sub-command that can reach repository code
     (hooks, message editor, sequencer, pager, fsmonitor, clean/smudge filters, external diff, `!` alias) is refused
     outright; the read and staging sub-commands need a config that sets none of those keys, discovered by walking up
     to the repository root, across repo config, `config.worktree`, a linked worktree's common directory, `~/.gitconfig`,
     `$XDG_CONFIG_HOME/git/config` and whatever they `include` (relative includes resolved against the including file).
     The config scan is keyed on the inode/mtime/size of every file it read, so an edit between two classifications is
     seen. The accepted cost: an agent cannot `git commit`.
  3. **Short options are read as clusters.** `tar -cT`, `tar -cI`, `sort -o<file>` and `jq -f<file>` are refused in
     every spelling, glued or spaced; `tar -C dir` stays legal because the destination stays a word the path gate sees.
  Residuals, stated plainly: an **inherited** PATH entry is resolved once per protected root, so a directory retargeted
  into the workspace afterwards is missed (an entry the command itself assigns is examined on the spot); a script that
  computes its own targets at runtime is only scanned for literal sensitive paths; and the interpreter's module graph
  (`PYTHONPATH=.` with a `sitecustomize.py`, `--require`) is not followed — the boundary is *which program runs*, not
  *what the program does*, which is why the workspace's own scripts stay allowed. Perf gate on this host: 6.8 ms per
  mixed 39-command batch (2.05 ms/op in the suite's own `PERF_STRICT` units before this change; the suite divides by
  2000 over the whole batch, so quote the batch, not the unit). On the maintainer's own 45-command everyday probe the
  refusal count went from 24 (r15) to 25 (r16) — not a labelled rate.
- **Defaults flipped: safe shapes are listed, everything else is refused (L5-b r14).**  Thirteen reviews closed the
  individual carriers and the count kept rebounding (4 -> 12 -> 8 root-cause groups), because "deny what is known to be
  dangerous" has an inexhaustible complement.  r14 inverts the first decision: a command is allowed on shape only if its
  verb is on a **shape allow-list** and its arguments match that verb's allowed form; anything else is `unknown`/deny.
  Ordering, precisely: the shape gate is applied to the segments of a command whose earlier classification would have
  been allowed; a verdict that was already a deny keeps its original category and reason.  The path gate is unchanged and still decides *what* an allowed verb may touch.  Legacy
  semantics stay reachable for pinning: `TM_GUARD_MODE=legacy`.
  Shape rules: inline code flags (`-c/-e/-m/-r/-I/-p/--eval/--print/--require/--import/--module/--loader`, glued or
  spaced) are refused; a program that lives outside the command text (`npm run|test|start`, `make`, `bash -c`,
  `node <<JS`, `env FOO=1 …`, `curl`, `dd`) is refused; member lists and program files (`tar -T`, `zip -@`, `gzip -r`,
  `cpio -o`, `awk -f`, `sed -f`, `sed -i`, `find -exec|-delete|-fprint`) are refused; `git` is limited to a subcommand
  allow-list without `-c`/`--exec-path`; `find` without an action is allowed, `sed`/`awk` only with an inline program
  whose text cannot read or write (`r`/`w`/`e`/`getline`/`system`/`ARGV`/`ENVIRON`).
  Cost, stated plainly: this raises false denies by design.  `python3 -m pytest`, `npx tsc`, `npm test`, `make`,
  `bash -lc`, `pytest` and every other "the program is not in the command" form are now plain denials
  (`decide()` returns deny, not an approval prompt).  On a 46-command
  everyday set, 13 were refused, all of them forms whose payload lives outside the command text.
- **Programs that live in a file, a variable or a manifest (L5-b r13).**  The twelfth review read the fixture through
  twelve root-cause groups and every one was the same shape: the command names a *container*, not the payload.  r13
  closes them: a program on **stdin** (`python3 /dev/stdin <<< …`, `/dev/fd/N`, `-` fed by a here-string), an
  **`awk`/`sed` program file** named by a flag (`-fW/…`, glued or spaced), `env` options that consume their own
  argument (`-u`/`-S`/`-P`, so the tracked directory survives), a **`trap` action that sources a script**, library
  search paths as preload hooks (`-I`, `NODE_PATH`, `RUBYLIB`), **shell startup files** (`ZDOTDIR`, `bash --rcfile`,
  `--init-file`), **manifest and Makefile bodies** (`npm|pnpm|yarn|bun run|test`, `make [-f file]`), module and
  bytecode payloads (`-mpymod`, `.pyc`), every interpreter that reads a script or heredoc the same way
  (`swift`, `tclsh`, `deno run`, `bun`), `awk` rewriting its own `ARGV`, and **member lists / recursive compressors**
  (`cpio -o < list`, `zip -@`, `gzip -r`).  A manifest or Makefile that does not exist means the tool does nothing and
  stays allowed; one that exists but cannot be read is refused.  Perf gate: 1.10 ms/op strict, ceiling 2.5.
  Cost, stated plainly: `npm run …` and `make` in a repository now read `package.json`/`Makefile` before deciding, and
  a body that names a protected path turns the whole command into `unknown`/deny.
### Security
- **Payloads the command text does not contain (L5-b r12).**  The eleventh review read the fixture through fourteen
  carriers, and every one reduced to the same question: is the payload spelled out in the command?  The rule for this
  round is therefore one sentence — *anything the text cannot enumerate is refused*, and the refusal is a `deny`,
  not a best-effort allow.  Concretely: code **glued** to a short option (`python3 -c"…"`, `perl -e'…'`,
  `python3 -uc"…"`), **versioned interpreter names** (`python3.12`, `ruby3.2`), a **module** (`-m`/`--module`), a
  **program on stdin** (`-`, a pipe, or a descriptor the text does not fill), **compiled bytecode** (`.pyc`/`.pyo`),
  **`awk getline` computed names** (`(ENVIRON["HOME"] "/.npmrc")`, parenthesised literals) and **`sed` operands glued
  to the command letter** (`1r.npmrc`, `1,/x/r .npmrc`), **wrapper words in front of `awk`/`sed`/`env`**
  (`command`, `nohup`, `nice`, `stdbuf`, `time`, `sudo`), a **rotated directory stack** (`pushd ±N`, bare `pushd`),
  a **`trap` action that itself moves the directory**, **startup and preload variables** (`BASH_ENV`, `ENV`,
  `NODE_OPTIONS`, `RUBYOPT`, `PERL5OPT`, `PYTHONSTARTUP`/`PYTHONHOME`, `LD_PRELOAD`/`LD_LIBRARY_PATH`,
  `DYLD_INSERT_LIBRARIES`, `CDPATH`, `GIT_CONFIG`) and **preload flags with a path operand** (`-r ./x`, `-M./x`),
  a **name list kept in a file** (`tar -T`/`--files-from`) and **`git config --file`/`-f`**, all fail closed.
  A preload flag whose operand is a bare module name (`ruby -rdate`, `perl -Mstrict`) stays allowed: it resolves on
  the interpreter's search path, not against the tracked directory.  Perf gate: 0.98 ms/op strict, ceiling 2.5.
  Cost, stated plainly: `python3 -m pytest` and any `-m` module run are now `unknown`/deny.
### Security
- **Code payloads as one family: option clusters, interpreter heredocs, script files, `awk`/`sed` reads, trap scope,
  sourced descriptors (L5-b r11).**  The tenth review read the fixture through eight carriers that all reduced to one
  gap: a code payload handed to a program whose relative names were never resolved against the directory it would run
  in.  Short options are now parsed as **clusters** (`bash -lc`, `sh -ec`, `bash -euc`, `python3 -uc`/`-Bc`,
  `perl -E`/`-we`, `ruby -we`, `node -p`/`-pe`, `--eval=`), so a merged flag carries code exactly like `-c`/`-e`.  A
  **heredoc fed to an interpreter**, a **script file** (shell, Python, Tcl), and an **`awk` `getline < file`** or
  **`sed` `r`/`w`** operand are all resolved against the tracked working directory; a target the gate cannot name
  (a `-v` variable, `ENVIRON[…]`, an unquoted identifier, a program file) fails closed.  `env` wrappers are followed
  to the program they start.  Working-directory tracking now covers a sourced body arriving through a descriptor or
  stdin and stacked wrapper words (`command builtin cd`).  A `trap` action is judged in every directory the command
  passes through (DEBUG/ERR/EXIT fire at different points), an action armed inside a nested payload denies, and an
  unknown directory makes a relative action path fail closed.  Perf gate: 0.91 ms/op strict, ceiling 2.5.
### Security
- **Nested `source`, `trap` bodies, interpreter `-c`/`-e` relative paths, `awk getline`, symlinked plain names (L5-b r10).**
  The ninth review round read the same 12-byte fixture through five carriers the r9 rules did not cover.  `cd` inside a
  nested or indirect `source` is now followed (depth 8) and a `source` target that is unreadable or not a literal makes
  the working directory unknown, so later relative paths fail closed.  A `trap` action body is scanned as shell code
  when its segment ends, and `awk` `getline < "path"` is treated as a read.  A relative literal inside a `-c`/`-e`
  payload (`python3`, `node`, `ruby`, `perl`) is resolved against the tracked working directory — the same directory
  `env -C` and `cd` moved — instead of only matching absolute paths.  A plain file name in the working directory is
  resolved through any symlink (it was skipped for having no `/`, which allowed `cat creds` to read the target of a
  link).  A descriptor that cannot be `stat`ed (`/dev/fd/N` → `EBADF`) is treated as uncacheable rather than surfacing
  as an internal error.  Canonical prefixes are memoised by content, not array identity, and read operands are resolved
  against the command's working directory (perf gate: 1.14 ms/op strict, ceiling 2.5).
### Security
- **Here-strings, `env -C`, `$PWD`, `find -exec`, `cd` in `case`/sourced bodies, symlink
  cache (L5-b r9).** The eighth review round read the same 12-byte fixture past the r8
  rules; each carrier is now resolved instead of assumed. `3<<< '…'` on a numbered fd is
  treated as inline code (a plain `<<`/`<<-` heredoc on an fd fails closed);
  `env -C DIR` / `env --chdir=DIR` sets the working directory for the wrapped command
  (an unresolvable value fails closed); `$PWD`, `${PWD}` and `$(pwd)` are substituted from
  the tracked `cd` in every segment, including `$PWD/../…`; a path-shaped program named by
  `find -exec`/`-execdir`/`-ok`/`-okdir` has its `#!` body scanned like any script operand;
  and a `cd` inside a `case` arm or a sourced `if`/`case`/`while` body is tracked like a
  top-level one. Canonical-path caching now keys on the identity (device, inode, mtime) of
  the directory owning the last name, so a retargeted symlink cannot be served the earlier
  answer, and each path is canonicalised once per classification (perf gate: 1.31 ms/op
  strict, ceiling 2.5).
- **Script operands, stdin and symlinks (L5-b r6).** A script is now selected
  the way the shell selects it: option values (`-o pipefail`, `-O extglob`,
  `-W ignore`) are skipped, input redirection and `/dev/stdin` are followed, and
  a `-c` *after* the operand is a script argument, not code, a redirect glued
  to its target (`<f`, `0<f`) is read, and a numbered fd
  (`bash /dev/fd/3 3< f`) is followed. A script body is
  adjudicated as strictly as inline `-c` code, keeps the caller's working
  directory, and is followed up to 8 levels of nesting. Symlinked directories
  are canonicalised before comparison, and the working directory is tracked
  through `cd -P`/`cd --`/`cd "$V"`/subshells/`builtin cd`/`pushd`/`if cd` and
  a sourced script's own `cd`; an unknown working directory makes later
  relative paths fail closed. Braces are no longer expanded inside quotes.
- **Quote-aware, positional, cwd-aware carriers (L5-b r5).** The fifth round
  reopened the r4 shapes through quoting, relative paths, `cd`, wrappers and
  nesting. The boundary check is now positional (any word, not only the head
  verb), quote-aware per character (a partly quoted word still expands where it
  is unquoted) and cwd-aware: relative targets and `..` are resolved against the
  working directory with `cd` tracked across segments, a shell heredoc body is
  recursed into as a script, a here-string payload is recursed into the same
  rules, `.`/`source` are treated as script launchers, and a script handed to a
  shell/interpreter is scanned regardless of suffix, quoting or wrapper
  (`env/nohup/time/command`, `find -exec bash`). Scripts above 256 KiB, or
  unreadable ones, now **fail closed** instead of being skipped.
- **Shell-payload carriers closed (L5-b r4).** The fourth review round read real
  credential files through shapes the strict literal grammar still missed, and
  each one now fails closed: a shell payload in a non-head position
  (`find … -exec sh -c 'cat "$F"'`, with `$F` exported by an earlier `export`), a
  here-string (`bash <<< 'cat …'`, `bash <<< 'base64 -d | sh'`), a script file
  handed to a shell or interpreter (`bash read.sh`, `python3 read.py` — the gate
  reads up to 256 KiB and scans it for sensitive paths), an unquoted glob or
  brace word (`cat .npm*`, `.npmr?`, `.np[m]rc`, `.{npmrc,ssh/id_rsa}`),
  recursion over a directory that contains a sensitive path (`grep -r … ~`,
  `find … -execdir cat {}`), and a `..` that normalises onto a sensitive path
  (compared lexically, so a symlinked `/tmp` cannot hide it). Positional
  parameters (`$1` …) stay invocation-bound, and quoted words, `{}`/`{}+`
  placeholders, `${…}`, URLs and IPv6 literals are exempt from the glob rule, so
  `find . -name "*.ts" -exec cat {} \;` and `curl http://[::1]:8080/` still pass.
- **Strict literal grammar: an unresolvable runtime construct now denies the
  whole command (L5-b r3).** The previous rule only looked at a curated list of
  reader verbs and only ran when the generic verdict was `read`/`local_exec`, so
  a mutating verb or a `mixed` verdict skipped it. The r3 review walked through
  that gap with real shells: `sort $(printf '\x2f…')`, `wc`/`uniq`/`cut`/`file`/
  `stat`/`ls`/`find`, absolute binaries (`/bin/cat $'…'`, `/usr/bin/head`),
  wrapper verbs (`env`, `command`, `xargs`), read/write verbs (`cp`, `tar`,
  `gzip`, `install`, `dd`), write destinations (`> $(printf …)`, `> $'…'`,
  `> "${F:?}"`, `> ${!REF}`, `tee $(printf …)`) and shell delivery
  (`bash <<EOF`, `source`, `.`, interpreter heredocs) all returned ALLOW and
  read `~/.npmrc`. Every one of those now classifies `unknown` and is denied:
  the rule ignores the verb, the binary's path, and the generic category, and
  runs for every command that is not already denied. Whitelisted expansions are
  `$(pwd)`, `$PWD`, `$HOME`, `$USER`/`$LOGNAME` (bare or braced), arithmetic,
  echoed content, and a quoted heredoc fed to a non-shell interpreter (the shell
  does not expand it; the code scanner still reads its literal paths).
  Accepted false positives, documented in README: `ls $(date +%Y)`,
  `find -exec sh -c 'echo $(basename …)'`, `node -e $'console.log(1)'`.
- **A heredoc fed to an interpreter is code, and a literal sensitive path in it
  is denied.** `python3 <<PY` / `python3 <<'PY'` with `open('~/.npmrc')` in the
  body previously executed; it now fails closed before the body runs.

### Known limitations (0.3.0)
- **A name an interpreter body assembles is not folded.** The gate folds the spellings a body writes out — escapes,
  `+`/`join`/`%s`/`chr()` concatenation, decimal and hex number lists, `fromCharCode`/`fromCodePoint`/`pack`/`format`/
  `sprintf`/`'%c'`, `\N{…}` — and it does not evaluate the body. Inside a script the command runs,
  `String.fromCharCode(...[103,105,116])` and `[103,105,116].map(c=>String.fromCharCode(c)).join('')` still run
  `git config --local core.fsmonitor …` and still leave `fsmonitor = …` in `.git/config`, and both are allowed
  (measured on `0b9103a`; the twentieth review's N25, re-measured after the twenty-first found the example had to be
  the arrow form — a bare `map(String.fromCharCode)` passes the array index as a second argument and dies on a NUL
  byte before git runs). Recorded here rather than
  fixed: closing this class by enumeration does not converge — twenty rounds each closed the spellings the previous
  round named and the next round produced an equivalent one. The boundary this release does guarantee is argv0-level:
  the program a segment names, the git sub-command ban, the write-landing walk, and the literal spellings listed above.
  The structural fix — refuse any body that starts a program at all, whatever it names — is scheduled for 0.4.0,
  because it also refuses `node scripts/build.mjs`, `npm`-style wrappers and release scripts.
### Changed
- **0.3.x approval policy can be stricter than `autoApprove`.** A session whose
  approval policy is `never` now resolves every ask to `rejected` before any
  answerer runs, so tm-guard cannot grant it. This fails closed, needs no code
  change, and only narrows what `autoApprove` can approve.

### Fixed
- **`$USER` / `$LOGNAME` / `$USERNAME` paths are resolved before the deny-prefix
  match.** `cat /Users/$USER/.ssh/id_rsa` was classified `read` with no target
  paths, so the `denyReadPaths` prefix never matched and the file was readable.
  Account-name variables now expand next to `~`/`$HOME`, and every extracted
  path is home-expanded before matching (previously only paths starting with
  `~` or `$HOME` were).
- **Paths assembled by a command substitution fail closed.** `cat
  $(echo /Users/someone)/.ssh/id_rsa`, its backtick form, `<(…)`/`>(…)` and a
  reader whose argument is a bare substitution were allowed because the gate
  only recognised the case where the *inner* command mentioned a sensitive
  string. A path position that cannot be resolved statically is now
  `unknown` (deny), while an explicit sensitive-path hit keeps its own reason.
- **The same two classes, closed further (second review round).** A substitution
  glued to a suffix (`cat $(echo /home/some)one/.ssh/id_rsa`), a literal binding
  followed by a bare variable (`F=/x/.ssh/id_rsa; cat $F`, `export` included),
  and a bare environment variable used as a reader argument or redirection
  target (`cat $SSH_KEY`, `echo hi > $OUT`) are all resolvable-to-unknown and
  now fail closed. Cwd and literal bindings that *are* knowable are substituted
  first, so `$(pwd)/a.txt`, `$PWD/a.txt` and `cd $(pwd)/sub` are allowed again
  (they were over-blocked by the first round).
- **Targets built at shell runtime are denied (third review round).** The
  reviewer closed the shape of the previous two rounds and produced variants
  that still resolved to a real path: `${F:?}`, `${F:-x}`, `${F:0}`, `${F^^}`,
  `${!REF}`, `${A[0]}`, `$'\x2fUsers…'`, `$"…"`, `printf -v` then `${P:?}`,
  `$(printf '\x2f…')` (nested included), `… | xargs cat`, `… | xargs -0 cat`,
  `… | xargs -I{} sh -c 'cat {}'`, `printenv`-fed substitutions,
  `env F=… sh -c 'cat "${F:?}"'`, `find -exec sh -c 'cat "$F"'`,
  `cat < $'…'`, `> $(printf …)`, `| tee $(printf …)`. One of them wrote to
  `/etc/tm-guard-r2` and read `~/.npmrc` (111 B) with the previous
  build. The gate now requires a **literal** read argument / write destination
  (see README): a runtime-built target is `unknown` → deny, while literal
  forms, `$(pwd)`/`$PWD`, and a substitution that only appears in the *content*
  of a write stay allowed. Only a would-be allow is overridden, so an
  already-denied command keeps its more specific category.
- **A runtime-built write destination now fails closed on its own.** The
  literal-only rule was gated on the classification being `read`/`local_exec`,
  but a redirected write classifies `file_write` — and `file_write` inside a
  protected prefix is *allowed* (it is rollback-able). `echo hi > $(printf
  '…/etc/x')`, `> $'/etc/x'`, `> "${F:?}"`, `> ${!REF}`, `> ${A[0]}` and
  `tee $(printf …)` therefore still passed and wrote where the gate could not
  see. The destination token is now checked before any path extraction; the
  content of a write is still not inspected (`echo "$(date)" > log.txt` is a
  normal write).
- **A `host` object without an `id` is non-local.** `host: {}`, `{ id: '' }`
  and `{ cwd }` were treated as the local case because the check keyed on
  `host.id`; presence alone now marks the call non-local (0.3.x sets `host`
  only for a remote execution host).
- **Tools targeting a non-local host are denied.** dsh 0.3.x adds
  `ToolExecution.host`; when `host.id` is set the command runs on another
  machine, where TM protection, snapshots and rollback do not exist. Such calls
  are now denied ahead of the tool allow/deny lists.

## [0.2.10] - 2026-10-27

### Fixed
- **Fresh-workspace one-shot mkdir+write no longer blocked.** A command such
  as `mkdir -p fresh && echo hi > fresh/f.txt` inside a brand-new (no git)
  workspace is decided before `mkdir` runs, so the target directory does not
  exist yet. The gate previously called `git init` with the missing directory
  as cwd, hit ENOENT and fail-closed denied the whole command. The git
  baseline is now anchored at the nearest existing ancestor directory when the
  target's parent is absent; the command then runs and the files fall under
  the anchor's work tree, so they remain rollback-able. No directory is
  pre-created by the fallback.
- **Concurrent baseline init no longer races on `.git/index.lock`.** The gate
  runs one check per write target in parallel; after the nearest-ancestor
  fallback, several targets of the same command can anchor on the same
  directory. Concurrent `git init` + commit previously raced on the index lock
  and one randomly failed, which could deny an otherwise-safe command.
  `ensureGitBaseline` now deduplicates in-flight initialization per directory,
  so concurrent callers share a single init/commit.
- **Symlink escape through a missing component is now closed (O1).** A
  symlink ancestor pointing outside the workspace, followed by one or more
  not-yet-existing components (`elink -> /outside`, then `echo > elink/newdir/f.txt`),
  previously fell back to the lexical path in `canonicalTarget` and was judged
  inside the workspace; with the ancestor fallback above it could be allowed,
  and the baseline init followed the link and created a `.git` in the external
  real directory. The parent now resolves to its nearest existing ancestor's
  REAL location before the missing suffix is re-appended (dangling links
  followed through their chain), so such targets are denied; `isAutoInitSafe`
  additionally refuses any anchor whose realpath escapes the session cwd, so a
  baseline can never be created outside the workspace.
- **Lexical protected-path hit can no longer short-circuit a canonical
  escape (B3).** When a symlink inside the workspace points outside
  (`elink -> /outside`), a target like `elink/new/f.txt` matched the
  configured `protectedPaths` lexically, and the gate's `every(protected ||
  git)` combination let that lexical hit bypass the canonical inside-workspace
  check entirely, allowing the OS write to land outside. Escape targets are
  now tagged during the canonical walk and are decided solely by a protection
  check on the real landing point — the lexical hit alone never allows them.
- **Symlink cycles and over-long chains resolve to a denial sentinel (B1/B2).**
  An in-workspace cycle (`a -> b`, `b -> a`) or a chain longer than the hop
  limit followed by a missing component previously resolved back into a
  workspace path and could be allowed even though the OS write fails with
  ELOOP; the canonical fallback now returns a bare `/.tmguard-symlink-loop` /
  `/.tmguard-symlink-cap` sentinel (never with the basename re-appended), so
  such targets are conservatively denied and gate behaviour matches the OS.
- **A lexical `..` crossing a symlink is denied before the classifier
  collapses it (B4).** `elink/../x` with `elink -> /outside` is applied by
  the kernel to the link's real target, so the write lands one directory
  above the workspace. The classifier previously collapsed the `..` with
  `resolve()` before the canonical walk saw the link form, turning the target
  into an inside-workspace lexical path that was allowed. The raw path is now
  scanned component-by-component (before any collapse) and such targets
  resolve to the `/.tmguard-dotdot-escape` denial sentinel, both at
  classification and at the canonical-walk entry point.
- **B4 defence extended to absolute, `~` and `$HOME` forms, and sentinel
  targets are forced denies (review-l5b-0.2.10c blockers 1/2 + O1).** The
  previous fix only guarded plain relative paths: `toAbsolute()` returned
  early for `/abs/path/link/../x` and `~/link/../x` before the guard ran, so
  the lexical `..` survived collapse and the write was allowed while the OS
  landed it outside the workspace. The guard now runs first on every form
  (`expandHome` first for `~`/`$HOME`), and any `/.tmguard-*` sentinel target
  is a forced deny regardless of protected-prefix coverage.
- **tar `-C DIR` write targets are always extracted, and bare action clusters
  are parsed (review-l5b-0.2.10d B5-1).** `tar xf a.tar -C link/../dir` used a
  bare action cluster (`xf` without `-`) that the parser never recognized as
  extract mode, so `-C`'s directory never became a write target; the command
  fell into the zero-target file_write branch and was allowed via cwd
  coverage, landing extracted members outside the workspace through the
  symlink + lexical `..`. `-C`/`--directory[=]` now push their directory as a
  write target in every form (separate, glued `-Cdir`, reordered) regardless
  of mode, bare clusters (`xf`, `xpf`, …) are parsed like short-option
  clusters, and pure listing (`-t`) / stdout (`-O`) still write nothing.
- **Literal shell bodies in read-only argv are adjudicated against the
  authoritative write/network surfaces (f-round-17/18/19).** A read-only
  argv literal (a `spawnSync("sh", ["-c", BODY])` reachable through a
  tainted property load / bind chain) now goes through the same
  `FILE_WRITE_COMMANDS` / `NETWORK_COMMANDS` adjudication as every other
  command: literal `tar`/`zip`/`git clone`/`socat`/`aria2c`/script-launch
  bodies fail closed instead of relying on a closed enum; `git` read-only
  subcommands and plain read-only shells (`sh -c 'ls -la'`) stay allowed.
- **Inline code extraction is now shell-quote-aware (f-round-18/19).** The
  find-inline scanner consumes ANSI-C/locale quotes (`$'…'`/`$"…"`), the
  `'\''` idiom, and duplicate code flags (`-e` x N keeps the last body),
  and fails closed when a code flag is present but the body cannot be
  extracted — `node -e $'…'` and `node -e 'ok' -e 'evil'` can no longer
  hide the dangerous body.
- **Container/value-flow and descriptor seeding for read-only argv are
  closed (f-round-16/17).** Tainted sources propagated through
  object-spread/`Object.assign`/`Reflect.set`/descriptor-value seeding,
  catch/throw and eval/Function indirect heads, and default-value
  destructure seeds are no longer treated as read-only; wrapper-function
  constructor escapes (`new (S.bind(null))(...)`) are tracked through the
  call chain.

- **Absolute-path verb prefixes no longer hide write targets (f-round-21).**
  `FILE_WRITE_COMMANDS` verbs invoked through a path prefix (`/usr/bin/touch`,
  `/bin/rm -rf`, `/usr/bin/tee`, `/opt/homebrew/bin/rm`, `./tools/tar`) lost
  their target extraction: the verb-specific extractor compared the raw first
  token against the bare-verb table, so `targetPaths` came back empty, the
  command fell into the zero-target branch, and an out-of-workspace write
  (`/bin/rm -rf /etc/...`) was vouchsafed by session-cwd coverage and allowed.
  The extractor now normalizes the verb to its basename before dispatching, so
  prefixed forms extract real targets and out-of-scope writes are denied while
  in-cwd and temp-target forms keep their prior behavior.

### Security (unchanged boundaries)
- The ancestor fallback happens only after the canonical inside-workspace
  check passes; targets outside the session cwd, `/`, home and system roots
  are still denied, and auto-init is never performed on them. `temp` writes
  still take their existing branch. Symlink ancestors that resolve outside
  the workspace are now canonicalised to their real location before the
  inside-workspace check, so the boundary also holds for links followed by
  not-yet-existing path components (O1).

## [0.2.9] - 2026-10-26

### Security
- **Strict-GET download exemption switched from a denylist to a flag
  allowlist.** The readonly curl download path now tokenizes the command and
  approves only when every flag is on an explicit benign allowlist, there is
  exactly one http(s) URL, and at least one output is present. Closes gaps
  where the previous denylist was bypassed by: proxy redirection (`-x`,
  `--proxy1.0`); credential flags (`-b`, `-c`, `--oauth2-bearer`, `--netrc`,
  `--cert`, `--key`, `-u`); TLS weakening (`--cacert`, `--pinnedpubkey`,
  `-k`); connection-destination overrides (`--resolve`, `--connect-to`,
  `--socks5`, `--interface`); and non-download verbs (`-I`/HEAD, `-J`, `-A`,
  `-e`, `-H`, `-X`, `-d`, `-T`, `-F`, `-K`).
- **Symlink escape hardening.** Target paths are canonicalized before the
  inside-workspace boundary check: the whole path is realpath'd when it exists
  (covers an existing file-symlink pointing outside); dangling (broken) links
  are resolved with lstat/readlink and followed hop by hop (covers single-hop
  and chained dangling links, including a target containing `..`); a chain
  that exhausts the hop cap is denied. A cwd-internal symlink pointing outside
  no longer vouches the write or creates a git repo outside the session.
- **Non-file curl output sinks rejected.** `-o -` / `-o /dev/stdout` /
  `/dev/stderr` / `/dev/fd/*` (stdout that can be piped into a shell) and
  process substitution (`>(sh)`, `<(sh)`) or shell-metacharacter targets are
  classified as network, closing the RCE-whitening path where a "download"
  fed the response body to a shell.
- **Auto-init scope guard.** Automatic `git init` for a new workspace is
  restricted to the session cwd: absolute paths containing literal `..` and
  cwd-internal symlinks to outside are canonicalized first, system roots
  (`/System`, `/Library`, `/usr`, `/opt`, `/private`, `/home`, ...) and their
  subpaths are blocked by prefix match, and `/private/tmp`, `/private/var`,
  `/private/etc` (macOS rootless links) are covered.
- **Archive exec-sink denials (bytes → interpreter).** Archive commands whose
  options hand archive bytes to an interpreter are force-denied in every
  workspace (fail-closed): `tar --to-command`, `--checkpoint-action=...exec`,
  `--rmt-command` / `--rsh-command`, `-I` / `--use-compress-program` with a
  non-whitelisted compressor, and `cpio -r` (rename) forms. Detection also
  recurses into shell wrappers (`bash -c 'tar ...'` / `sh -c`), option-cluster
  forms (`bash -exop pipefail -c ...`, getopts clusters), env-prefixed
  commands, and quote/escape-obfuscated option names, with per-shell
  validation of the `-c` remainder (bash/sh/dash letters; zsh also digits and
  a trailing `-`); unsupported shells fail closed. This closes the RCE path
  where an untrusted archive could execute a command on extract. Read-only
  archive listing ops (`tar -t/-O`, `unzip -l/-p/-Z`, `7z l/i`, `rsync -n`)
  remain allowed.

### Added
- **Zero-config new workspaces.** The first write inside a session's working
  directory that is not Time Machine protected now auto-initializes a local git
  baseline and is then treated as rollback-protected and allowed, so a freshly
  created project works without manual setup. Temp paths (`/tmp`, ...) keep
  using the temp branch; an unprotected temp write is never given a git net,
  so a session whose cwd is the temp root itself cannot `git init` at a
  forbidden root.
- **No-target file writes fail closed.** A file-write classified command with
  no concrete local target path is denied instead of being treated as
  vacuously protected.

### Changed
- `curl -O`/`--remote-name`/`--remote-name-all` now correctly count as an
  output and anchor the baseline at the session cwd rather than its parent.
- URL scheme detection is case-insensitive (accepts `HTTP://`).

### Documentation
- README documents the curl download exception, the allowlist model, the three
  locations where writes are allowed, and that a proxy set through an
  environment variable (e.g. `env https_proxy=... curl`) is not inspected and
  should be controlled with an external firewall.

## [0.2.8] - 2026-10-20

### Added
- **Per-file git recoverability probe + forced fresh snapshot for targets git
  cannot restore.** Before an allowed file write/delete, each target is probed
  individually against the local git baseline: `yes` (tracked/committable, git
  can restore it), `no` (git-ignored — e.g. `.env.local`, which `git add -A`
  never commits, so git cannot restore it), `unknown` (no baseline or probe
  failed), and `unrecoverable` (tracked but a special layout a standard offline
  command cannot restore: a skip-worktree/sparse-excluded entry, a gitlink
  submodule directory `160000`, or a symlink `120000` pointing outside the
  repo). Targets classified `no` or `unrecoverable` bypass the cooldown skip and
  force exactly one fresh APFS snapshot before the write; the allow audit record
  carries `git=no(n)` for ignored targets and `git=unsafe(n)` for special-layout
  targets. The write is still **allowed, never denied** — zero-intervention is
  unchanged; this only raises snapshot frequency for a file git cannot roll back.
- Advisory-only `warnOnIgnoredDelete` (default `false`): when `true`, also
  `console.warn`s the ignored path(s); otherwise silent.
- `tm_audit` and `tm_status` render the `git=no(n)` and `git=unsafe(n)` counts
  and a `git-unrecoverable targets in recent window` aggregate line.

### Fixed
- **B1: a failed pre-write checkpoint no longer reports a false git `yes`.**
  `commitCheckpoint` now returns `{ ok, reason }` instead of swallowing
  `add`/`commit` errors (locked `index.lock`, read-only `.git`, full disk, a
  rejecting hook). When any checkpoint fails, the gate stops vouching for a
  git restore point, downgrades per-target `yes` to `unknown` in the audit, and
  forces one fresh Time Machine snapshot outside the cooldown window so the
  TM backstop still covers the write; the write itself stays allowed.
- **B2: destructive commands the read whitelist used to pass through.**
  `find -delete`, every `find -exec/-execdir/-ok` that runs a destructive verb
  (rm/rmdir/mv/cp/ln/...), and `fd -x/--exec rm` now classify as `file_write`
  with the starting directory as the target (checkpoint + probe + snapshot).
  Inline interpreters fail closed to `unknown` (deny) instead of riding
  `read`/`local_exec`: `perl -e/-E` catches `unlink` (bare, `q()`/`qq()`),
  `system(...)`, `qx`, backticks, and pipe-opener `open`, including the
  space-less `perl -e'...'` form; `ruby -e` catches `File.unlink/delete`,
  `FileUtils.rm/rm_f/rm_r/rm_rf`, `File.rmdir`, `Dir.rmdir`, and backticks.
  Read-only `find -name/-type/-exec cat`, `perl -ne`/`perl print`, `ruby puts`,
  and a plain `fd` listing are unaffected.
- **B3: deletion hidden behind an interpreter wrapper.** A shell script carried
  by `find -exec/-execdir sh|bash|dash|zsh -c '...'` / `fd -x bash -c '...'`
  that itself calls `rm/rmdir/unlink/mv/...` now fails closed to `unknown` (the
  in-script target cannot be resolved statically). Inline interpreters also catch
  `Dir.delete`, `Kernel.system`/`Kernel.exec`, call-form `system`/`exec(...)`, and
  the merged `ruby -ne` cluster; a read-only `sh -c 'echo'` wrapper stays
  allowed. The quoted-block fallback runs only on an inline flag, and `system`
  matches call forms (`system(`/`system "`)` rather than the bare word, so a
  benign `ruby script.rb 'a system path'` or a `"system"` string is not denied.
  Remaining non-deletion rewrites (perl bare-word write `open(F,">")`,
  `perl -pi` in-place edit) are covered by the default snapshot net and tracked
  as a minor backlog item.
- **B4: absolute-path / variable interpreter wrappers.** The wrapped-shell
  detector skips `env` at any absolute path (`/usr/bin/env bash`) and
  basename-normalizes the interpreter token, so `/bin/sh`, `/bin/bash`,
  `/bin/dash`, `/usr/local/bin/zsh`, `tcsh`, and `/usr/bin/env /bin/sh` behind
  `-exec` are caught the same as a bare `sh`; an unresolved variable shell
  (`"$SHELL" -c '...'`) fails closed because the interpreter cannot be proven
  safe. `FileUtils` matching is narrowed to destructive methods
  (`rm/rm_f/rm_r/rm_rf/remove_entry/remove_dir/rmdir`), so
  `mkdir_p/cp/chmod/cd` no longer hard-deny.
- **B5: deletion nested one layer deeper inside the wrapped shell body.** The
  `-exec` wrapper now reads only the quoted script that follows `-c`, and treats
  a non-resolvable inner deletion signal as fail-closed `unknown`: an inner
  `find -delete`, another interpreter `-c/-e` (e.g. `python3 -c os.remove`),
  `env -i <shell>` options before the interpreter, and a backtick/`$(`
  substituted interpreter (`` `which sh` ``) can no longer ride `read`. A
  read-only `sh -c 'echo'` wrapper stays allowed. `system` call matching splits
  into `system(` and `system "arg"` so a benign trailing quote such as
  `puts "operating system"` is not denied.
- **B6: env variable assignments before the interpreter.** `env FOO=bar /bin/sh`
  and `env -i PATH=/bin /bin/sh` behind `-exec`/`-x` no longer mis-locate the
  interpreter at the `NAME=value` token; assignment tokens are skipped alongside
  `env` and its options, so these fail closed to `unknown`. The wrapper body
  heuristic is also narrowed: a bare command substitution (`$(...)`, backticks)
  or an inner interpreter flag only fails closed when the body carries a real
  delete signal, so read-only `$(basename)`, `$(wc -l)`, and a read-only inner
  `python3 -c print` / `ruby -e puts` stay allowed.
- **B7: inner interpreter delete-API completeness.** An inner `node -e` /
  `node --eval` calling `fs.rmSync`, and an inner `ruby -e` calling
  `FileUtils.rm_rf`/`FileUtils.rm`, inside a `-exec` shell, now fail closed.
  The bare `\bremove\b` match is replaced by receiver-anchored FS delete APIs
  (`os.remove`, `.unlink(Sync)`, `.rmSync`, `.rmdirSync`, `FileUtils.rm`,
  `File/Dir.delete`, `shutil.rmtree`), so a list `.remove()` and the word
  "remove" in a string stay allowed.
- **B8: perl `File::Path::remove_tree`.** The modern recursive-deletion name
  `remove_tree` (alongside the legacy `rmtree`) now fails closed in both the
  direct inline detector and the find-exec shell body.
- **B9: ruby `FileUtils.remove_dir` inside a find-exec shell, plus a shared
  delete-API surface.** The direct inline detector and the find-exec shell-body
  heuristic previously kept two separate delete-API word lists that drifted
  (B8 `remove_tree`, B9 `remove_dir` were caught by one but missed by the
  other). They now match a single `DELETE_API_SURFACE`, so adding a delete API
  covers both channels; `FileUtils.remove_dir` (including the recursive
  `force=true` form) and `FileUtils.remove_entry_secure` fail closed in both.
  The bare `remove_dir`/`remove_entry` branches carry word boundaries so helper
  identifiers that merely contain the substring (e.g. `my_remove_dir_helper`,
  `remove_dirname`) stay allowed.
- **G1: network/package install smuggled through a find/fd action rode `read`.**
  The read path never runs the egress scan, so `find -exec sh -c 'curl …'`,
  `fd -x wget …`, an env-prefixed `/bin/sh` wrapper, an inner inline
  `python3 -c urllib`/`node -e fetch`, a package install in the wrapper, and a
  direct `git push`/`pip install` as the action verb all classified as `read`
  with no deny, audit, checkpoint, or snapshot. The find/fd branch now fails
  closed to `unknown` on a network verb, a git remote subcommand, a package
  manager install/add/update/download/publish/uninstall, or an inline interpreter
  network call inside the wrapped shell. It fails closed to `unknown` (not
  `network`) so a `denyNetwork:false` override cannot resurrect it. A plain
  listing, `-exec cat/grep`, `sh -c 'echo'`, and a wrapped local `git log` stay
  allowed.
- **G2: `importlib.import_module` deletion/egress rode `local_exec`.** The
  dynamic-import scan only recognized `__import__('…')`; `importlib.import_module`,
  `import importlib as m; m.import_module(…)`, and `from importlib import
  import_module` were treated as clean local exec, so a module fetched for
  `os.remove`/`shutil.rmtree` or `urllib.request.urlopen` ran without a checkpoint
  or probe. These now mark the inline code unverifiable and fail closed to
  `unknown`, matching `__import__`; a plain `import importlib` with no call stays
  allowed.
- **G3: an interpreter run directly as the find/fd action verb, or inline in the
  wrapped shell / one nested layer, rode `read`.** `find -exec perl -e unlink`,
  `-exec ruby -e File.unlink/delete`, and `-exec python3 -c os.remove/shutil.rmtree`
  deleted files with no checkpoint; `-exec python3 -c urlopen`, `-exec node -e
  fetch`, `-exec ruby -rnet/http Net::HTTP.get`, `-exec perl -MLWP::UserAgent get`,
  wrapped `node -e require("http"/"net")`, `perl -MLWP::Simple get`,
  `ruby Net::HTTP.get`, and a nested `sh -c 'sh -c "curl …"'` reached the network
  with no deny or egress scan. The find/fd branch now extracts the inline code from
  a direct interpreter verb (perl/ruby/python/node) and from the wrapped shell body,
  applies the shared delete surface and the inline egress API set, peels one nested
  sh/bash -c layer, and fails closed to `unknown`. A plain `python3 -c print`,
  `node -e console.log`, a benign `ruby puts`, and a nested `echo` stay allowed.
- **G4: network capability carried on a load flag or launched through a
  subprocess shell-out rode `read`.** A direct perl `-MLWP::Simple -e get/getstore`,
  `-MLWP::UserAgent -e get`, `-MIO::Socket::INET`, a ruby `-ropen-uri open()`, a
  python `subprocess.run(['curl',…])` / `shell=True`, and a node
  `child_process.spawn('curl',…)` reached the network with no deny or egress scan,
  because the module name lived on the `-M`/`-r` flag (outside the extracted code
  body) or behind a subprocess call. The find/fd branch now inspects the perl
  `-M`/`-m` and ruby `-r` load flags against a network-module set, recognizes
  IO::Socket and open-uri in the body, and fails closed on a subprocess list /
  `shell=True` or child_process spawn/execFile that launches a network command. A
  local `-Mstrict`/`-rjson` flag and a non-network argv (`subprocess.run(['ls'])`)
  stay allowed. Three-plus nested `sh -c` layers remain outside the single peel
  disclosed for G3.
- **G5/G6: direct-exec launchers inside a find action rode `read`.** A python
  `os.execv/execvp/execvpe/posix_spawn`, the variadic `os.execl/execle/execlp/
  execlpe` family, and `os.popen('curl …')`, plus a node
  `child_process.fork/execSync/spawnSync/execFileSync('curl',…)`, reached the
  network from a find action even though the plain command path already denied
  them; the shell-out launcher list only covered `subprocess.*` and the async node
  spawn/execFile/exec. The find/fd shell-out set now matches the whole `os.exec*`
  family, `posix_spawn`, and `popen`, together with the node `fork` and `*Sync`
  launchers, triggered only when the literal first argument / command string names
  a network program; when nested quotes truncate the extracted code body the whole
  action falls back to the same shell-out scan. `os.execvp('ls')`,
  `os.execl('/bin/ls')`, `os.popen('ls')`, and `spawnSync('ls')` stay allowed; a
  network verb mentioned only in an interpreter comment or string (e.g. a python
  `-c` note about curl) no longer trips the bare-verb scan, which now applies only
  to a real `sh`/`bash` wrapper.
- **G7: `subprocess.getoutput` / `getstatusoutput` rode `read` inside a find
  action.** Both convenience functions run a shell command string and reached the
  network from a find action even though the plain command path already denied
  them; the shell-out list covered `run/Popen/call/check_call/check_output` but not
  these two. The find/fd shell-out set now also matches `getoutput` /
  `getstatusoutput`, triggered only when the command string names a network program;
  `getoutput('ls -la')` stays allowed.
- **G8: a bare perl `-M`/`-m` or ruby `-r` network module load flag rode
  `read`/`local_exec` outside a find action.** The module-flag egress check only ran
  inside the find/fd `-exec` branch, so a direct `perl -MLWP::Simple -e get(...)`,
  `perl -MIO::Socket::INET`, `perl -M=LWP::UserAgent`, `ruby -ropen-uri`, or
  `ruby -rsocket` was classified read-only/local and actually reached the network.
  The load-flag check now also runs on the plain perl (read) and ruby
  (local_exec) paths; a non-network local flag (`-Mstrict`, `-MDigest::MD5`,
  `-rdate`) stays allowed.
- **G8-B1: a zero-argument env flag swallowed the interpreter.** The env wrapper
  tokenizer treated every short flag as taking an optional argument, so
  `env -i perl -MLWP::Simple …`, `env -0 …`, clustered `env -iv …`, and the ruby
  equivalent consumed `perl`/`ruby` as a phantom option argument; the remnant
  hit the unconditional `env help/flag` allow and the network module egressed.
  Only argument-taking options (`-u NAME`, `-C DIR`, `--unset`, `--chdir`, …)
  consume the next token; zero-argument flags (`-i`/`--ignore-environment`,
  `-0`/`--null`, clusters) strip themselves and recurse into the surviving
  command, so a benign `env -i ls` / `env -i perl -Mstrict` still stays allowed.
- **G8-B2: a shell-quoted module token was not parsed.** `perl -M'LWP::Simple'`,
  `perl -M"LWP::Simple"`, `perl -M='LWP::Simple'`, `ruby -r'socket'`, and
  `ruby -r"socket"` were allowed because the flag regex's module character
  class excluded the surrounding quote; the shell strips the quote at execution
  and the module loads. Module extraction now tolerates and removes an optional
  enclosing quote pair, on both the plain and find/fd paths; `perl -M'strict'`
  stays allowed.
- **G8-B3: an attached value on a value-taking env short letter collapsed to a
  bare read.** The env tokenizer only recognized separate-argument `-C DIR` /
  `-u NAME` and pure letter clusters, so the attached forms `env -C/ …`,
  `env -C// …`, in-cluster `env -iC/ …`, and the ruby `-C/ … -rsocket/
  -ropen-uri` variant broke out of the strip loop; the residual collapsed to a
  bare `perl`/`ruby` read/local_exec and physically egressed. An attached value
  on `C` (chdir) or `u` (unset) — `-C<dir>`, `-u<name>`, `-iC<dir>` — now
  strips with its value and the surviving command is re-classified; benign
  `env -C/ perl -Mstrict` and `env -C/ ls` stay allowed.
- **L5-B: `command`, `time`, and absolute-path `env` prefixes failed open to a
  bare read.** The builtin allow-block returned `read` for `command`/`time`
  after only an eval/exec special case, and the env unwrapper matched only a
  leading `env` token, so `command curl …`, `time pip install …`,
  `command git push`, `/usr/bin/env curl`, and `/bin/env wget` were allowed
  with no egress scan, checkpoint, probe, or snapshot; the same prefixes hid a
  protected-cwd deletion (`command rm`, `time rm`, `/usr/bin/env rm`) from the
  rollback net. `command`/`builtin`/`time` now strip the prefix and re-classify
  the tail (`command -v/-V` query flags stay read); an absolute-path env launcher
  (`/usr/bin/env`, `/bin/env`, `/usr/env`) normalizes to bare `env` and goes
  through the existing env unwrapper. Benign `time ls`, `command -v ls`,
  `/usr/bin/env ls`, and `type ls` stay allowed.

### Notes
- No new deny surface; the default decision is unchanged. Setting
  `requireGitBaseline: false` disables this probe and its forced snapshot too.
- Backlog (not in this release): large-batch `ls-files` over stdin (ARG_MAX),
  dangling-symlink strict `unknown`, audit path-form normalization; broader
  perl/ruby network-library coverage (`HTTP::Tiny`, `Net::FTP`, `LWP::Protocol`,
  `net/ftp`, `pty.spawn`) that is allowed identically on the
  plain command path and inside a find action, alongside the asyncio
  `create_subprocess_exec` / `create_subprocess_shell` helpers, all allowed
  identically on both paths and to be widened together with the shared
  scan-scripts language table.

### Test
- 501 tests pass / 0 fail; peer matrix 19/19; pack audit clean; real-machine
  APFS drill verified end to end (one forced snapshot on an ignored delete,
  zero extra snapshot on a tracked delete inside cooldown), independently
  re-run and rechecked. B1/B2/B3/B4/B5 covered by fault-injection cases for a
  failed checkpoint and destructive find/fd/perl/ruby classification (incl.
  round-3 residuals: perl -E/q()/system/qx/backticks, ruby FileUtils.rm_rf,
  find -ok/multi-exec, fd -x; round-4 B3 wrappers: find -exec sh/bash -c 'rm',
  ruby Dir.delete/Kernel.system/-ne, perl exec; round-5 B4: /bin/sh, env
  /bin/sh, "$SHELL", /usr/bin/env bash, dash/zsh/tcsh, and FileUtils
  narrowing; round-6 B5: inner find -delete, inner python3 -c os.remove,
  env -i shell, backtick-substituted shell, and the system trailing-quote
  false-positive control; round-7 B6: env NAME=value/PATH assignments, fd -x
  env, and read-only $(basename)/$(wc -l)/inner print benign controls;
  round-8 B7: inner node -e/--eval rmSync, inner ruby FileUtils.rm_rf, and the
  list .remove()/"remove" string benign controls; round-9 B8: perl File::Path
  remove_tree direct and find-exec body; round-10 B9: ruby FileUtils.remove_dir
  and remove_entry_secure direct/find body under the shared delete surface, with
  word-boundary controls for remove_dir/remove_entry substring identifiers;
  G1: find/fd wrapped and direct curl/wget/pip-install/git-remote fail closed
  with benign listing/`sh -c echo`/wrapped `git log`/grep controls; G2: all
  four importlib forms fail unverifiable with a plain `import importlib`
  control; G3: direct-interpreter-verb inline delete/egress (perl unlink, ruby
  File.unlink/delete, python os.remove/rmtree/urlopen, node fetch, ruby
  Net::HTTP, perl LWP), wrapped require(http/net)/LWP::Simple/Net::HTTP, and a
  nested sh/bash -c layer fail closed, with benign print/console.log/puts/echo
  controls; G4: perl -MLWP::Simple/UserAgent and -MIO::Socket::INET load flags,
  ruby -ropen-uri, python subprocess list/shell=True, and node child_process
  spawn/execFile launchers fail closed, with benign -Mstrict/-rjson and
  subprocess(['ls'])/spawn('ls') controls; G5/G6: the whole python os.exec* family,
  posix_spawn, popen (incl. inner-double-quote form), and node fork/execSync/
  spawnSync/execFileSync network launchers fail closed, with benign
  os.execvp('ls')/execl('/bin/ls')/popen('ls')/spawnSync('ls') controls; G7:
  subprocess.getoutput/getstatusoutput network command strings fail closed, with a
  benign getoutput('ls -la') control; G8: bare perl -MLWP::Simple, -MIO::Socket::INET,
  -M=LWP::UserAgent and ruby -ropen-uri/-rsocket fail closed as network, with benign
  -Mstrict/-MDigest::MD5/-rdate controls; G8-B1: env -i/-0/-iv/--ignore-environment
  and env -u/-C network module loads fail closed, with benign env -i ls /
  env -i perl -Mstrict controls; G8-B2: quoted perl -M'LWP::Simple'/-M"LWP::Simple"/
  -M='LWP::Simple' and ruby -r'socket'/ -r"socket" fail closed on both plain and
  find paths, with benign perl -M'strict' control; G8-B3: attached env chdir/
  unset values env -C/, env -C//, env -iC/, env -C/tmp, env -C/ ruby -rsocket/
  -ropen-uri fail closed as network, with benign env -C/ perl -Mstrict and
  env -C/ ls controls).
- Isolated real-host process smoke (separate profile/port/cwd, production host
  untouched): read-only allowed, recoverable-write checkpointed+allowed, and a
  sensitive read force-blocked inside the harness; independently re-reviewed
  (PASS, no blockers). The network/system deny branches share the same
  `decide()`/short-circuit and are covered by unit tests plus the isolated
  delete/restore drill; a live network/system block sample is deferred to a
  future isolated turn.

## [0.2.7] - 2026-10-14

### Keep-all 定稿（0.2.6 废弃说明）
- **0.2.6（npm 已发布版）为有界默认版，已废弃（deprecated）**：npm 0.2.6 发布于
  keep-all 定稿前，审计日志默认 10MiB 轮转、物理删最老代——与最终拍板相反。
  **请升级 0.2.7**；`npm view dsh-tm-guard deprecated` 可看到废弃提示。
- **审计日志默认保留全部（keep-all）随 0.2.7 定稿**：默认 `auditMaxBytes: 0`——
  不轮转、不生成任何 `.N` 代、记录全量保留；轮转为 opt-in（配置 `auditMaxBytes` 启用，
  `auditRetainFiles` 控制代数，`auditTotalMaxBytes` 设硬顶）。基线报告版本 `3`。
- **市场措辞最终形态**：README/description 明确"写操作自动放行并**自动打快照**
  （本地 git 基线 / Time Machine）"、"审计日志默认保留全部，可配置启用**自动清理
  最旧审计记录**"——无参数名/术语噪音，参数细节见正文 Configuration 与 § Audit log
  rotation。

### Fixed / Test
- **真机 TM 测试断言双布局**：回滚源接受外部盘 `.previous` 完成备份或本地快照树
  （`Backups.backupdb`）任一合法 TM 源，对齐 `src/tm.ts` 既有枚举+最新优先行为
  （`src/tm.ts` 零改动）。
- 门禁：300/300 测试、verify:fast exit 0（peer 19/19、18 files byte-identical）。

## [0.2.6] - 2026-10-14

> ⚠️ **废弃**：npm 0.2.6 为有界默认版（审计默认 10MiB 轮转、物理删最老代），
> 与 keep-all 定稿相反。请使用 **0.2.7**（本条目内容为发布时的代码状态，随 0.2.7
> 的 keep-all 反转在下方 [0.2.7] 描述）。

### Disclosure & hardening (review-gap fill)
- **auditMaxBytes:0 关闭轮转契约补测**：`auditMaxBytes: 0`（及负值）短路
  轮转（`maybeRotate()` 返回 false、`record()` 永不触发轮转、不生成任何 `.N` 代）。
  **0 现为默认值**——0.2.6 定稿将默认反转为保留全部（见下方 Changed）。
- **基线报告版本化重生成（存量升级用户可见披露）**：报告此前"存在即跳过"，
  0.2.5 老用户升级后永远看不到 §6 新增的审计保留窗口披露。报告现在带 schema 版本
  （`报告版本 | 3 |`），版本不匹配自动重新生成；稳态成本仍是一次 `existsSync` +
  ~512B 头部读。补 2 条测试（旧报告重生成 / 当前版本不重写）。
- **轮转日志按实际删除区分措辞**：此前每次轮转都打印 "physically deleted"，
  但前 `retainFiles` 次轮转实际没有删除任何文件（窗口未满）。`RotateInfo` 新增
  `evicted` 计数，日志改为：未满窗口时明说 "no file evicted yet — retention window
  just shifted"，真删除时报告 "physically deleted N generation(s)"。补 evicted 两条测试（窗口驱逐 evicted=1、总字节顶 backstop 删除计入 evicted）。

### Fixed (edges promised in 0.2.5)
- **存量边界 1 修复（temp 前缀穿越）**：写门控的 temp 豁免现在与敏感读/写保护
  使用同一规范化（`normalizeForMatch` 折叠 `//`、`.`、`..` 并 lowercase）。
  `echo x > /tmp/../etc/evil.txt` 之前被按 temp 放行（实际落点在 `/tmp` 之外），
  现在正确解析为 `/etc/evil.txt` → 非 temp、非保护 → BLOCKED。补穿越单测。
- **存量边界 2 修复（curl 捆绑短选项）**：curl 判定新增短选项簇展开
  （`-sLk` → `-s -L -k`），`curl -sLk -o a …` / `-sLd x=y` / `-sLH "X:y"` 中的
  `-k`/`-d`/`-H` 不再被捆绑隐藏 → 恢复 network/deny（不再降级为 file_write）。
- **误拦修复（curl -o 分离值提取）**：`curl -o /tmp/x https://…` 的下载目标路径
  之前提取为空（temp 豁免不触发 → 合法下载被 BLOCKED）；现在提取 `-o/--output`
  分离值，合法 `/tmp` 下载恢复 temp 豁免放行。
- **回归封口（curl -K/--config 配置注入）**：独立对抗复查发现 `-K/--config`
  配置文件注入可携带 `-k/-d/-H/--output` 任意参数（配置内容 curl 真实执行）；
  `-K`/`--config` 已加入危险 flag 表 → `curl -K cfg / -K - / -Kcfg` 一律
  network/deny（不再降级为只读下载）。
- **误拦封口（curl -o 粘值误拆）**：`-o` 是带参短选项，`curl -oout`/`-odata`
  是「选项+文件名」而非 flag 簇——簇展开对 `-o` 开头的粘值不展开，避免从
  文件名拆出虚构的 `-u`/`-d` 等 blocked flag 把合法下载误判为 network。
- **放行封口（危险短选项任意位置）**：危险短选项识别改为 **token 级任意位置**
  ——危险字母前粘良性簇前缀（`-sHX:y`、`-sLdsecret=1`、`-suadmin:pw`、
  `-sFkey=@f`、`-sehttp://r`、`-sK./cfg`、`-sk./x`、`-XPOST`）同样
  network/deny（含 `-K` 配置注入与 `-k` TLS 绕过形态）；**引号整体包裹的
  选项**（`"-HX:y"`、`"--insecure"`、`"--config"`）检测前统一剥引号，短/长
  选项均不因引号逃逸。`-o` 在任意位置（token 首位或簇中段）均视为带参选项、
  其余为本地文件名（`-oT`/`-odata`/`-sodata`/`-soxH:y`），不参与危险判定、
  不误拦合法下载。分隔/粘连/簇内/任意前缀/引号包裹形态全部 network/deny。

### Changed
- **审计日志默认反转为保留全部（0.2.6 定稿）**：默认 `auditMaxBytes: 0`——不轮转、
  完整留痕（磁盘无界增长由用户自行管理，README Limitations 已如实披露）；有界轮转
  改为 **opt-in**（显式设 `auditMaxBytes` + `auditRetainFiles`）。同步反转 README
  开头段/配置表/轮转章节/Limitations、npm description、基线报告 §6
  （`报告版本 | 3 |`，升级用户自动重生成）、轮转日志文案
  （"rotation is opt-in; default keeps all"）。
- **审计轮转披露补强（B1/B2/O1/O2）**——轮转对用户数据保留有实质影响（窗口外
  最老代被物理删除、不可恢复），披露从"深渠道"补齐到"用户必经渠道"：
  - 运行时轮转日志点明后果：`audit rotated → .1; oldest generation beyond N
    retained (~X MiB/file, Y MiB cap) physically deleted — forensics reach back
    only this far (rotation is opt-in; default keeps all)`（之前只说
    rotated/retained，没说删除与取证窗口；无宿主 logger 时回退 console 同款文案）。
  - 首次基线报告第 6 节披露本机审计数据保留事实（0.2.6 起默认保留全部；显式配置
    才启用有界轮转；窗口满后最老代物理删除不可恢复；看当前窗口的方法）——把深
    README 事实落到用户最可能打开的持久产物。
  - README § Limitations 更新为 **The audit log keeps everything by default
    (since 0.2.6)** 条目（与其它 since 0.2.5/0.2.6 条目同格式，链接 § Audit log
    rotation）。
  - npm/market 包描述（description）同步为：审计默认保留全部、可选启用
    有界轮转——命中安装前唯一几乎必读的渠道。

## [0.2.5] - 2026-10-13

### Security (important)
- **解释器内联代码全链进危险网（R10–R15）**。十五轮独立对抗复核驱动下的
  allow 侧封口，全部为真实 fail-open 修复：
  - 版本化/ABI 解释器名（`python3.12`、`python3.12m/t/d`、`pypy3`、
    `-dbg`）与裸名共享 `-c` 内联代码的危险网与敏感路径扫描，不再因名单
    缺字面量而漏（R10/R11）。
  - `uv run <解释器> -c "<危险码>"` 递归进入解释器危险网：`python`/`node`/
    `ruby`/`bash` 等包装均不再整体放行（R12/R13）。
  - uv flag 按真实语法 token 化：布尔 flag（`--no-sync/--frozen/--locked/
    --offline/--no-dev/--no-project` 等）不再吞掉解释器名；`--x=y`、`-p 3.12`、
    `--` 分隔符全部正确处理；`uv run <伪造解释器名>` fail-closed（R13 阻断）。
  - `denyReadPaths`（敏感路径 forceDeny）沿全部递归边界透传：uv、bash -c、
    xargs、nohup/env/管道/子 shell/裸赋值前缀，`-c` 代码内读
    `.ssh/id_rsa` 等一律 forceDeny（R13/R14 阻断 + W1）。
  - 转义感知引号提取：`bash -c "python3 -c \"…\""` 双层嵌套不再被 `\"`
    截断而漏敏感扫描。
  - 仓库卫生：文档与源码清除本机用户名路径，host 矩阵脚本移出版本库，
    dsh 复核工作目录 ignore（发布物隐私净化延续）。

### Added
- **First-run safety baseline report (U-27)**. The first `apply()` in a
  workspace writes `.tm-guard/baseline-report.md` and prints a one-line pointer
  to it. The report probes *this* machine — TM destination and health, the
  effective writable scope, whether `git` is on PATH and the directory is a work
  tree, the effective `denyReadPaths` count and merge semantics, the platform
  mode — and closes with the residual risks from README § Limitations, so the
  honest boundaries are facts on the user's machine rather than a README section
  they may never scroll to. Previously `tm_status` was the only source of these
  facts, it had to be asked, and it left nothing behind.
  - **First run is detected by the absence of the file**, not by a flag in
    `state.json`: self-describing, survives a wiped state file, and lets a user
    regenerate by deleting the report. Later `apply()`s cost one `existsSync`.
  - **Strictly read-only, and it says so.** The git probe is `git rev-parse`
    and stops — it does **not** call `ensureGitBaseline` (which runs `git init`
    + a baseline commit) during plugin load. The report states that the baseline
    is created lazily at the first write. No snapshot, no config change.
  - **Published synchronously.** The report exists when `apply()` returns; the
    (async) tmutil section is filled in afterwards and renders as an explicit
    "unknown — check `tm_status`" until it lands, never as a false "configured".
  - **Never fatal**: an unwritable report degrades to a `console.warn` and the
    gate still loads (a display artifact never stops the safety mechanism).
  - `tm_status` 【Data sources】 now echoes the report path so it is discoverable
    from the diagnostic tool. New `src/baseline-report.ts`; new
    `probeGitSync` in `src/git.ts` (sync, read-only, test-seamed).

### Changed
- **`autoApprove` risk made explicit (U-25)**. `autoApprove` defaults to `true`,
  which means the plugin answers DSH approval prompts on the user's behalf; its
  safety depends on this plugin's `prepend` registration order relative to any
  other permission plugin. `apply()` now prints a startup warning stating this,
  with a README pointer. A second warning fires for the combination
  `failClosed=false` + `autoApprove=true`, which leaves no human confirmation
  step and no rollback gate. No behaviour change — announcements only.
- **Audit log rotation (new default behaviour)**. `audit.jsonl` now rotates at
  10 MiB, keeps 5 generations, total ≈ 50 MiB (100 MiB hard cap), with a
  cross-process lock. **The oldest generation is physically deleted once the
  retained window is full** — rollback/forensics reach back only as far as the
  window. This replaces 0.2.4's unbounded log, so the audit can never silently
  fill the disk (which would break the write path rollback depends on). Tune
  via `auditMaxBytes`/`auditRetainFiles`/`auditTotalMaxBytes`; set
  `auditMaxBytes: 0` to disable rotation entirely. See README § Audit log
  rotation.

### Known UX notes（发布说明，非缺陷）
- **解释器内联代码里再包本地开发命令会被拦（R15 起新增 deny 面）**：
  `python3 -c "import subprocess; subprocess.run(['npm','test'])"`、
  `node -e "execFileSync('git',['status'])"` 这类写法会按
  package/vcs_remote/unknown 类别拒绝——请**直接运行** `npm test`/`git status`/
  `cargo test`/`go run` 等命令，或写成脚本文件执行（`node x.js`/`python x.py`
  文件形态不受内联码网限制）。直接形式不受影响。
- **`uv run --with <pkg> script.py` / `--with-requirements` 按包操作拒绝**：
  属于既有"包操作默认拒绝"立场（profile 定向放行即可）；可先 `uv sync` 再
  `uv run`，或去掉 `--with` 直接运行。`--with` 精确 token 化留待下个版本。
- 上述均为安全方向的收紧，被拦命令不会执行。真实生产语料回放显示内联
  解释器写法（`python/node -c/-e`）会大幅收紧，具体踩不踩中取决于内联码
  里是否出现高危 import/原语——请以内联码改写指引为准，而非一个固定
  百分比（既有 "1–3%" 估算无干净语料支撑，已撤回）。
- **audit 自动轮转（升级须知）**：默认 10MiB/5 代/100MiB，保留窗口填满后
  最旧审计会被**物理删除**——若你需要更长回滚/取证历史，用
  `auditMaxBytes`/`auditRetainFiles` 调大窗口，或 `auditMaxBytes: 0` 完全
  关闭轮转（回到无界增长）。
- **已知边界**：纯 socket 外联（`socket.create_connection(...)`，无 URL
  字面量）静态扫描不识别；0.2.5 起版本化解释器名（`python3.12`/`pypy3`）
  与裸名共享此边界（非回归，两版一致）。高需求用户可从可信工具移除内联
  解释器，或配出口防火墙（见 README § Limitations）。
- **存量边界 1（temp 前缀未规范化）**：写门控的 temp 豁免对**未规范化的
  `/tmp/../` 前缀**误判——`echo x > /tmp/../etc/evil.txt` 会按 temp 放行，
  而 OS 实际落点在 `/tmp` 之外。0.2.4 行为相同（非 0.2.5 回归），且外层
  沙箱/git-net 实测兜底；计划 0.2.6 让 temp 判定与受保护路径判定使用同一
  规范化逻辑并补穿越单测。
- **存量边界 2（curl 捆绑短选项）**：curl 只读下载的危险 flag 以**独立
  token** 匹配，`curl -sLk -o a https://…`、`-sLd x=y`（POST body）、
  `-sLH "X:y"`（任意头）等捆绑短选项可绕过检测、被降级为 file_write 判定
  （受保护路径/`/tmp` 下会放行落地，但远端内容不执行、仍受写门控+快照
  约束）。0.2.4 行为相同（非回归）；计划 0.2.6 短选项簇展开解析。

## [0.2.4] - 2026-10-03

### Changed
- **发布物隐私净化**：清除包内所有本机用户名路径——源码注释与 README
  文档示例路径统一中性化为 \`/Users/alice\`；测试文件改用 os.homedir()
  动态构造（无本机用户名硬编码）。无代码逻辑变更。

## [0.2.3] - 2026-10-02

### Security (important)
- **Sensitive-read bypass closed** — `dd` input operands (`if=`) were never
  extracted as read paths (mistaken for env assignments), so `dd if=~/.ssh/id_rsa
  of=<writable>/stolen.key` exfiltrated keys/credentials in one command. `if=`
  now feeds the read-side denyReadPaths check; `of=` (previously never
  extracted either) now feeds write-path protection. Found by independent
  review; regression-covered.
- **Write-side `..` escape closed** — `isPathProtected` used raw prefix
  matching, so `<protected>/../secrets.txt` was treated as protected and the
  write was allowed (no rollback coverage, outside the writable scope). The
  write side now shares the same normalization as the read side (`..`, `//`,
  case folding). Relative `protectedPaths` (e.g. `"."`) are resolved against
  cwd first — previously they collapsed to `/` and silently widened the
  writable scope to the whole disk.
- **Glued-flag bypass closed** — `--flag=value` tokens were dropped whole, so
  `grep --file=~/.ssh/id_rsa` / `sort --output=~/.ssh/x` bypassed both read and
  write checks. Path-like glued values are now extracted on the read side
  (generic) and on the write side (write-typed flags: `--output/--out/-o/
  --target/--dest/--destination/--outfile/--output-file/--target-directory/
  --dest-dir/--destination-directory/--output-directory`). Read-typed flags
  (`--files-from`, `--from-file`) deliberately stay read-side only, so
  legitimate in-scope writes are not false-denied.
- **Tool-arg key-name gap closed** — `classifyToolCall` only recognized a
  single `path`-family key, so `filePath`, `paths[]`/`files[]` arrays, and
  `pattern`/`glob` fields bypassed sensitive-path checks. All plausible
  path/pattern keys (including arrays) are now collected and checked.

### Changed
- Config hardening: array/bool/number fields tolerate wrong types instead of
  crashing or silently flipping policy (`normalizeArray/Bool/Number`); empty
  `protectedPaths` now emits an explicit warning (it means *every* write is
  denied).
- `export DEFAULT_CONFIG` for programmatic consumers and tests.
- `ensureGitBaseline` cache now maps dir → real repo root (first-call and
  cache-hit results agree).
- Scan-scripts recursion depth quota fixed (depth now increments; MAX_DEPTH /
  MAX_HITS / MAX_FILES_TOTAL enforced).
- README peer range corrected to the four-segment range matching
  package.json; `test-readme.mts` now asserts README↔package.json verbatim
  consistency.

### Added
- Test suite grown to 205 tests (97.9% coverage): classifier fuzz (400 random
  commands), decide truth table (104 combos), sensitive-path variant matrix,
  scan-scripts quota + egress fuzz, real Time Machine integration, real-git
  rollback drill, config-fault/concurrency, perf storm (sub-millisecond),
  README consistency, and bypass-regression suites (M1/M2/M3/S1/R1/R2/R1b).
- 3-host end-to-end matrix (dsh 0.1.7-rc.2 / 0.2.0-rc.1 / 0.2.0-rc.2) and
  production-profile real-environment install verification.

### Known limitations (honest)
- Write-typed flag handling is a curated allow-list; new write flags (or
  exotic variants) must be reviewed and added. Read-side path extraction is
  heuristic, not a parser. Static analysis can still miss runtime-constructed
  paths inside interpreter `-c/-e` code; `denyNetwork` egress blocking is the
  backstop.

## [0.2.2] - 2026-10-01

### Fixed
- **peer 兼容缺口（重要）**：0.2.0 的三段式声明 `>=0.1.0-rc.1 <0.1.0 || >=0.1.2-0 <0.2.0-0 || >=0.2.0-0 <0.3.0-0` 只覆盖了 0.1.0-rc.1 与 0.1.2-rc.1，**漏掉了 dsh 0.1.0/0.1.1 正式版**（段 1 上界 `<0.1.0` 排除 stable，段 2 下界 `>=0.1.2-0` 又把 0.1.1 挡在门外）。该缺口由新增的 peer 兼容矩阵（`npm run verify:peer`）首跑抓出。
- 修复为四段式：`>=0.1.0-rc.1 <0.1.0 || >=0.1.0 <0.1.2-0 || >=0.1.2-0 <0.2.0-0 || >=0.2.0-0 <0.3.0-0`——覆盖全部 0.1.x（含 stable 0.1.0/0.1.1）+ 全部 0.2.x，排除 0.3.0。矩阵 12/12 全绿（真实 semver 引擎）。

### Added
- **测试机制落地**：`TESTING.md`（分层架构 L0–L6 + 用例注册表）、`RELEASE.md`（发布门禁 checklist）、CI（`.github/workflows/test.yml`，push/PR 自动跑 L0–L3）
- 验证脚本：`verify-peer-matrix.mjs`（L3）、`verify-reproducible-build.mjs`（L1）、`verify-pack-audit.mjs`（L2）；一键门禁 `npm run release:check`

## [0.2.1] - 2026-10-01

### Changed
- 市场体验改进（仅文档/描述/模板，无代码变更）：
  - package.json `description` 增加配置提示：安全默认开箱生效，使用 subagent/workflow/web 需配置 `protectedPaths`/`extraAllowTools`（详见 README）
  - README 顶部新增「Quick Start（2 分钟上手）」：安装 → 验证加载 → 配置保护路径 → 解锁信任工具（含白名单红线警示），并链接 Configuration 章节
  - `cordis.patch.yml` 增加推荐配置模板（注释形式，不改变自动层行为）：示例 `protectedPaths`、`denyReadPaths`、`extraAllowTools` 及开关，供用户复制到 profile 层配置

## [0.2.0] - 2026-10-01

### Changed
- 放宽 peer：`@deepseek-ai/dsh-tools` 改为 `>=0.1.0-rc.1 <0.1.0 || >=0.1.2-0 <0.2.0-0 || >=0.2.0-0 <0.3.0-0`，兼容 dsh 0.1.x（含 0.1.2-rc.1）与 dsh 0.2.0（含 0.2.0-rc.2，排除 0.3.0）。按 npm semver 规则，prerelease 版本必须存在同主次补丁三元组的 prerelease comparator 才会被范围匹配，故分段声明
- 新增 `engines.dsh` 兼容性声明（范围同上）
- cordis 保持 `>=4.0.0`（dsh 0.2 仍在 cordis 4.x 线）

## [0.1.1] - 2026-09-19

### Fixed
- 修正 README 中 GitHub 仓库链接的用户名（从 bk5k27n8g8-code 改为 ChaoJie0）

## [0.1.0] - 2026-09-19

### Added
- 首次发布
- 权限门控：自动放行可回滚操作，拦截不可逆操作
- 本地 git 基线快照：写文件前自动 commit
- Time Machine 兜底回退：非 git 目录用 tm_rollback
- 审计日志：记录所有放行/拦截决策
- 系统提示注入：告诉 Agent 权限边界和回退工作流
- 默认拦截敏感路径读取（~/.ssh、~/.aws、Keychains 等）
