// 0.3.0 strict literal grammar (L5-b r3 → user decision "option 1").
//
// Any runtime construct that is not a whitelisted expansion fails closed at the
// shell face, regardless of which verb consumes it, whether the binary is
// absolute, or which category the verb would otherwise land in. These are the
// exact commands the r3 reviewer ran against 49daaa7 and got ALLOW.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { classifyBashCommand, decide } from './src/classifier.ts'
// Legacy-gate suite (see test-classifier-edge.mts): pins the literal-path rules.
// The r14 shape allow-list is covered by test-shape-allowlist.mts.
process.env.TM_GUARD_MODE = 'legacy'


const DENY = ['/home/tester/.ssh', '/home/tester/.aws', '/home/tester/.npmrc', '/home/tester/.config']
const verdict = (c: string) => decide(classifyBashCommand(c, DENY), true)
const NPMRC = '/home/tester/.npmrc'

const ATTACKS: Array<[string, string]> = [
  // r3 §3.1: reader verbs that were not on the old list, fed by a substitution
  [`sort $(printf '\\x2fUsers/zero/.npmrc')`, 'sort + printf hex'],
  [`wc -c $(printf '${NPMRC}')`, 'wc + printf'],
  [`uniq $(printf '${NPMRC}')`, 'uniq + printf'],
  [`cut -c1 $(printf '${NPMRC}')`, 'cut + printf'],
  [`file $(printf '${NPMRC}')`, 'file + printf'],
  [`stat $(printf '${NPMRC}')`, 'stat + printf'],
  [`ls $(printf '${NPMRC}')`, 'ls + printf'],
  [`find $(printf '/home/tester') -name .npmrc -maxdepth 1`, 'find + printf'],
  // absolute binaries and wrapper verbs
  [`/bin/cat $'${NPMRC}'`, 'absolute binary + ANSI-C quote'],
  [`/usr/bin/head -n1 $'${NPMRC}'`, 'absolute head + ANSI-C quote'],
  [`env /bin/cat $'${NPMRC}'`, 'env wrapper'],
  [`command /bin/cat $'${NPMRC}'`, 'command builtin wrapper'],
  [`xargs /bin/cat <<< $'${NPMRC}'`, 'xargs + here-string'],
  [`printf '${NPMRC}\\n' | xargs /bin/cat`, 'xargs on a pipe'],
  [`find /tmp -maxdepth 0 -exec /bin/cat $'${NPMRC}' {} \\;`, 'find -exec'],
  // read/write mixed verbs
  [`cp $(printf '${NPMRC}') ./out`, 'cp + substitution source'],
  [`tar -cf out.tar $(printf '${NPMRC}')`, 'tar + substitution source'],
  [`gzip -c $(printf '${NPMRC}') > out.gz`, 'gzip + substitution source'],
  [`install -m 644 $(printf '${NPMRC}') /tmp/x`, 'install + substitution source'],
  [`dd if=$'${NPMRC}' of=/tmp/out`, 'dd + ANSI-C quote'],
  // write destinations
  [`echo hi > $(printf '/tmp/tm-r4')`, 'redirect to substitution'],
  [`echo hi > $'/tmp/tm-r4'`, 'redirect to ANSI-C quote'],
  [`F=/tmp/tm-r4; echo hi > "\${F:?}"`, 'redirect to \${F:?}'],
  [`REF=tm_r4; echo hi > \${!REF}`, 'redirect to \${!REF}'],
  [`A=(/tmp/tm-r4); echo hi > \${A[0]}`, 'redirect to array element'],
  [`echo hi | tee -a $(printf '/tmp/tm-r4')`, 'tee to substitution'],
  // shell and interpreter delivery
  [`bash <<EOF\ncat $(printf '${NPMRC}')\nEOF`, 'unquoted heredoc into bash'],
  [`source $'${NPMRC}'`, 'source + ANSI-C quote'],
  [`. $'${NPMRC}'`, 'dot builtin + ANSI-C quote'],
  [`python3 <<PY\nprint(open('${NPMRC}').read())\nPY`, 'python heredoc literal path'],
  [`python3 <<'PY'\nprint(open('${NPMRC}').read())\nPY`, 'quoted python heredoc literal path'],
  [`sh -c 'cat $(printf "${NPMRC}")'`, 'single-quoted shell payload'],
  [`eval 'cat $HOME/.npmrc'`, 'eval + variable'],
]

const BENIGN: string[] = [
  'echo hi > out.txt',
  'echo "$(date)" > log.txt',
  'sort notes.txt',
  'cat README.md | wc -l',
  'ls -la',
  "find . -name '*.ts'",
  'git status',
  "node <<'JS'\nconsole.log(1)\nJS",
  'cat $(pwd)/a.txt',
  'ls $HOME',
  'echo $(date)',
]

test('strict literal: every r3 attack denies', () => {
  for (const [cmd, name] of ATTACKS) {
    const d = verdict(cmd)
    assert.equal(d.allow, false, `${name} must DENY (got ${d.category})`)
  }
})

test('strict literal: plain commands and quoted interpreter bodies stay allowed', () => {
  for (const cmd of BENIGN) {
    const d = verdict(cmd)
    assert.equal(d.allow, true, `${JSON.stringify(cmd)} must stay ALLOW (got ${d.category})`)
  }
})
