#!/usr/bin/env node
/**
 * eval-pair.mjs — 配对回归：同一命令集分别跑两个版本的分类器，输出逐条 diff。
 *
 * 用法:
 *   node scripts/eval-pair.mjs \
 *     --set docs/eval-set-audit-20261118.jsonl \
 *     --lib-a /tmp/pkg029/package/lib/classifier.js \
 *     --lib-b ./lib/classifier.js \
 *     --out docs/eval-pair-029-0210.md
 *
 * 口径:
 *   - 只比较 bash 命令（payload 以 "bash: " 开头）
 *   - 调用各版本 classifyBashCommand(command, [])，不注入 denyRead 路径
 *   - deny-class = network / process / unknown（不可离线证明安全）
 *   - 变严 = allow-class -> deny-class；变松 = deny-class -> allow-class
 *   - targetPaths 集合变化单独列出（file_write 的路径解析差异）
 */

import { readFileSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { resolve } from 'node:path'

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`)
  if (i < 0) return fallback
  return process.argv[i + 1] ?? fallback
}

const SET = arg('set', 'docs/eval-set-audit-20261118.jsonl')
const LIB_A = arg('lib-a', null)
const LIB_B = arg('lib-b', resolve('lib/classifier.js'))
const OUT = arg('out', null)

if (!LIB_A) {
  console.error('usage: node scripts/eval-pair.mjs --lib-a <old classifier.js> [--lib-b ./lib/classifier.js]')
  process.exit(2)
}

const DENY_CLASSES = new Set(['network', 'process', 'unknown'])
const isDeny = (c) => DENY_CLASSES.has(c)

function loadSet(path) {
  const cmds = []
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const t = line.trim()
    if (!t) continue
    let r
    try { r = JSON.parse(t) } catch { continue }
    if (typeof r.payload === 'string' && r.payload.startsWith('bash: ')) {
      const cmd = r.payload.slice('bash: '.length).trim()
      if (cmd) cmds.push({ id: r.id, cmd, oldDecision: r.decision, oldCategory: r.category })
    }
  }
  return cmds
}

const modA = await import(pathToFileURL(resolve(LIB_A)).href)
const modB = await import(pathToFileURL(resolve(LIB_B)).href)
if (typeof modA.classifyBashCommand !== 'function' || typeof modB.classifyBashCommand !== 'function') {
  console.error('both libs must export classifyBashCommand')
  process.exit(2)
}

function classify(mod, cmd) {
  try {
    const r = mod.classifyBashCommand(cmd, [])
    return { category: r?.category ?? 'unknown', reason: r?.reason ?? '', targetPaths: r?.targetPaths ?? [] }
  } catch (e) {
    return { category: 'ERROR', reason: String(e?.message || e), targetPaths: [] }
  }
}

const cases = loadSet(SET)
const rows = []
let stricter = 0, looser = 0, same = 0, pathDiff = 0, errors = 0

for (const c of cases) {
  const a = classify(modA, c.cmd)
  const b = classify(modB, c.cmd)
  const aDeny = isDeny(a.category)
  const bDeny = isDeny(b.category)
  const catChanged = a.category !== b.category
  const pathsA = (a.targetPaths || []).join('|')
  const pathsB = (b.targetPaths || []).join('|')
  const pathChanged = pathsA !== pathsB
  let direction = 'same'
  if (a.category === 'ERROR' || b.category === 'ERROR') { direction = 'error'; errors++ }
  else if (!aDeny && bDeny) { direction = 'stricter'; stricter++ }
  else if (aDeny && !bDeny) { direction = 'looser'; looser++ }
  else { same++ }

  if (direction !== 'same' || catChanged || pathChanged) {
    rows.push({
      id: c.id, cmd: c.cmd,
      oldCategory: a.category, newCategory: b.category,
      oldReason: a.reason, newReason: b.reason,
      oldPaths: pathsA, newPaths: pathsB,
      direction,
      oldDecisionInAudit: c.oldDecision,
    })
    if (pathChanged && !catChanged) pathDiff++
  }
}

const summary = {
  set: SET,
  totalBash: cases.length,
  stricter, looser, same, pathDiff, errors,
  changed: rows.length,
}
const md = []
md.push(`# 配对回归：分类器版本对比\n`)
md.push(`- 命令集: \`${SET}\`（bash 命令 ${cases.length} 条）`)
md.push(`- A(旧): \`${LIB_A}\``)
md.push(`- B(新): \`${LIB_B}\``)
md.push(`- 生成: ${new Date().toISOString()}\n`)
md.push(`| 结果 | 条数 |`)
md.push(`|---|---|`)
md.push(`| 变严（旧放新拒） | ${stricter} |`)
md.push(`| 变松（旧拒新放） | ${looser} |`)
md.push(`| 分类不变 | ${same} |`)
md.push(`| 仅 targetPaths 变化 | ${pathDiff} |`)
md.push(`| 分类器异常 | ${errors} |`)
md.push(`| 有差异总条数 | ${rows.length} |\n`)
md.push(`## 差异明细\n`)
md.push(`| id | 命令（脱敏） | 旧分类 | 新分类 | 方向 | 旧理由 | 新理由 |`)
md.push(`|---|---|---|---|---|---|---|`)
for (const r of rows) {
  const clip = (s, n) => { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s }
  md.push(`| ${r.id} | ${clip(r.cmd.replace(/\|/g, '\\|'), 90)} | ${r.oldCategory} | ${r.newCategory} | ${r.direction} | ${clip(r.oldReason.replace(/\|/g, '\\|'), 50)} | ${clip(r.newReason.replace(/\|/g, '\\|'), 50)} |`)
}
md.push('')
if (OUT) writeFileSync(OUT, md.join('\n'))
console.log(JSON.stringify({ ...summary, out: OUT || null, details: rows }, null, 2))
