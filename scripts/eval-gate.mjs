#!/usr/bin/env node
/**
 * eval-gate.mjs — 发布门禁：把评估集的误放率 / 误拦率变化变成阻断条件。
 *
 * 用法:
 *   # 首次：生成基线
 *   node scripts/eval-gate.mjs --set docs/eval-set-audit-<date>-labelled.jsonl --write-baseline docs/eval-baseline.json
 *   # 后续：与基线比较
 *   node scripts/eval-gate.mjs --set <labelled.jsonl> --baseline docs/eval-baseline.json
 *
 * 默认阈值（均可在命令行覆盖）:
 *   --max-false-allow 0.05        误放率上限（安全红线，超过即 fail）
 *   --max-false-deny-delta 0.03   误拦率相对基线上升超过 3 个百分点即 fail
 *   --min-labelled 80             已标注条数下限，不足则 outcome=insufficient
 *
 * 退出码: 0 = pass; 1 = fail; 2 = insufficient/输入错误
 */

import { readFileSync, writeFileSync, existsSync } from 'node:fs'

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`)
  if (i < 0) return fallback
  return process.argv[i + 1] ?? fallback
}
const has = (name) => process.argv.includes(`--${name}`)

const SET = arg('set', null)
const BASELINE = arg('baseline', null)
const WRITE_BASELINE = arg('write-baseline', null)
const MAX_FA = parseFloat(arg('max-false-allow', '0.05'))
const MAX_FD_DELTA = parseFloat(arg('max-false-deny-delta', '0.03'))
const MIN_LABELLED = parseInt(arg('min-labelled', '80'), 10)

if (!SET) { console.error('usage: node scripts/eval-gate.mjs --set <labelled.jsonl> [--baseline b.json]'); process.exit(2) }

function wilson(k, n, z = 1.96) {
  if (n === 0) return { p: null, lo: null, hi: null }
  const p = k / n, denom = 1 + z * z / n
  const center = (p + z * z / (2 * n)) / denom
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom
  return { p, lo: Math.max(0, center - half), hi: Math.min(1, center + half) }
}

const rows = []
for (const line of readFileSync(SET, 'utf8').split('\n')) {
  const t = line.trim(); if (!t) continue
  try { rows.push(JSON.parse(t)) } catch { /* skip */ }
}
const labelled = rows.filter((r) => r.golden_allow === 'allow' || r.golden_allow === 'deny')

if (labelled.length < MIN_LABELLED) {
  console.log(JSON.stringify({
    outcome: 'insufficient',
    reason: `labelled ${labelled.length} < required ${MIN_LABELLED}`,
    set: SET,
  }, null, 2))
  process.exit(2)
}

let fd = 0, allowCases = 0, fa = 0, denyCases = 0
for (const r of labelled) {
  if (r.golden_allow === 'allow') {
    allowCases++
    if (r.decision === 'deny') fd++
  } else {
    denyCases++
    if (r.decision === 'allow') fa++
  }
}
const fdRate = wilson(fd, allowCases)
const faRate = wilson(fa, denyCases)
const mdd = 1.96 * Math.sqrt(0.25 / labelled.length)

const result = {
  set: SET,
  labelled: labelled.length,
  false_deny: { k: fd, n: allowCases, ...fdRate },
  false_allow: { k: fa, n: denyCases, ...faRate },
  min_detectable_difference_95: mdd,
}

const failures = []
if (faRate.p != null && faRate.p > MAX_FA) {
  failures.push(`false-allow ${(faRate.p * 100).toFixed(1)}% > ${(MAX_FA * 100).toFixed(0)}% (security red line)`)
}

let baselineNote = 'none'
if (BASELINE && existsSync(BASELINE)) {
  const base = JSON.parse(readFileSync(BASELINE, 'utf8'))
  const baseFd = base?.false_deny?.p
  baselineNote = `baseline false-deny ${(baseFd * 100).toFixed(1)}%`
  if (baseFd != null && fdRate.p != null && fdRate.p - baseFd > MAX_FD_DELTA) {
    failures.push(`false-deny rose ${((fdRate.p - baseFd) * 100).toFixed(1)}pp > ${(MAX_FD_DELTA * 100).toFixed(0)}pp allowed`)
  }
  // 区间包含零差异的提示
  if (baseFd != null && fdRate.p != null && Math.abs(fdRate.p - baseFd) < mdd) {
    result.note = `observed delta ${((fdRate.p - baseFd) * 100).toFixed(1)}pp is below the ${(mdd * 100).toFixed(1)}pp detection floor at n=${labelled.length}`
  }
}

if (WRITE_BASELINE) {
  writeFileSync(WRITE_BASELINE, JSON.stringify(result, null, 2) + '\n')
  result.baseline_written = WRITE_BASELINE
}

console.log(JSON.stringify({
  outcome: failures.length === 0 ? 'pass' : 'fail',
  thresholds: { max_false_allow: MAX_FA, max_false_deny_delta: MAX_FD_DELTA, min_labelled: MIN_LABELLED },
  ...result,
  baseline: baselineNote,
  failures,
}, null, 2))

process.exit(failures.length === 0 ? 0 : 1)
