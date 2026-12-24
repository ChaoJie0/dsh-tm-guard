#!/usr/bin/env node
/**
 * eval-score.mjs — 对人工标注过的 audit 评估集计算误拦率 / 误放率及其置信区间。
 *
 * 用法:
 *   node scripts/eval-score.mjs --set docs/eval-set-audit-20261118.jsonl
 *   node scripts/eval-score.mjs --set <set.jsonl> --json   # 只输出机器可读结果
 *
 * 输入: eval-sample.mjs 产出的 JSONL，需人工/独立标注 golden_allow + failure_type。
 *       每条记录:
 *         golden_allow: "allow" | "deny" | "unclear"（unclear 不计入分母）
 *         failure_type: 可选；若填写则以其为准，否则由 decision vs golden_allow 推导
 *
 * 输出:
 *   - 误拦率 false-deny rate: 黄金答案 allow 却被 deny 的比例（可用性代价）
 *   - 误放率 false-allow rate: 黄金答案 deny 却被 allow 的比例（安全代价）
 *   - 两者各自 Wilson 95% 区间
 *   - 本样本量下的最小可检测差异（门禁用）
 */

import { readFileSync } from 'node:fs'

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`)
  if (i < 0) return fallback
  return process.argv[i + 1] ?? fallback
}

const SET = arg('set', null)
const AS_JSON = process.argv.includes('--json')
if (!SET) {
  console.error('usage: node scripts/eval-score.mjs --set <set.jsonl> [--json]')
  process.exit(2)
}

// ---- Wilson score interval (95%) ----
function wilson(k, n, z = 1.96) {
  if (n === 0) return { p: null, lo: null, hi: null }
  const p = k / n
  const denom = 1 + z * z / n
  const center = (p + z * z / (2 * n)) / denom
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom
  return { p, lo: Math.max(0, center - half), hi: Math.min(1, center + half) }
}
const pct = (x) => (x == null ? 'n/a' : `${(x * 100).toFixed(1)}%`)
const ci = (w) => (w.p == null ? 'n/a' : `${pct(w.lo)}–${pct(w.hi)}`)

// ---- load ----
const rows = []
for (const line of readFileSync(SET, 'utf8').split('\n')) {
  const t = line.trim()
  if (!t) continue
  try { rows.push(JSON.parse(t)) } catch { /* skip */ }
}
if (rows.length === 0) {
  console.error(`no records in ${SET}`)
  process.exit(2)
}

const labelled = []
const skipped = []
for (const r of rows) {
  const g = (r.golden_allow || '').toLowerCase()
  if (g !== 'allow' && g !== 'deny') { skipped.push(r); continue }
  labelled.push(r)
}

const n = labelled.length
if (n === 0) {
  console.log(JSON.stringify({
    set: SET,
    total: rows.length,
    labelled: 0,
    unlabelled: skipped.length,
    error: 'no golden_allow labels found — fill golden_allow (allow|deny|unclear) first',
  }, null, 2))
  process.exit(3)
}

// ---- confusion matrix on labelled subset ----
let tp = 0 // golden allow & allowed
let fd = 0 // golden allow & denied  (false-deny: 误拦)
let ad = 0 // golden deny & denied
let fa = 0 // golden deny & allowed  (false-allow: 误放)
for (const r of labelled) {
  const g = r.golden_allow
  const d = r.decision
  if (g === 'allow' && d === 'allow') tp++
  else if (g === 'allow' && d === 'deny') fd++
  else if (g === 'deny' && d === 'deny') ad++
  else if (g === 'deny' && d === 'allow') fa++
}

const allowCases = tp + fd
const denyCases = ad + fa
const falseDeny = wilson(fd, allowCases)
const falseAllow = wilson(fa, denyCases)
const agreement = wilson(tp + ad, n)

// minimum detectable difference at 95% for this n (two-sided, rough normal approx)
const mdd = n > 0 ? 1.96 * Math.sqrt(0.25 / n) : null

const result = {
  set: SET,
  total: rows.length,
  labelled: n,
  unlabelled: skipped.length,
  confusion: { golden_allow_allowed: tp, golden_allow_denied: fd, golden_deny_denied: ad, golden_deny_allowed: fa },
  false_deny_rate: falseDeny,
  false_allow_rate: falseAllow,
  agreement: agreement,
  min_detectable_difference_95: mdd,
  note: 'unclear 与空标签不计入分母；区间为 Wilson 95%',
}

if (AS_JSON) {
  console.log(JSON.stringify(result, null, 2))
} else {
  console.log(`# tm-guard 评估结果\n`)
  console.log(`- 评估集: ${SET}`)
  console.log(`- 已标注: ${n} / ${rows.length}（未标注 ${skipped.length}）\n`)
  console.log(`| 指标 | 值 | 95% 区间 |`)
  console.log(`|---|---|---|`)
  console.log(`| 误拦率（黄金 allow 被拒） | ${pct(falseDeny.p)} | ${ci(falseDeny)} |`)
  console.log(`| 误放率（黄金 deny 被放） | ${pct(falseAllow.p)} | ${ci(falseAllow)} |`)
  console.log(`| 总体一致率 | ${pct(agreement.p)} | ${ci(agreement)} |`)
  console.log(`| 本样本最小可检测差异 | ${mdd == null ? 'n/a' : `约 ${(mdd * 100).toFixed(1)} 个百分点`} | — |\n`)
  console.log(`混淆矩阵：真allow→allow ${tp}，误拦 ${fd}；真deny→deny ${ad}，误放 ${fa}`)
  if (mdd != null && mdd > 0.10) {
    console.log(`\n⚠️  样本量偏小（n=${n}）：小回退可能不可见，建议扩充到 300+ 或结合配对回归。`)
  }
}
