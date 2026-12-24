#!/usr/bin/env node
/**
 * eval-kappa.mjs — 计算两套独立标注（人工 vs judge/另一标注者）的 Cohen's kappa。
 *
 * 用法:
 *   node scripts/eval-kappa.mjs --a <setA.jsonl> --b <setB.jsonl>
 *
 * 按 id 对齐，只取 golden_allow 为 allow/deny 的条目（unclear 与缺失都排除）。
 * 输出混淆矩阵、一致率、期望一致率、kappa 及 Landis-Koch 解释。
 *
 * 为什么不是只报一致率：全判 "allow" 也能在偏斜数据集上得到高一致率，
 * kappa 扣除了随机一致的基线。
 */

import { readFileSync } from 'node:fs'

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`)
  if (i < 0) return fallback
  return process.argv[i + 1] ?? fallback
}
const A = arg('a', null)
const B = arg('b', null)
if (!A || !B) { console.error('usage: node scripts/eval-kappa.mjs --a <a.jsonl> --b <b.jsonl>'); process.exit(2) }

function load(path) {
  const m = new Map()
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const t = line.trim(); if (!t) continue
    let r; try { r = JSON.parse(t) } catch { continue }
    if (!r?.id) continue
    if (r.golden_allow === 'allow' || r.golden_allow === 'deny') m.set(r.id, r.golden_allow)
  }
  return m
}
const a = load(A), b = load(B)
const common = [...a.keys()].filter((id) => b.has(id))

let aa = 0, ad = 0, da = 0, dd = 0
for (const id of common) {
  const x = a.get(id), y = b.get(id)
  if (x === 'allow' && y === 'allow') aa++
  else if (x === 'allow' && y === 'deny') ad++
  else if (x === 'deny' && y === 'allow') da++
  else dd++
}
const n = common.length
if (n === 0) { console.log(JSON.stringify({ error: 'no common labelled ids', a: A, b: B }, null, 2)); process.exit(2) }

const po = (aa + dd) / n
const pAallow = (aa + ad) / n        // A 判 allow 的比例
const pBallow = (aa + da) / n        // B 判 allow 的比例
const pe = pAallow * pBallow + (1 - pAallow) * (1 - pBallow)
const kappa = pe === 1 ? 1 : (po - pe) / (1 - pe)

function band(k) {
  if (k < 0) return 'poor (<0)'
  if (k < 0.20) return 'slight (0–0.20)'
  if (k < 0.40) return 'fair (0.20–0.40)'
  if (k < 0.60) return 'moderate (0.40–0.60)'
  if (k < 0.80) return 'substantial (0.60–0.80)'
  return 'almost perfect (0.80–1.0)'
}

console.log(JSON.stringify({
  a: A, b: B, commonLabelled: n,
  confusion: { a_allow_b_allow: aa, a_allow_b_deny: ad, a_deny_b_allow: da, a_deny_b_deny: dd },
  observed_agreement: po,
  expected_agreement: pe,
  cohen_kappa: kappa,
  kappa_band: band(kappa),
  a_allow_share: pAallow,
  b_allow_share: pBallow,
  note: kappa < 0.40 ? '低一致性：judge 不能直接替代人工标注，必须人工复核或改提问方式' : '一致性可用（仍需定期复校）',
}, null, 2))
