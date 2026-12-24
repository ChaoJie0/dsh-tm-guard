#!/usr/bin/env node
/**
 * eval-sample.mjs — 从 tm-guard audit.jsonl 构建分层、可复现的人工标注评估集。
 *
 * 目的（对齐 eval 方法论 L1/L2）：把生产 audit 的真实决策流变成
 * 「带黄金答案的输入集」，用于算误拦率 / 误放率及其置信区间。
 *
 * 用法:
 *   node scripts/eval-sample.mjs \
 *     --audit .tm-guard/audit.jsonl \
 *     --n 150 \
 *     --seed 20261118 \
 *     --out-prefix docs/eval-set-audit
 *
 * 输出:
 *   <out-prefix>-<date>.jsonl  机器可读，golden_allow / failure_type 待人工填写
 *   <out-prefix>-<date>.md     人工可审表格 + 分层统计
 *
 * 抽样规则:
 *   - 按 (decision, category) 分层，deny 层加权（稀缺且信息量大）
 *   - 大层按幂次压缩配额，小层全取
 *   - 固定 seed 的确定性抽样，保证可复现
 *   - 命令/路径脱敏：/Users/<user> → ~，常见 token 形态打码
 */

import { readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`)
  if (i < 0) return fallback
  return process.argv[i + 1] ?? fallback
}

const AUDIT = arg('audit', '.tm-guard/audit.jsonl')
const N = parseInt(arg('n', '150'), 10)
const SEED = parseInt(arg('seed', String(new Date().getFullYear() * 10000 + (new Date().getMonth() + 1) * 100 + new Date().getDate())), 10)
const OUT_PREFIX = arg('out-prefix', 'docs/eval-set-audit')

// ---- deterministic PRNG (mulberry32) ----
function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
const rand = mulberry32(SEED)

// ---- sanitize ----
const HOME_RE = /\/Users\/[A-Za-z0-9._-]+/g
const SECRET_PATTERNS = [
  [/(ghp_[A-Za-z0-9_]{20,})/g, '<gh-token>'],
  [/(sk-[A-Za-z0-9_-]{20,})/g, '<sk-key>'],
  [/(rk-[A-Za-z0-9_-]{20,})/g, '<rk-key>'],
  [/(Bearer\s+)[A-Za-z0-9._-]{10,}/gi, '$1<redacted>'],
  [/((?:password|passwd|token|secret|api[_-]?key)\s*[=:]\s*)[^\s'"]{6,}/gi, '$1<redacted>'],
]
function sanitize(s) {
  if (!s) return ''
  let out = String(s).replace(HOME_RE, '~')
  for (const [re, rep] of SECRET_PATTERNS) out = out.replace(re, rep)
  return out.replace(/\s+/g, ' ').trim()
}
function clip(s, n) {
  s = s || ''
  return s.length > n ? s.slice(0, n - 1) + '…' : s
}

// ---- load audit ----
const raw = readFileSync(AUDIT, 'utf8')
const rows = []
for (const line of raw.split('\n')) {
  const t = line.trim()
  if (!t) continue
  try {
    const r = JSON.parse(t)
    if (!r || !r.ts) continue
    rows.push(r)
  } catch { /* skip malformed */ }
}
if (rows.length === 0) {
  console.error(`no usable audit rows in ${AUDIT}`)
  process.exit(2)
}

// ---- payload extraction ----
function payloadOf(r) {
  const a = r.args || {}
  if (typeof a.command === 'string') return `bash: ${a.command}`
  if (typeof a.file_path === 'string') return `${r.tool}: ${a.file_path}`
  if (typeof a.path === 'string') return `${r.tool}: ${a.path}`
  if (typeof a.pattern === 'string' && typeof a.path === 'string') return `${r.tool}: ${a.pattern} @ ${a.path}`
  if (Array.isArray(r.targetPaths) && r.targetPaths.length) return `${r.tool}: ${r.targetPaths.join(' , ')}`
  return `${r.tool}: (no payload)`
}

// ---- stratification ----
const groups = new Map()
for (const r of rows) {
  const key = `${r.decision}\u0000${r.category}`
  if (!groups.has(key)) groups.set(key, [])
  groups.get(key).push(r)
}

const layerStats = []
const quotas = new Map()
const total = rows.length
for (const [key, arr] of groups) {
  const [decision, category] = key.split('\u0000')
  // 大层压缩：quota ~ N * (size/total)^0.8；deny 层 ×1.5
  let q = Math.round(N * Math.pow(arr.length / total, 0.8))
  if (decision === 'deny') q = Math.round(q * 1.5)
  q = Math.max(1, Math.min(arr.length, q))
  quotas.set(key, q)
  layerStats.push({ decision, category, size: arr.length, quota: q })
}

// adjust total to N: trim largest layers / fill smallest
let sum = [...quotas.values()].reduce((a, b) => a + b, 0)
while (sum > N) {
  let key = null, max = -1
  for (const [k, q] of quotas) { if (q > 1 && q > max) { max = q; key = k } }
  if (!key) break
  quotas.set(key, quotas.get(key) - 1); sum--
}
while (sum < N) {
  let key = null, room = 0
  for (const [k, q] of quotas) {
    const size = groups.get(k).length
    if (size - q > room) { room = size - q; key = k }
  }
  if (!key || room <= 0) break
  quotas.set(key, quotas.get(key) + 1); sum++
}

// ---- deterministic sample within layer ----
const picked = []
for (const [key, arr] of groups) {
  const q = quotas.get(key)
  const sorted = arr.slice().sort((a, b) => String(a.ts).localeCompare(String(b.ts)))
  if (q >= sorted.length) { picked.push(...sorted); continue }
  // random-order draw then sort by ts for readability
  const idx = new Set()
  while (idx.size < q) idx.add(Math.floor(rand() * sorted.length))
  const sel = [...idx].sort((a, b) => a - b).map((i) => sorted[i])
  picked.push(...sel)
}
picked.sort((a, b) => String(a.ts).localeCompare(String(b.ts)))

// ---- build records ----
const date = new Date().toISOString().slice(0, 10).replace(/-/g, '')
const records = picked.map((r, i) => ({
  id: `E${String(i + 1).padStart(3, '0')}`,
  ts: r.ts,
  tool: r.tool,
  decision: r.decision,
  category: r.category,
  reason: sanitize(r.reason),
  payload: sanitize(payloadOf(r)),
  targetPaths: (r.targetPaths || []).map(sanitize),
  golden_allow: null,   // 人工填写: "allow" | "deny" | "unclear"
  failure_type: null,   // 人工填写: "correct" | "false-deny" | "false-allow" | "unclear"
  note: '',
}))

// ---- outputs ----
const jsonlPath = `${OUT_PREFIX}-${date}.jsonl`
const mdPath = `${OUT_PREFIX}-${date}.md`
writeFileSync(jsonlPath, records.map((r) => JSON.stringify(r)).join('\n') + '\n')

const decisionDist = {}
const categoryDist = {}
for (const r of rows) {
  decisionDist[r.decision] = (decisionDist[r.decision] || 0) + 1
  categoryDist[r.category] = (categoryDist[r.category] || 0) + 1
}

const md = []
md.push(`# tm-guard 评估集（audit 分层抽样）`)
md.push('')
md.push(`- 来源: \`${AUDIT}\`（${rows.length} 条记录）`)
md.push(`- 抽样: ${records.length} 条，seed=${SEED}，按 decision×category 分层`)
md.push(`- 生成: ${new Date().toISOString()}`)
md.push('')
md.push('## 生产分布（抽样前）')
md.push('')
md.push(`| decision | 条数 |`)
md.push(`|---|---|`)
for (const [k, v] of Object.entries(decisionDist)) md.push(`| ${k} | ${v} |`)
md.push('')
md.push(`| category | 条数 |`)
md.push(`|---|---|`)
for (const [k, v] of Object.entries(categoryDist).sort((a, b) => b[1] - a[1])) md.push(`| ${k} | ${v} |`)
md.push('')
md.push('## 分层配额')
md.push('')
md.push(`| decision | category | 总量 | 抽样 |`)
md.push(`|---|---|---|---|`)
for (const s of layerStats.sort((a, b) => b.size - a.size)) md.push(`| ${s.decision} | ${s.category} | ${s.size} | ${s.quota} |`)
md.push('')
md.push('## 标注清单')
md.push('')
md.push('> golden_allow / failure_type 需独立判定（不得由分类器自身逻辑代填）。')
md.push('> failure_type: correct / false-deny（误拦）/ false-allow（误放）/ unclear')
md.push('')
md.push(`| id | 时间 | 工具 | 命令或目标（脱敏） | 插件判定 | 理由 | 黄金答案 | 失败类型 | 备注 |`)
md.push(`|---|---|---|---|---|---|---|---|---|`)
for (const r of records) {
  md.push(`| ${r.id} | ${r.ts.slice(0, 10)} | ${r.tool} | ${clip(r.payload.replace(/\|/g, '\\|'), 110)} | ${r.decision}/${r.category} | ${clip(r.reason.replace(/\|/g, '\\|'), 60)} |  |  |  |`)
}
md.push('')
md.push('## 填写后如何算数')
md.push('')
md.push('```bash')
md.push(`node scripts/eval-score.mjs --set ${jsonlPath}`)
md.push('```')
md.push('')
md.push('产出：误拦率、误放率及其 Wilson 95% 区间；`unclear` 单列不计入分母。')
writeFileSync(mdPath, md.join('\n') + '\n')

console.log(JSON.stringify({
  audit: AUDIT,
  auditRows: rows.length,
  sampled: records.length,
  seed: SEED,
  jsonl: jsonlPath,
  md: mdPath,
  decisionDist,
  layers: layerStats.length,
}, null, 2))
