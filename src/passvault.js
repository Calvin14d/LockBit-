/* Password Vault — import Google/Chrome passwords and seal them locally.
   Security model:
   - Passphrase → PBKDF2-SHA256 (600,000 iterations) → AES-256-GCM key.
   - The whole credential list is encrypted as ONE sealed blob in
     localStorage (`lb_pwdvault_v1`): { v, salt, iter, sealed:{iv,data}, updatedAt }.
   - Plaintext entries exist ONLY in memory while unlocked; locking wipes them.
   - If Firebase is configured, only the ciphertext blob syncs (Firestore
     `lockbit_passwords/main`) — passwords themselves never leave the device. */
import { deriveMasterKey, sealWithMaster, unsealWithMaster, randomBytes, b64encode, b64decode, uid } from './crypto.js'
import { pushPasswordBlob } from './firebase.js'

let pwdScope = ''
const lsKey = () => pwdScope + 'lb_pwdvault_v1'
/* Per-account storage scope (set by the auth layer on sign-in/out). */
export function pwdSetScope(uid) {
  pwdScope = uid ? 'u_' + uid + ':' : ''
  pwdLock()
}
/* Move a legacy unscoped vault blob into the current account scope. */
export function pwdMigrateLegacy() {
  if (!pwdScope) return false
  const legacy = localStorage.getItem('lb_pwdvault_v1')
  if (legacy == null) return false
  if (localStorage.getItem(lsKey()) == null) localStorage.setItem(lsKey(), legacy)
  localStorage.removeItem('lb_pwdvault_v1')
  return true
}
const ITER = 600000

let memKey = null
let memSalt = null
let memIter = ITER
let memEntries = null

const te = new TextEncoder()
const td = new TextDecoder()

function readBlob() {
  try {
    const r = localStorage.getItem(lsKey())
    return r ? JSON.parse(r) : null
  } catch { return null }
}
function writeBlob(b) { localStorage.setItem(lsKey(), JSON.stringify(b)) }

export const pwdHasVault = () => !!readBlob()
export const pwdIsUnlocked = () => !!memKey
export const pwdEntryCount = () => (memEntries ? memEntries.length : 0)

async function persist() {
  const raw = b64encode(te.encode(JSON.stringify(memEntries)))
  const sealed = await sealWithMaster(raw, memKey)
  const next = { v: 1, salt: memSalt, iter: memIter, sealed, updatedAt: new Date().toISOString() }
  writeBlob(next)
  try { await pushPasswordBlob(next) } catch { /* local-first: offline is fine */ }
  return next
}

export async function pwdCreateVault(passphrase) {
  if (readBlob()) throw new Error('Password vault already exists — unlock it instead')
  if (!passphrase || passphrase.length < 8) throw new Error('Passphrase must be at least 8 characters')
  memSalt = b64encode(randomBytes(16))
  memIter = ITER
  memKey = await deriveMasterKey(passphrase, memSalt, ITER)
  memEntries = []
  await persist()
}

export async function pwdUnlock(passphrase) {
  const blob = readBlob()
  if (!blob) throw new Error('No password vault yet — create one first')
  const key = await deriveMasterKey(passphrase, blob.salt, blob.iter || ITER)
  let text
  try {
    const plainB64 = await unsealWithMaster(blob.sealed, key)
    text = td.decode(b64decode(plainB64))
  } catch { throw new Error('Wrong passphrase') }
  let parsed
  try { parsed = JSON.parse(text) } catch { throw new Error('Wrong passphrase') }
  memKey = key
  memSalt = blob.salt
  memIter = blob.iter || ITER
  memEntries = Array.isArray(parsed) ? parsed : []
  return memEntries.length
}

export function pwdLock() {
  memKey = null
  memSalt = null
  memEntries = null
}

export function pwdList() {
  if (!memEntries) throw new Error('Password vault is locked')
  return memEntries.map((e) => ({ ...e }))
}

const normKey = (e) => [e.name || '', e.url || '', e.username || '']
  .map((s) => String(s).trim().toLowerCase()).join('|')

/* Upserts entries by (name|url|username). Returns {added, updated, total}. */
export async function pwdAddEntries(list, source = 'import') {
  if (!memEntries) throw new Error('Password vault is locked')
  const byKey = new Map(memEntries.map((e) => [normKey(e), e]))
  let added = 0
  let updated = 0
  const nowIso = new Date().toISOString()
  for (const raw of list) {
    const e = {
      name: String(raw.name || '').trim(),
      url: String(raw.url || '').trim(),
      username: String(raw.username || '').trim(),
      password: String(raw.password ?? ''),
      note: String(raw.note || '').trim(),
    }
    if (!e.name && !e.url && !e.username && !e.password) continue
    const k = normKey(e)
    const existing = byKey.get(k)
    if (existing) {
      Object.assign(existing, e, { updatedAt: nowIso, source })
      updated++
    } else {
      const ne = { id: uid(), ...e, source, createdAt: nowIso, updatedAt: nowIso }
      memEntries.push(ne)
      byKey.set(k, ne)
      added++
    }
  }
  await persist()
  return { added, updated, total: memEntries.length }
}

/* Update fields of one entry (name/url/username/password/note) and re-seal. */
export async function pwdUpdateEntry(id, patch) {
  if (!memEntries) throw new Error('Password vault is locked')
  const e = memEntries.find((x) => x.id === id)
  if (!e) throw new Error('Entry not found')
  for (const f of ['name', 'url', 'username', 'password', 'note']) {
    if (patch[f] !== undefined) e[f] = String(patch[f] ?? '')
  }
  e.updatedAt = new Date().toISOString()
  await persist()
  return { ...e }
}

export async function pwdRemoveEntry(id) {
  if (!memEntries) throw new Error('Password vault is locked')
  memEntries = memEntries.filter((e) => e.id !== id)
  await persist()
}

export async function pwdChangePassphrase(newPassphrase) {
  if (!memKey) throw new Error('Password vault is locked')
  if (!newPassphrase || newPassphrase.length < 8) throw new Error('Passphrase must be at least 8 characters')
  memSalt = b64encode(randomBytes(16))
  memIter = ITER
  memKey = await deriveMasterKey(newPassphrase, memSalt, ITER)
  await persist()
}

/* Encrypted backup = the sealed blob JSON (safe to keep anywhere). */
export function pwdExportBackup() {
  const b = readBlob()
  if (!b) throw new Error('No password vault to back up')
  return JSON.stringify(b, null, 2)
}

export function pwdImportBackup(jsonText) {
  let b
  try { b = JSON.parse(jsonText) } catch { throw new Error('Invalid backup file (not JSON)') }
  if (!b || b.v !== 1 || !b.salt || !b.sealed || !b.sealed.iv || !b.sealed.data) {
    throw new Error('Invalid LockBit password-vault backup file')
  }
  pwdLock()
  writeBlob(b)
}

/* Plaintext CSV export (Google-compatible column order). Caller must warn. */
export function pwdToCsv() {
  if (!memEntries) throw new Error('Password vault is locked')
  const q = (v) => '"' + String(v ?? '').replace(/"/g, '""') + '"'
  const rows = ['name,url,username,password,note']
  for (const e of memEntries) rows.push([e.name, e.url, e.username, e.password, e.note].map(q).join(','))
  return rows.join('\r\n')
}

/* ---------- Google / Chrome password CSV parsing ---------- */

function parseCsvText(text) {
  const rows = []
  let row = []
  let field = ''
  let inQ = false
  const s = String(text || '').replace(/^\uFEFF/, '')
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (inQ) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i++ } else inQ = false
      } else field += c
    } else if (c === '"') inQ = true
    else if (c === ',') { row.push(field); field = '' }
    else if (c === '\n') { row.push(field); rows.push(row); row = []; field = '' }
    else if (c === '\r') { /* handled by \n */ }
    else field += c
  }
  if (field.length || row.length) { row.push(field); rows.push(row) }
  return rows
}

export function parsePasswordCsv(text) {
  const rows = parseCsvText(text)
  if (!rows.length) throw new Error('Empty CSV file')
  const header = rows[0].map((h) => String(h).trim().toLowerCase().replace(/^"|"$/g, ''))
  const col = (names, fallback) => {
    const i = header.findIndex((h) => names.includes(h))
    return i >= 0 ? i : fallback
  }
  const idx = {
    name: col(['name', 'title', 'site', 'website'], 0),
    url: col(['url', 'login_uri', 'uri', 'origin', 'site url'], 1),
    username: col(['username', 'user', 'login', 'email'], 2),
    password: col(['password', 'pass', 'secret'], 3),
    note: col(['note', 'notes', 'comment'], 4),
  }
  if (!header.some((h) => ['password', 'pass', 'secret'].includes(h)) && rows[0].length < 4) {
    throw new Error('No password column found — export the CSV from Google Password Manager (passwords.google.com → Export passwords)')
  }
  const entries = []
  let skipped = 0
  for (let r = 1; r < rows.length; r++) {
    const row = rows[r]
    if (!row || row.every((c) => !String(c).trim())) continue
    const e = {
      name: String(row[idx.name] ?? '').trim(),
      url: String(row[idx.url] ?? '').trim(),
      username: String(row[idx.username] ?? '').trim(),
      password: String(row[idx.password] ?? ''),
      note: String(row[idx.note] ?? '').trim(),
    }
    if (!e.password && !e.username) { skipped++; continue }
    entries.push(e)
  }
  return { entries, skipped }
}
