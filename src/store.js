/* Local store: audit logs, key vault, encrypted notes.
   Master key lives ONLY in memory after unlock — never persisted. */
import { uid, sha256Hex, deriveMasterKey, sealWithMaster, unsealWithMaster, randomBytes, b64encode } from './crypto.js'
import { pushLog } from './firebase.js'

const get = (k, fb) => { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : fb } catch { return fb } }
const set = (k, v) => localStorage.setItem(k, JSON.stringify(v))

/* ---------------- Audit logs ---------------- */
const listeners = new Set()
export function onLog(fn) { listeners.add(fn); return () => listeners.delete(fn) }
export function getLogs() { return get('lb_logs', []) }

export async function addLog(type, detail, meta = {}) {
  const entry = { id: uid(), ts: new Date().toISOString(), type, detail, ...meta }
  const logs = getLogs()
  logs.unshift(entry)
  set('lb_logs', logs.slice(0, 800))
  listeners.forEach((fn) => { try { fn(entry) } catch (e) { console.error('log listener failed', e) } })
  try {
    const r = await pushLog(entry)
    entry._sync = r.synced ? 'firebase' : 'local'
  } catch {
    entry._sync = 'local-error'
  }
  return entry
}
export function clearLogs() { set('lb_logs', []) }

/* ---------------- Key vault ---------------- */
let masterKey = null
export const vaultMeta = () => get('lb_vault', null)
export const getVaultEntries = () => get('lb_vault_entries', [])
export const isVaultUnlocked = () => !!masterKey
export const vaultLock = () => { masterKey = null }

export async function vaultSetup(passphrase) {
  const salt = b64encode(randomBytes(16))
  const iter = 200000
  const key = await deriveMasterKey(passphrase, salt, iter)
  const verifier = await sealWithMaster(b64encode(new TextEncoder().encode('LOCKBIT-VAULT-OK')), key)
  set('lb_vault', { salt, iter, verifier, created: new Date().toISOString() })
  masterKey = key
  await addLog('vault_setup', 'Master vault created (key-encrypting key derived via PBKDF2-SHA256)')
}

export async function vaultUnlock(passphrase) {
  const meta = vaultMeta()
  if (!meta) throw new Error('No vault exists yet — create one first')
  const key = await deriveMasterKey(passphrase, meta.salt, meta.iter)
  try {
    const plain = await unsealWithMaster(meta.verifier, key)
    const txt = new TextDecoder().decode(Uint8Array.from(atob(plain), (c) => c.charCodeAt(0)))
    if (txt !== 'LOCKBIT-VAULT-OK') throw new Error('bad verifier')
  } catch {
    await addLog('vault_unlock_failed', 'Failed vault unlock attempt')
    throw new Error('Wrong master passphrase')
  }
  masterKey = key
  await addLog('vault_unlocked', 'Vault unlocked for this session')
}

export async function vaultSealKey({ label, algoId, rawKeyB64, jobId }) {
  if (!masterKey) throw new Error('Vault is locked — unlock it before sealing keys')
  const sealed = await sealWithMaster(rawKeyB64, masterKey)
  const fingerprint = (await sha256Hex(rawKeyB64)).slice(0, 16)
  const entry = { id: uid(), label, algoId, jobId: jobId || '', fingerprint, created: new Date().toISOString(), ...sealed }
  const entries = getVaultEntries()
  entries.unshift(entry)
  set('lb_vault_entries', entries)
  await addLog('key_sealed', `Sealed key "${label}" into vault [fp:${fingerprint}]`, { algo: algoId })
  return entry
}

export async function vaultRevealKey(id) {
  if (!masterKey) throw new Error('Vault is locked')
  const entry = getVaultEntries().find((e) => e.id === id)
  if (!entry) throw new Error('Vault entry not found')
  const raw = await unsealWithMaster(entry, masterKey)
  await addLog('key_revealed', `Revealed vault key "${entry.label}" [fp:${entry.fingerprint}]`)
  return raw
}

/* Silently find the vault entry whose fingerprint matches a container header.
   Returns the raw key or null. Does not write a reveal log (used for auto-match). */
export async function vaultKeyForFingerprint(fp) {
  if (!masterKey || !fp) return null
  for (const e of getVaultEntries()) {
    if (e.fingerprint === fp) return unsealWithMaster(e, masterKey)
  }
  return null
}

export function vaultDeleteEntry(id) {
  set('lb_vault_entries', getVaultEntries().filter((e) => e.id !== id))
}

/* ---------------- Encrypted notes ---------------- */
export const getNotes = () => get('lb_notes', [])
export function saveNotes(notes) { set('lb_notes', notes) }

/* ---------------- Settings / wipe ---------------- */
export const getSettings = () => get('lb_settings', {})
export function saveSettings(s) { set('lb_settings', s) }
export function wipeAll() {
  ['lb_logs', 'lb_vault', 'lb_vault_entries', 'lb_notes', 'lb_settings', 'lb_firebase_config', 'lb_pwdvault_v1'].forEach((k) => localStorage.removeItem(k))
  masterKey = null
}
