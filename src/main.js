import './style.css'
import {
  ALGOS, encryptContainer, decryptContainer, parseContainer, sha256Hex,
  fmtBytes, downloadBytes, uid,
  passwordStrength, genPassword, genPassphrase,
  rsaGenerate, rsaEncryptText, rsaDecryptText, encryptTextPass, decryptTextPass,
} from './crypto.js'
import {
  addLog, getLogs, clearLogs, onLog, vaultMeta, getVaultEntries, isVaultUnlocked,
  vaultSetup, vaultUnlock, vaultLock, vaultSealKey, vaultRevealKey,
  vaultKeyForFingerprint, vaultDeleteEntry, wipeAll, setScope, migrateLegacyToScope, setLogs, setLogRead, markAllLogsRead,
} from './store.js'
import { storedConfig, saveConfig, isConfigured, testConnection, fetchPasswordBlob, fetchUserLogs, startAuthWatch, onAuthChange, signInEmail, signUpEmail, signInGoogle, signInGitHub, signInAnon, signOutUser, consumeRedirectResult, authErrorMessage, setLogReadCloud, markAllLogsReadCloud, sendReset } from './firebase.js'
import { pwdHasVault, pwdIsUnlocked, pwdCreateVault, pwdUnlock, pwdLock, pwdList, pwdAddEntries, pwdRemoveEntry, pwdChangePassphrase, pwdUpdateEntry, pwdExportBackup, pwdImportBackup, pwdToCsv, parsePasswordCsv, pwdSetScope, pwdMigrateLegacy } from './passvault.js'
import JSZip from 'jszip'

const $ = (id) => document.getElementById(id)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
const now = () => new Date().toLocaleString()

/* ---------------- toast & modal ---------------- */
function toast(msg, err = false) {
  const t = document.createElement('div')
  t.className = 'toast' + (err ? ' err' : '')
  t.innerHTML = esc(msg)
  $('toasts').appendChild(t)
  setTimeout(() => { t.style.opacity = '0'; t.style.transition = 'opacity .3s'; setTimeout(() => t.remove(), 320) }, 4200)
}
let modalResolve = null
function confirmAction(title, text, okLabel = 'Confirm') {
  return new Promise((resolve) => {
    $('modalTitle').textContent = '⚠ ' + title
    $('modalText').textContent = text
    $('modalOk').textContent = okLabel
    $('modalBack').classList.add('open')
    modalResolve = resolve
  })
}
$('modalOk').onclick = () => { $('modalBack').classList.remove('open'); modalResolve?.(true) }
$('modalCancel').onclick = () => { $('modalBack').classList.remove('open'); modalResolve?.(false) }

/* ---------------- terminal helpers ---------------- */
function termLine(el, text, cls = '') {
  const d = document.createElement('div')
  if (cls) d.className = cls
  d.textContent = text
  el.appendChild(d)
  el.scrollTop = el.scrollHeight
  return d
}
async function typeLines(el, lines) {
  el.innerHTML = ''
  for (const [text, cls, delay] of lines) {
    const d = termLine(el, '', cls)
    d.classList.add('cursor')
    for (let i = 0; i <= text.length; i++) {
      d.textContent = text.slice(0, i)
      await sleep(delay ?? 7)
    }
    d.classList.remove('cursor')
  }
}
function setBar(barId, labelId, pct) {
  $(barId).style.width = pct + '%'
  $(labelId).textContent = Math.round(pct) + '%'
}

/* ---------------- navigation ---------------- */
let currentPage = 'dashboard'
function showPage(name) {
  currentPage = name
  try {
    const url = name === 'dashboard' ? '/app' : '/app/' + name
    if (location.pathname + location.hash !== url) { window.__lbGuard = true; window.history.pushState({}, '', url) }
  } catch {
    try { if (location.hash !== '#page-' + name) { window.__lbGuard = true; location.hash = '#page-' + name } } catch { /* SSR/no-window */ }
  }
  document.querySelectorAll('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + name))
  document.querySelectorAll('#nav [data-nav]').forEach((b) => b.classList.toggle('active', b.dataset.nav === name))
  window.scrollTo({ top: 0, behavior: 'smooth' })
  try {
    if (name === 'logs') renderLogs()
    if (name === 'vault') renderVault()
    if (name === 'passwords') renderPasswords()
    if (name === 'decrypt') fillDecryptVault()
    if (name === 'settings') renderFbSettings()
    if (name === 'dashboard') { refreshStats(); renderDashLogs() }
  } catch (e) { console.error('page render failed:', name, e) }
}
/* Navigation clicks are handled instantly by the inline lockbitShowPage()
   in index.html (works even if this module is slow/failed). The module
   listens for its 'lockbit-page' event to run per-page rendering. */
const PAGE_NAMES = ['dashboard', 'encrypt', 'decrypt', 'vault', 'passwords', 'logs', 'tools', 'settings']
function renderPageExtras(name) {
  try {
    if (name === 'logs') renderLogs()
    if (name === 'vault') renderVault()
    if (name === 'passwords') renderPasswords()
    if (name === 'decrypt') fillDecryptVault()
    if (name === 'settings') renderFbSettings()
    if (name === 'dashboard') { refreshStats(); renderDashLogs() }
  } catch (e) { console.error('tab render failed:', name, e) }
}
document.addEventListener('lockbit-page', (e) => { currentPage = e.detail; renderPageExtras(e.detail) })
window.addEventListener('hashchange', () => {
  const n = location.hash.slice(1).replace(/^page-/, '')
  if (!PAGE_NAMES.includes(n) || n === currentPage) return
  if (window.lockbitShowPage) window.lockbitShowPage(n); else showPage(n)
})

/* ---------------- matrix rain (decorative — never fatal) ---------------- */
try { (() => {
  const cv = $('matrix'); const ctx = cv.getContext('2d')
  const chars = 'アィウェオカキクケコサシスセソタチツテト0123456789ABCDEF<>/\\#*+='
  let cols = [], W, H
  function resize() {
    W = cv.width = innerWidth; H = cv.height = innerHeight
    const n = Math.floor(W / 16)
    cols = Array.from({ length: n }, () => ({ y: Math.random() * H / 16, s: 0.4 + Math.random() * 0.9 }))
  }
  resize(); addEventListener('resize', resize)
  let last = 0
  function draw(t) {
    requestAnimationFrame(draw)
    if (t - last < 55) return
    last = t
    ctx.fillStyle = 'rgba(6,3,3,0.16)'; ctx.fillRect(0, 0, W, H)
    ctx.font = '14px monospace'; ctx.fillStyle = '#ff2a2a'
    cols.forEach((c, i) => {
      ctx.fillText(chars[Math.floor(Math.random() * chars.length)], i * 16, c.y * 16)
      c.y += c.s
      if (c.y * 16 > H && Math.random() > 0.975) c.y = 0
    })
  }
  ctx.fillStyle = '#060304'; ctx.fillRect(0, 0, innerWidth, innerHeight)
  requestAnimationFrame(draw)
})() } catch (e) { console.warn('matrix rain disabled:', e && e.message) }

/* ---------------- status / stats ---------------- */
function fbBadgeText() { return isConfigured() ? `firebase · ${storedConfig().projectId}` : 'local demo' }
function refreshChrome() {
  const vault = vaultMeta(); const unlocked = isVaultUnlocked()
  $('vaultStatus').textContent = !vault ? 'Vault: not created' : unlocked ? 'Vault: UNLOCKED' : 'Vault: locked'
  $('vaultDot').style.background = unlocked ? 'var(--green)' : 'var(--amber)'
  $('vaultDot').style.boxShadow = unlocked ? '0 0 8px var(--green)' : '0 0 8px var(--amber)'
  $('vaultBadge').style.display = !vault ? 'block' : 'none'
  $('fbStatus').textContent = 'Firebase: ' + (isConfigured() ? 'live sync' : 'local demo')
  $('fbDot').style.background = isConfigured() ? 'var(--cyan)' : 'var(--green)'
  $('fbDot').style.boxShadow = isConfigured() ? '0 0 8px var(--cyan)' : '0 0 8px var(--green)'
  $('modFb').textContent = fbBadgeText()
  $('modVault').textContent = !vault ? 'no vault yet' : unlocked ? 'unlocked' : 'locked'
  $('modVault').className = 'chip ' + (unlocked ? '' : 'amber')
  $('logsMode').textContent = isConfigured() ? 'firebase + local mirror' : 'local (browser database)'
}
function refreshStats() {
  const logs = getLogs()
  $('statFiles').textContent = logs.filter((l) => l.type === 'encrypt_success').length
  $('statKeys').textContent = getVaultEntries().length
  $('statLogs').textContent = logs.length
  $('statLogMode').textContent = fbBadgeText()
  const b = $('logsBadge')
  const unread = logs.filter((l) => !l.read).length
  b.style.display = unread ? 'inline-block' : 'none'
  b.textContent = unread > 99 ? '99+' : unread
  b.title = unread + ' unread audit log(s)'
  refreshChrome()
}
function typeChip(type) {
  const t = String(type || 'unknown')
  const c = t.startsWith('error') || t.includes('failed') ? 'red'
    : t.startsWith('encrypt') ? '' : t.startsWith('decrypt') ? 'cyan'
    : t.startsWith('vault') || t.startsWith('key') ? 'amber' : ''
  return `<span class="chip ${c}">${esc(t)}</span>`
}
function renderDashLogs() {
  const logs = getLogs().slice(0, 6)
  $('dashLogs').innerHTML = logs.length ? `<table>${logs.map((l) =>
    `<tr><td class="mono-sm" style="white-space:nowrap">${l.read ? '' : '<span class="log-dot"></span>'}${esc(new Date(l.ts).toLocaleTimeString())}</td><td>${typeChip(l.type)}</td><td>${esc(l.detail)}</td></tr>`).join('')}</table>`
    : '<div class="empty">No operations logged yet. Encrypt something to open the trail.</div>'
}
onLog(() => { refreshStats(); renderDashLogs(); if (currentPage === 'logs') renderLogs() })

async function copyText(text, msg = 'Copied to clipboard') {
  try { await navigator.clipboard.writeText(text); toast('✔ ' + msg) }
  catch {
    const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta)
    ta.select(); document.execCommand('copy'); ta.remove(); toast('✔ ' + msg)
  }
}

/* ================= ENCRYPT ================= */
let encFiles = [] // {file, relPath}
const encState = { algo: 'aes256gcm', keyMode: 'passphrase' }

function renderAlgoPicker() {
  $('algoPicker').innerHTML = Object.values(ALGOS).map((a) => `
    <div class="radio-card ${encState.algo === a.id ? 'sel' : ''}" data-algo="${a.id}">
      <span class="rc-tag">${a.auth ? 'AUTHENTICATED' : ''}</span>
      <div class="rc-name">${esc(a.name)}</div>
      <div class="rc-blurb">${esc(a.blurb)}</div>
    </div>`).join('')
  document.querySelectorAll('[data-algo]').forEach((el) => el.onclick = () => { encState.algo = el.dataset.algo; renderAlgoPicker() })
}
function setKeyMode(segId, mode, onChange) {
  document.querySelectorAll(`#${segId} button`).forEach((b) => b.classList.toggle('sel', b.dataset.mode === mode))
  onChange(mode)
}
function setEncKeyMode(mode) {
  encState.keyMode = mode
  setKeyMode('keyModeSeg', mode, () => {})
  $('passFields').style.display = mode === 'passphrase' ? '' : 'none'
  $('genFields').style.display = mode === 'generated' ? '' : 'none'
}
document.querySelectorAll('#keyModeSeg button').forEach((b) => b.onclick = () => setEncKeyMode(b.dataset.mode))

function addEncFiles(list) {
  let added = 0
  for (const f of list) {
    const relPath = f.webkitRelativePath || f.name
    if (!encFiles.some((x) => x.relPath === relPath && x.file.size === f.size)) { encFiles.push({ file: f, relPath }); added++ }
  }
  renderEncFiles()
  if (added) toast(`▣ ${added} file(s) staged — review paths before encrypting`)
}
async function walkEntry(entry, base = '') {
  if (entry.isFile) {
    const file = await new Promise((res, rej) => entry.file(res, rej))
    const relPath = base ? base + '/' + file.name : file.name
    if (!encFiles.some((x) => x.relPath === relPath && x.file.size === file.size)) encFiles.push({ file, relPath })
  } else if (entry.isDirectory) {
    const reader = entry.createReader()
    let batch
    do {
      batch = await new Promise((res, rej) => reader.readEntries(res, rej))
      for (const e of batch) await walkEntry(e, base ? base + '/' + entry.name : entry.name)
    } while (batch.length)
  }
}
function renderEncFiles() {
  const wrap = $('encFileList')
  $('encCount').textContent = encFiles.length ? `${encFiles.length} file(s) · ${fmtBytes(encFiles.reduce((a, x) => a + x.file.size, 0))} total` : ''
  if (!encFiles.length) { wrap.innerHTML = ''; $('detectedPath').style.display = 'none'; return }
  wrap.innerHTML = `<table><tr><th>File</th><th>Path on this device</th><th style="text-align:right">Size</th><th></th></tr>${encFiles.map((x, i) => `
    <tr><td>${esc(x.file.name)}</td><td class="mono-sm">${esc(x.relPath)}</td><td style="text-align:right">${fmtBytes(x.file.size)}</td>
    <td style="text-align:right"><button class="btn sm danger" data-rm="${i}">✕</button></td></tr>`).join('')}</table>`
  wrap.querySelectorAll('[data-rm]').forEach((b) => b.onclick = () => { encFiles.splice(+b.dataset.rm, 1); renderEncFiles() })
  const root = encFiles.find((x) => x.relPath.includes('/'))?.relPath.split('/')[0]
  const dp = $('detectedPath')
  dp.style.display = ''; dp.style.color = 'var(--green-soft)'
  dp.textContent = root ? `▣ Detected root folder: "${root}" — label your path above if you wish; paths listed are exactly what will be encrypted.`
    : '▣ Files staged individually (no folder root detected).'
}
/* Select-files / Select-folder buttons use inline onclick in index.html and
   the dropzones are <label for=...> — both open the native picker directly
   on the user's click gesture, with or without this module. */
$('filePicker').onchange = (e) => { addEncFiles([...e.target.files]); e.target.value = '' }
$('folderPicker').onchange = (e) => { addEncFiles([...e.target.files]); e.target.value = '' }
$('clearFiles').onclick = () => { encFiles = []; renderEncFiles() }
for (const ev of ['dragover', 'dragenter']) $('dropzone').addEventListener(ev, (e) => { e.preventDefault(); $('dropzone').classList.add('dragging') })
for (const ev of ['dragleave', 'drop']) $('dropzone').addEventListener(ev, (e) => { e.preventDefault(); $('dropzone').classList.remove('dragging') })
$('dropzone').addEventListener('drop', async (e) => {
  const items = [...(e.dataTransfer.items || [])].filter((i) => i.kind === 'file')
  if (items.length && items[0].webkitGetAsEntry) {
    for (const it of items) { const en = it.webkitGetAsEntry(); if (en) await walkEntry(en) }
    renderEncFiles(); toast(`▣ Folder staged: ${encFiles.length} file(s)`)
  } else addEncFiles([...e.dataTransfer.files])
})
document.addEventListener('dragover', (e) => e.preventDefault())
document.addEventListener('drop', (e) => e.preventDefault())

function updatePassMeter() {
  const pw = $('encPass').value
  const s = passwordStrength(pw)
  const m = $('passMeter'); m.style.width = (s.score * 20) + '%'; m.className = 's' + Math.min(s.score, 3) || ''
  m.className = s.score <= 1 ? '' : s.score === 2 ? 's2' : 's3'
  $('passHint').textContent = pw ? `Strength: ${s.label} · ~${s.entropy} bits entropy. You'll need this exact passphrase to decrypt.` : "You'll need this exact passphrase to decrypt. Use the Arsenal to forge one."
}
$('encPass').addEventListener('input', updatePassMeter)
$('togglePassVis').onclick = () => { const i = $('encPass'); i.type = i.type === 'password' ? 'text' : 'password' }
$('genPassBtn').onclick = async () => {
  const forged = genPassphrase(5)
  $('encPass').value = forged; updatePassMeter()
  const stamp = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  const stored = await pwdStoreGenerated(forged, 'LockBit passphrase · ' + stamp, '', '', 'Auto-saved from Encrypt page generator')
  toast(stored ? '⚄ Passphrase forged & sealed in Password Vault' : '⚄ Passphrase forged — unlock the Password Vault to auto-store generated passwords')
}

$('encryptBtn').onclick = async () => {
  try { await runEncrypt() } catch (e) {
    console.error(e)
    $('encProgressWrap').style.display = ''
    termLine($('encTerm'), '✕ FATAL: ' + e.message, 't-red')
    $('encResults').innerHTML = '<div class="hint" style="color:var(--red)">✕ Encryption failed: ' + esc(e.message) + ' — screenshot this + the bottom-left badge for support.</div>'
    const b = $('encryptBtn'); b.disabled = false; b.textContent = '⚿ Encrypt now'
    if (window.__lbErr) window.__lbErr(e.message)
  }
}
async function runEncrypt() {
  if (!encFiles.length) return toast('Stage at least one file or folder first', true)
  const algo = ALGOS[encState.algo]
  const passphrase = $('encPass').value
  const iterations = +$('encIter').value
  if (encState.keyMode === 'passphrase' && passphrase.length < 6) return toast('Passphrase must be at least 6 characters', true)
  const wantSeal = encState.keyMode === 'generated' && $('optSealVault').checked
  if (wantSeal && !isVaultUnlocked()) {
    const ok = await confirmAction('Vault is locked', 'You asked to seal generated keys into the vault, but the vault is locked. Continue WITHOUT sealing (keys will only be in the downloaded keyfile)?', 'Continue unsealed')
    if (!ok) { showPage('vault'); return }
  }
  const btn = $('encryptBtn'); btn.disabled = true; btn.textContent = 'Encrypting…'
  $('encProgressWrap').style.display = ''
  const term = $('encTerm'); term.innerHTML = ''
  $('encResults').innerHTML = ''
  termLine(term, `[$] lockbit --encrypt --algo ${algo.name} --files ${encFiles.length}`, 't-green')
  const outputs = []; const keyRecords = []
  let failed = 0
  try {
    for (let i = 0; i < encFiles.length; i++) {
      const { file, relPath } = encFiles[i]
      termLine(term, `[${i + 1}/${encFiles.length}] ${relPath}`, 't-cyan')
      const data = new Uint8Array(await file.arrayBuffer())
      const frac = { hash: 0.15, keys: 0.35, encrypt: 0.7, hmac: 0.85, done: 1 }
      const res = await encryptContainer({
        data, name: file.name, mime: file.type, algoId: encState.algo,
        keyMode: encState.keyMode === 'passphrase' ? 'passphrase' : 'rawkey',
        passphrase, iterations, hideName: $('optHideNames').checked,
        onStep: (k, msg) => { termLine(term, '  › ' + msg, 't-dim'); setBar('encBar', 'encBarLabel', ((i + (frac[k] ?? 0.5)) / encFiles.length) * 100) },
      })
      const outName = relPath + '.lockbit'
      outputs.push({ name: outName, bytes: res.bytes, sha: res.sha256, rawKey: res.rawKeyB64 })
      if (res.rawKeyB64) {
        keyRecords.push({ file: relPath, key: res.rawKeyB64, algo: algo.name })
        if (wantSeal && isVaultUnlocked()) {
          await vaultSealKey({ label: file.name + '.lockbit', algoId: encState.algo, rawKeyB64: res.rawKeyB64, jobId: uid() })
          termLine(term, '  › key sealed into vault ✔', 't-amber')
        }
      }
      await addLog('encrypt_success', `Sealed "${relPath}" with ${algo.name} [SHA-256:${res.sha256.slice(0, 12)}…]`, { algo: encState.algo, file: relPath, size: file.size })
      termLine(term, `  ✔ sealed → ${outName} (${fmtBytes(res.bytes.length)})`, 't-green')
      setBar('encBar', 'encBarLabel', ((i + 1) / encFiles.length) * 100)
    }
  } catch (err) {
    failed++
    termLine(term, '✕ ' + err.message, 't-red')
    try { await addLog('error', 'Encryption failed: ' + err.message) } catch {}
  }
  // downloads
  const links = []
  const makeUrl = (bytes, mime = 'application/octet-stream') => URL.createObjectURL(new Blob([bytes], { type: mime }))
  if ($('optZip').checked && outputs.length > 1) {
    const zip = new JSZip()
    outputs.forEach((o) => zip.file(o.name, o.bytes))
    if (keyRecords.length) zip.file('LOCKBIT-KEYS.txt', buildKeyfile(keyRecords))
    zip.file('lockbit-manifest.json', JSON.stringify(outputs.map((o) => ({ file: o.name, sha256: o.sha })), null, 2))
    const zb = await zip.generateAsync({ type: 'uint8array' })
    links.push({ label: `⬇ Download ZIP bundle (${outputs.length} containers${keyRecords.length ? ' + keyfile' : ''})`, url: makeUrl(zb, 'application/zip'), name: 'lockbit-bundle.zip' })
  } else {
    outputs.forEach((o) => links.push({ label: '⬇ ' + o.name, url: makeUrl(o.bytes), name: o.name.split('/').pop() }))
    if (keyRecords.length) links.push({ label: '⬇ LOCKBIT-KEYS.txt (secret!)', url: makeUrl(new TextEncoder().encode(buildKeyfile(keyRecords)), 'text/plain'), name: 'LOCKBIT-KEYS.txt' })
  }
  $('encResults').innerHTML = `
    ${keyRecords.length === 1 ? `<div class="mb"><div class="hint" style="color:var(--amber)">⚠ GENERATED KEY — copy it now or download the keyfile${wantSeal && isVaultUnlocked() ? ' (also sealed in your vault)' : ''}:</div><div class="keybox mt">${esc(keyRecords[0].key)}</div><div class="row mt"><button class="btn sm" id="copyGenKey">Copy key</button></div></div>` : ''}
    <div class="row">${links.map((l, i) => `<a class="btn sm ${i === 0 ? 'primary' : ''}" href="${l.url}" download="${esc(l.name)}">${esc(l.label)}</a>`).join('')}</div>
    <p class="hint mt">Originals on your device were not modified or deleted. Store the .lockbit containers + keys somewhere safe; the keyfile is a master secret — treat it like cash.</p>`
  if (keyRecords.length === 1) $('copyGenKey').onclick = () => copyText(keyRecords[0].key, 'Generated key copied')
  termLine(term, failed ? '✕ Pipeline finished with errors.' : '✔ All containers sealed. Stay frosty.', failed ? 't-red' : 't-green')
  await addLog('encrypt_success', `Batch complete: ${outputs.length} container(s) sealed with ${algo.name}${keyRecords.length ? `, ${keyRecords.length} key(s) generated` : ''}`)
  refreshStats(); renderVaultEntries()
  btn.disabled = false; btn.textContent = '⚿ Encrypt now'
  if (!failed) toast(`✔ ${outputs.length} file(s) sealed with ${algo.name}`)
}
function buildKeyfile(records) {
  return ['LOCKBIT KEYFILE — TOP SECRET',
    'These raw keys decrypt the .lockbit containers listed below. Anyone with this file can decrypt them.',
    'Store offline. Never email or upload it.', '',
    ...records.map((r) => `${r.file}  [${r.algo}]\n${r.key}`), '',
    `Generated: ${new Date().toISOString()}`].join('\n')
}

/* ================= IN-PLACE (File System Access) ================= */
/* Rewrites the user's own files ON DISK in realtime — no upload, no download.
   Chromium/desktop only; every entry point is feature-detected. */
const canFsFiles = typeof window !== 'undefined' && 'showOpenFilePicker' in window
const canFsDir = typeof window !== 'undefined' && 'showDirectoryPicker' in window

function encryptCredsOrNull() {
  const passphrase = $('encPass').value
  if (encState.keyMode === 'passphrase' && passphrase.length < 6) { toast('Passphrase must be at least 6 characters', true); return null }
  return {
    algoId: encState.algo,
    keyMode: encState.keyMode === 'passphrase' ? 'passphrase' : 'rawkey',
    passphrase,
    iterations: +$('encIter').value,
    hideName: $('optHideNames').checked,
    wantSeal: encState.keyMode === 'generated' && $('optSealVault').checked,
  }
}
async function permReadWrite(handle) {
  try { if (await handle.queryPermission({ mode: 'readwrite' }) === 'granted') return true } catch {}
  try { return (await handle.requestPermission({ mode: 'readwrite' })) === 'granted' } catch { return false }
}
async function writeAllToHandle(handle, bytes) {
  const w = await handle.createWritable({ keepExistingData: false })
  await w.write(bytes)
  await w.close()
}
async function* walkHandles(dir, base = '') {
  for await (const entry of dir.values()) {
    const path = base ? base + '/' + entry.name : entry.name
    if (entry.kind === 'directory') yield* walkHandles(entry, path)
    else yield { handle: entry, dir, path }
  }
}
async function pickDirectoryRW() {
  try { return await window.showDirectoryPicker({ mode: 'readwrite' }) }
  catch (e) {
    if (e && e.name === 'AbortError') return null
    try { return await window.showDirectoryPicker() }
    catch (e2) { if (e2 && e2.name === 'AbortError') return null; throw e2 }
  }
}
async function sealGeneratedKey(res, creds, label, term) {
  if (!res.rawKeyB64) return null
  if (creds.wantSeal && isVaultUnlocked()) {
    await vaultSealKey({ label, algoId: creds.algoId, rawKeyB64: res.rawKeyB64, jobId: uid() })
    termLine(term, '  › key sealed into vault ✔', 't-amber')
  }
  return { file: label, key: res.rawKeyB64, algo: ALGOS[creds.algoId].name }
}
function finishInPlaceEnc(term, done, keyRecords, algo) {
  termLine(term, `✔ In-place complete: ${done.length} file(s) rewritten on disk.`, 't-green')
  $('encResults').innerHTML = `
    ${done.length ? `<div class="hint mb" style="color:var(--green-soft)">⚡ Rewritten on disk (no downloads):</div><table>${done.map((n) => `<tr><td class="mono-sm">${esc(n)}</td></tr>`).join('')}</table>` : '<div class="hint" style="color:var(--red)">No files were transformed.</div>'}
    ${keyRecords.length === 1 ? `<div class="mb mt"><div class="hint" style="color:var(--amber)">⚠ GENERATED KEY — save it now (or download the keyfile):</div><div class="keybox mt">${esc(keyRecords[0].key)}</div></div>` : ''}
    ${keyRecords.length ? `<div class="row mt"><a class="btn sm primary" href="${URL.createObjectURL(new Blob([buildKeyfile(keyRecords)], { type: 'text/plain' }))}" download="LOCKBIT-KEYS.txt">⬇ Download LOCKBIT-KEYS.txt (secret!)</a></div>` : ''}
    <p class="hint mt">The plaintext originals no longer exist at those paths — only your key/passphrase (or vault entry) can restore them. Verify by decrypting in place.</p>`
  addLog('encrypt_success', `In-place batch complete: ${done.length} file(s) rewritten with ${algo.name} (no download mode)`)
  refreshStats()
  if (done.length) toast(`⚡ ${done.length} file(s) encrypted in place — no download`)
}
async function vaultSealConfirm(creds) {
  if (!creds.wantSeal || isVaultUnlocked()) return true
  const ok = await confirmAction('Vault is locked', 'Continue WITHOUT sealing generated keys into the vault? (Keys will be shown + downloadable after.)', 'Continue unsealed')
  if (!ok) showPage('vault')
  return ok
}

async function encryptInPlaceFiles() {
  if (!canFsFiles) return toast('In-place mode needs Chrome/Edge on desktop', true)
  const creds = encryptCredsOrNull(); if (!creds) return
  if (!await vaultSealConfirm(creds)) return
  let handles
  try { handles = await window.showOpenFilePicker({ multiple: true }) }
  catch (e) { if (e && e.name === 'AbortError') return; return toast('✕ ' + e.message, true) }
  if (!handles.length) return
  if (!await confirmAction('⚡ Overwrite in place?', `These ${handles.length} file(s) will be encrypted and OVERWRITTEN on disk immediately — no download copy is made, and the plaintext is gone. You will need the key/passphrase to restore them. Continue?`, '⚡ Overwrite files')) return
  $('encProgressWrap').style.display = ''
  const term = $('encTerm'); term.innerHTML = ''; $('encResults').innerHTML = ''
  const algo = ALGOS[creds.algoId]
  termLine(term, `[$] lockbit --encrypt-inplace --algo ${algo.name} --files ${handles.length} (no download)`, 't-green')
  const done = []; const keyRecords = []
  for (let i = 0; i < handles.length; i++) {
    const handle = handles[i]
    if (!await permReadWrite(handle)) { termLine(term, `✕ read/write permission denied: ${handle.name}`, 't-red'); continue }
    const file = await handle.getFile()
    termLine(term, `[${i + 1}/${handles.length}] ${file.name} → encrypting in place…`, 't-cyan')
    try {
      const data = new Uint8Array(await file.arrayBuffer())
      const res = await encryptContainer({ data, name: file.name, mime: file.type, algoId: creds.algoId, keyMode: creds.keyMode, passphrase: creds.passphrase, iterations: creds.iterations, hideName: creds.hideName })
      await writeAllToHandle(handle, res.bytes)
      let finalName = file.name
      if (typeof handle.move === 'function') { try { await handle.move(file.name + '.lockbit'); finalName = file.name + '.lockbit' } catch {} }
      const rec = await sealGeneratedKey(res, creds, finalName, term); if (rec) keyRecords.push(rec)
      try { await addLog('encrypt_success', `In-place encrypted "${file.name}" → "${finalName}" with ${algo.name} [SHA-256:${res.sha256.slice(0, 12)}…]`, { algo: creds.algoId, file: finalName, size: file.size }) } catch {}
      done.push(finalName)
      termLine(term, `  ✔ rewritten on disk → ${finalName}`, 't-green')
    } catch (e) { termLine(term, '  ✕ ' + e.message, 't-red'); try { await addLog('error', `In-place encryption failed for ${file.name}: ` + e.message) } catch {} }
    setBar('encBar', 'encBarLabel', ((i + 1) / handles.length) * 100)
  }
  finishInPlaceEnc(term, done, keyRecords, algo)
}

async function encryptInPlaceFolder() {
  if (!canFsDir) return toast('Folder in-place mode needs Chrome/Edge on desktop', true)
  const creds = encryptCredsOrNull(); if (!creds) return
  if (!await vaultSealConfirm(creds)) return
  let dir
  try { dir = await pickDirectoryRW() } catch (e) { return toast('✕ ' + e.message, true) }
  if (!dir) return
  if (!await permReadWrite(dir)) return toast('✕ Read/write permission denied for that folder', true)
  const items = []
  for await (const it of walkHandles(dir)) items.push(it)
  if (!items.length) return toast('That folder contains no files', true)
  if (!await confirmAction('⚡ Encrypt folder in place?', `All ${items.length} file(s) under "${dir.name}" will be replaced on disk by encrypted .lockbit versions in realtime — each plaintext original is removed only after its encrypted replacement is safely written. Continue?`, '⚡ Overwrite folder')) return
  $('encProgressWrap').style.display = ''
  const term = $('encTerm'); term.innerHTML = ''; $('encResults').innerHTML = ''
  const algo = ALGOS[creds.algoId]
  termLine(term, `[$] lockbit --encrypt-inplace --folder ${dir.name} --files ${items.length} (no download)`, 't-green')
  const done = []; const keyRecords = []
  for (let i = 0; i < items.length; i++) {
    const { handle, dir: parentDir, path } = items[i]
    const file = await handle.getFile()
    termLine(term, `[${i + 1}/${items.length}] ${path} → in place…`, 't-cyan')
    try {
      const data = new Uint8Array(await file.arrayBuffer())
      const res = await encryptContainer({ data, name: file.name, mime: file.type, algoId: creds.algoId, keyMode: creds.keyMode, passphrase: creds.passphrase, iterations: creds.iterations, hideName: creds.hideName })
      const newHandle = await parentDir.getFileHandle(file.name + '.lockbit', { create: true })
      await writeAllToHandle(newHandle, res.bytes)
      await parentDir.removeEntry(file.name)
      const finalPath = (path.includes('/') ? path.slice(0, path.lastIndexOf('/') + 1) : '') + file.name + '.lockbit'
      const rec = await sealGeneratedKey(res, creds, finalPath, term); if (rec) keyRecords.push(rec)
      try { await addLog('encrypt_success', `In-place (folder) encrypted "${path}" → "${finalPath}" with ${algo.name}`, { algo: creds.algoId, file: finalPath, size: file.size }) } catch {}
      done.push(finalPath)
      termLine(term, `  ✔ replaced on disk → ${finalPath}`, 't-green')
    } catch (e) { termLine(term, '  ✕ ' + e.message, 't-red'); try { await addLog('error', `In-place folder encryption failed for ${path}: ` + e.message) } catch {} }
    setBar('encBar', 'encBarLabel', ((i + 1) / items.length) * 100)
  }
  finishInPlaceEnc(term, done, keyRecords, algo)
}

async function resolveSecretFor(header, fileName, vaultCache) {
  if (decState.mode === 'passphrase') { const s = $('decPass').value; if (!s) throw new Error('Enter the passphrase'); return s }
  if (decState.mode === 'rawkey') {
    const base = fileName.replace(/\.lockbit$/i, '').toLowerCase()
    const s = keyfileMap[base] || keyfileMap['__single__'] || $('decRaw').value.replace(/\s+/g, '')
    if (!s) throw new Error('No raw key supplied (paste it or load the keyfile)')
    return s
  }
  const hit = await vaultKeyForFingerprint(header.keyFp)
  if (hit) return hit
  const id = $('decVaultPick').value
  if (!id) throw new Error('Vault locked or no matching key — unlock the vault / pick an entry')
  if (!vaultCache[id]) vaultCache[id] = await vaultRevealKey(id)
  return vaultCache[id]
}
function setupDecProgress() {
  $('decProgressWrap').style.display = ''
  const term = $('decTerm'); term.innerHTML = ''; $('decResults').innerHTML = ''
  return term
}
function finishInPlaceDec(term, done) {
  termLine(term, `✔ In-place restore complete: ${done.length} file(s) rewritten on disk.`, 't-green')
  $('decResults').innerHTML = done.length
    ? `<div class="hint mb" style="color:var(--green-soft)">⚡ Restored on disk (no downloads):</div><table>${done.map((n) => `<tr><td class="mono-sm">${esc(n)}</td></tr>`).join('')}</table>`
    : '<div class="hint" style="color:var(--red)">No containers were restored.</div>'
  refreshStats()
  if (done.length) toast(`⚡ ${done.length} file(s) restored in place`)
}

async function decryptInPlaceFiles() {
  if (!canFsFiles) return toast('In-place mode needs Chrome/Edge on desktop', true)
  let handles
  try { handles = await window.showOpenFilePicker({ multiple: true, types: [{ description: 'LockBit containers', accept: { 'application/octet-stream': ['.lockbit'] } }] }) }
  catch (e) {
    if (e && e.name === 'AbortError') return
    try { handles = await window.showOpenFilePicker({ multiple: true }) } catch { return }
  }
  if (!handles.length) return
  if (!await confirmAction('⚡ Restore in place?', `These ${handles.length} container(s) will be decrypted and OVERWRITTEN on disk with their original contents (and renamed back where the browser allows). Continue?`, '⚡ Restore files')) return
  const term = setupDecProgress()
  termLine(term, '[$] lockbit --decrypt-inplace (no download)', 't-cyan')
  const vaultCache = {}; const done = []
  for (let i = 0; i < handles.length; i++) {
    const handle = handles[i]
    if (!await permReadWrite(handle)) { termLine(term, `✕ permission denied: ${handle.name}`, 't-red'); continue }
    const file = await handle.getFile()
    termLine(term, `[${i + 1}/${handles.length}] ${file.name} → restoring in place…`, 't-cyan')
    try {
      const bytes = new Uint8Array(await file.arrayBuffer())
      const { header } = parseContainer(bytes)
      const secret = await resolveSecretFor(header, file.name, vaultCache)
      const { data, manifest } = await decryptContainer(bytes, secret)
      if (await sha256Hex(data) !== manifest.sha256) throw new Error('Fingerprint mismatch after decryption — aborting this file')
      await writeAllToHandle(handle, data)
      let finalName = file.name
      const stripped = file.name.replace(/\.lockbit$/i, '')
      if (stripped !== file.name && typeof handle.move === 'function') { try { await handle.move(stripped); finalName = stripped } catch {} }
      try { await addLog('decrypt_success', `In-place restored "${file.name}" → "${finalName}" [SHA-256 verified]`, { file: finalName }) } catch {}
      done.push(finalName)
      termLine(term, `  ✔ restored on disk → ${finalName}`, 't-green')
    } catch (e) { termLine(term, '  ✕ ' + e.message, 't-red'); try { await addLog('error', 'In-place decrypt failed: ' + e.message) } catch {}; toast('✕ ' + e.message, true) }
    setBar('decBar', 'decBarLabel', ((i + 1) / handles.length) * 100)
  }
  finishInPlaceDec(term, done)
}

async function decryptInPlaceFolder() {
  if (!canFsDir) return toast('Folder in-place mode needs Chrome/Edge on desktop', true)
  let dir
  try { dir = await pickDirectoryRW() } catch (e) { return toast('✕ ' + e.message, true) }
  if (!dir) return
  if (!await permReadWrite(dir)) return toast('✕ Read/write permission denied for that folder', true)
  const items = []
  for await (const it of walkHandles(dir)) if (/\.lockbit$/i.test(it.handle.name)) items.push(it)
  if (!items.length) return toast('No .lockbit containers found in that folder', true)
  if (!await confirmAction('⚡ Restore folder in place?', `All ${items.length} .lockbit container(s) under "${dir.name}" will be decrypted back to their original files on disk, and each container removed after a successful restore. Continue?`, '⚡ Restore folder')) return
  const term = setupDecProgress()
  termLine(term, `[$] lockbit --decrypt-inplace --folder ${dir.name} (no download)`, 't-cyan')
  const vaultCache = {}; const done = []
  for (let i = 0; i < items.length; i++) {
    const { handle, dir: parentDir, path } = items[i]
    const file = await handle.getFile()
    termLine(term, `[${i + 1}/${items.length}] ${path} → restoring…`, 't-cyan')
    try {
      const bytes = new Uint8Array(await file.arrayBuffer())
      const { header } = parseContainer(bytes)
      const secret = await resolveSecretFor(header, file.name, vaultCache)
      const { data, manifest } = await decryptContainer(bytes, secret)
      if (await sha256Hex(data) !== manifest.sha256) throw new Error('Fingerprint mismatch after decryption — aborting this file')
      const nh = await parentDir.getFileHandle(manifest.name, { create: true })
      await writeAllToHandle(nh, data)
      await parentDir.removeEntry(file.name)
      const finalPath = (path.includes('/') ? path.slice(0, path.lastIndexOf('/') + 1) : '') + manifest.name
      try { await addLog('decrypt_success', `In-place (folder) restored "${path}" → "${finalPath}" [verified]`, { file: finalPath }) } catch {}
      done.push(finalPath)
      termLine(term, `  ✔ restored on disk → ${finalPath}`, 't-green')
    } catch (e) { termLine(term, '  ✕ ' + e.message, 't-red'); try { await addLog('error', 'In-place folder decrypt failed: ' + e.message) } catch {} }
    setBar('decBar', 'decBarLabel', ((i + 1) / items.length) * 100)
  }
  finishInPlaceDec(term, done)
}

/* Wire in-place buttons + show/hide by FS Access support (module-end init) */
if (canFsFiles || canFsDir) {
  const ib = $('inPlaceBox'); if (ib) ib.style.display = ''
  const iu = $('inPlaceUnsupported'); if (iu) iu.style.display = 'none'
  const db = $('decInPlaceBox'); if (db) db.style.display = ''
  const du = $('decInPlaceUnsupported'); if (du) du.style.display = 'none'
  if (!canFsFiles) { const a = $('inPlaceFilesBtn'); if (a) a.disabled = true; const b = $('decInPlaceFilesBtn'); if (b) b.disabled = true }
  if (!canFsDir) { const a = $('inPlaceFolderBtn'); if (a) a.disabled = true; const b = $('decInPlaceFolderBtn'); if (b) b.disabled = true }
}
if ($('inPlaceFilesBtn')) $('inPlaceFilesBtn').onclick = () => { encryptInPlaceFiles().catch((e) => window.__lbErr && window.__lbErr(e.message)) }
if ($('inPlaceFolderBtn')) $('inPlaceFolderBtn').onclick = () => { encryptInPlaceFolder().catch((e) => window.__lbErr && window.__lbErr(e.message)) }
if ($('decInPlaceFilesBtn')) $('decInPlaceFilesBtn').onclick = () => { decryptInPlaceFiles().catch((e) => window.__lbErr && window.__lbErr(e.message)) }
if ($('decInPlaceFolderBtn')) $('decInPlaceFolderBtn').onclick = () => { decryptInPlaceFolder().catch((e) => window.__lbErr && window.__lbErr(e.message)) }

/* ================= DECRYPT ================= */
let decFiles = [] // {file, name}
const decState = { mode: 'passphrase' }
let keyfileMap = {}

function setDecMode(mode) {
  decState.mode = mode
  setKeyMode('decKeySeg', mode, () => {})
  $('decPassFields').style.display = mode === 'passphrase' ? '' : 'none'
  $('decRawFields').style.display = mode === 'rawkey' ? '' : 'none'
  $('decVaultFields').style.display = mode === 'vault' ? '' : 'none'
  if (mode === 'vault') fillDecryptVault()
}
document.querySelectorAll('#decKeySeg button').forEach((b) => b.onclick = () => setDecMode(b.dataset.mode))

async function addDecFiles(list) {
  for (const f of list) if (!decFiles.some((x) => x.file.name === f.name && x.file.size === f.size)) decFiles.push({ file: f, name: f.name })
  renderDecInfo()
}
async function renderDecInfo() {
  $('decFileHint').textContent = decFiles.length ? `${decFiles.length} container(s) staged` : 'Nothing selected yet'
  const clearRow = $('decClearRow'); if (clearRow) clearRow.style.display = decFiles.length ? '' : 'none'
  if (!decFiles.length) { $('decInfo').innerHTML = ''; return }
  let rows = ''
  for (let i = 0; i < decFiles.length; i++) {
    const d = decFiles[i]
    const rm = `<td style="text-align:right"><button type="button" class="btn sm danger" data-dec-rm="${i}" title="Remove">✕</button></td>`
    try {
      const slice = new Uint8Array(await d.file.slice(0, 65536).arrayBuffer())
      const { header } = parseContainer(slice)
      rows += `<tr><td>${esc(d.name)}</td><td><span class="chip">${esc(ALGOS[header.algo]?.name || header.algo)}</span></td><td class="mono-sm">${esc(header.keyMode)} · ${esc(header.name)} · ${fmtBytes(header.size)}</td>${rm}</tr>`
    } catch { rows += `<tr><td>${esc(d.name)}</td><td colspan="2" style="color:var(--amber)">unrecognised header — still attempted at decrypt</td>${rm}</tr>` }
  }
  $('decInfo').innerHTML = `<table><tr><th>Container</th><th>Algorithm</th><th>Header intel</th><th></th></tr>${rows}</table>`
  $('decInfo').querySelectorAll('[data-dec-rm]').forEach((b) => b.onclick = () => { decFiles.splice(+b.dataset.decRm, 1); renderDecInfo() })
}
$('decPicker').onchange = (e) => { addDecFiles([...e.target.files]); e.target.value = '' }
if ($('decClearBtn')) $('decClearBtn').onclick = () => { decFiles = []; renderDecInfo() }
for (const ev of ['dragover', 'dragenter']) $('decDropzone').addEventListener(ev, (e) => { e.preventDefault(); $('decDropzone').classList.add('dragging') })
for (const ev of ['dragleave', 'drop']) $('decDropzone').addEventListener(ev, (e) => { e.preventDefault(); $('decDropzone').classList.remove('dragging') })
$('decDropzone').addEventListener('drop', (e) => { e.preventDefault(); addDecFiles([...e.dataTransfer.files]) })

$('decKeyfile').onchange = async (e) => {
  const f = e.target.files[0]; if (!f) return
  const txt = await f.text()
  keyfileMap = {}
  for (const line of txt.split('\n')) {
    const m = line.match(/^(.+?)\s*::\s*([A-Za-z0-9+/=]{20,})\s*$/)
    if (m) keyfileMap[m[1].split('/').pop().replace(/\.lockbit$/i, '').toLowerCase()] = m[2]
    else if (/^[A-Za-z0-9+/=]{40,}$/.test(line.trim())) keyfileMap['__single__'] = line.trim()
  }
  toast(`▣ Keyfile parsed (${Object.keys(keyfileMap).length} key(s))`)
  e.target.value = ''
}
function fillDecryptVault() {
  const sel = $('decVaultPick'); const entries = getVaultEntries()
  const unlocked = isVaultUnlocked()
  sel.innerHTML = !unlocked
    ? '<option value="">— vault locked: unlock it on the Vault page —</option>'
    : entries.length ? entries.map((x) => `<option value="${x.id}">${esc(x.label)} · ${esc(ALGOS[x.algoId]?.name || x.algoId)} · fp:${x.fingerprint}</option>`).join('')
    : '<option value="">— no keys sealed yet —</option>'
  $('decVaultHint').textContent = unlocked
    ? 'Pick the sealed key for this container — or leave any entry selected and LockBit auto-matches by key fingerprint when the header carries one.'
    : 'Vault must be unlocked (Vault page) to use sealed keys.'
}

$('decryptBtn').onclick = async () => {
  if (!decFiles.length) return toast('Stage a .lockbit container first', true)
  const btn = $('decryptBtn'); btn.disabled = true; btn.textContent = 'Decrypting…'
  $('decProgressWrap').style.display = ''
  const term = $('decTerm'); term.innerHTML = ''
  $('decResults').innerHTML = ''
  termLine(term, '[$] lockbit --decrypt', 't-cyan')
  let vaultRawCache = {}
  const outputs = []
  try {
    for (let i = 0; i < decFiles.length; i++) {
      const d = decFiles[i]
      termLine(term, `[${i + 1}/${decFiles.length}] ${d.name}`, 't-cyan')
      const bytes = new Uint8Array(await d.file.arrayBuffer())
      const { header } = parseContainer(bytes)
      let secret = null
      if (decState.mode === 'passphrase') { secret = $('decPass').value; if (!secret) throw new Error('Enter the passphrase') }
      else if (decState.mode === 'rawkey') {
        const base = d.name.replace(/\.lockbit$/i, '').toLowerCase()
        secret = keyfileMap[base] || keyfileMap['__single__'] || $('decRaw').value.replace(/\s+/g, '')
        if (!secret) throw new Error('No raw key supplied (paste it or load the keyfile)')
      } else {
        // vault: auto-match by fingerprint first, else chosen entry
        secret = await vaultKeyForFingerprint(header.keyFp)
        if (!secret) {
          const id = $('decVaultPick').value
          if (!id) throw new Error('Vault locked or no matching key — unlock the vault / pick an entry')
          if (!vaultRawCache[id]) vaultRawCache[id] = await vaultRevealKey(id)
          secret = vaultRawCache[id]
        } else termLine(term, '  › vault key auto-matched by fingerprint ✔', 't-amber')
      }
      termLine(term, `  › opening ${ALGOS[header.algo]?.name || header.algo} container (keyMode: ${header.keyMode})…`, 't-dim')
      const { data, manifest } = await decryptContainer(bytes, secret)
      const actual = await sha256Hex(data)
      if (actual !== manifest.sha256) throw new Error('Fingerprint mismatch after decryption — aborting this file')
      const outPath = header.hideName ? manifest.name : manifest.name
      outputs.push({ name: outPath, bytes: data, mime: manifest.mime })
      await addLog('decrypt_success', `Opened "${d.name}" → "${outPath}" with ${ALGOS[header.algo]?.name || header.algo} [SHA-256 verified]`, { file: d.name })
      termLine(term, `  ✔ restored → ${outPath} (${fmtBytes(data.length)}) · fingerprint verified`, 't-green')
      setBar('decBar', 'decBarLabel', ((i + 1) / decFiles.length) * 100)
    }
  } catch (err) {
    termLine(term, '✕ ' + err.message, 't-red')
    try { await addLog('error', 'Decryption failed: ' + err.message) } catch {}
    toast('✕ ' + err.message, true)
  }
  if (outputs.length) {
    const links = []
    if (outputs.length > 1 && $('optDecZip') && $('optDecZip').checked) {
      const zip = new JSZip(); outputs.forEach((o) => zip.file(o.name, o.bytes))
      const zb = await zip.generateAsync({ type: 'uint8array' })
      links.push({ url: URL.createObjectURL(new Blob([zb], { type: 'application/zip' })), name: 'lockbit-restored.zip', label: `⬇ Download restored ZIP (${outputs.length} files)` })
    } else {
      outputs.forEach((o) => links.push({ url: URL.createObjectURL(new Blob([o.bytes], { type: o.mime })), name: o.name, label: '⬇ ' + o.name }))
    }
    $('decResults').innerHTML = `<div class="row">${links.map((l, i) => `<a class="btn sm ${i === 0 ? 'primary' : ''}" href="${l.url}" download="${esc(l.name)}">${esc(l.label)}</a>`).join('')}</div>`
    termLine(term, '✔ Decryption complete. Files verified against SHA-256 fingerprints.', 't-green')
    toast(`✔ ${outputs.length} file(s) restored & verified`)
  }
  btn.disabled = false; btn.textContent = '🔓 Decrypt & download'
  refreshStats()
}

/* ================= VAULT ================= */
function renderVault() {
  const meta = vaultMeta()
  $('vaultSetupForm').style.display = meta ? 'none' : ''
  $('vaultUnlockForm').style.display = meta ? '' : 'none'
  const unlocked = isVaultUnlocked()
  $('vaultLockedBox').style.display = unlocked ? 'none' : ''
  $('vaultOpenBox').style.display = unlocked ? '' : 'none'
  if (meta && !unlocked) $('vaultState').innerHTML = `<div class="card mb" style="border-color:var(--amber)"><span class="chip amber">VAULT SEALED</span> <span class="hint">Created ${esc(new Date(meta.created).toLocaleString())} · PBKDF2-SHA256 × ${meta.iter.toLocaleString()}</span></div>`
  else if (meta && unlocked) $('vaultState').innerHTML = `<div class="card mb"><span class="chip">VAULT OPEN</span> <span class="hint">Master key resident in memory only · lock it when you step away</span></div>`
  else $('vaultState').innerHTML = ''
  renderVaultEntries(); refreshChrome()
}
function renderVaultEntries() {
  const wrap = $('vaultEntries'); const entries = getVaultEntries()
  if (!wrap) return
  wrap.innerHTML = entries.length ? `<table><tr><th>Label</th><th>Algorithm</th><th>Fingerprint</th><th>Sealed</th><th style="text-align:right">Actions</th></tr>${entries.map((e) => `
    <tr><td>${esc(e.label)}</td><td><span class="chip">${esc(ALGOS[e.algoId]?.name || e.algoId)}</span></td>
    <td class="mono-sm">fp:${e.fingerprint}</td><td class="mono-sm">${esc(new Date(e.created).toLocaleString())}</td>
    <td style="text-align:right;white-space:nowrap">
      <button class="btn sm" data-usekey="${e.id}">Use in Decrypt</button>
      <button class="btn sm" data-copykey="${e.id}" ${isVaultUnlocked() ? '' : 'disabled'}>Copy key</button>
      <button class="btn sm danger" data-delkey="${e.id}">✕</button>
    </td></tr>`).join('')}</table>`
    : '<div class="empty">No keys sealed yet. Generate a key during encryption (with vault unlocked) to store one here.</div>'
  wrap.querySelectorAll('[data-copykey]').forEach((b) => b.onclick = async () => {
    try { const raw = await vaultRevealKey(b.dataset.copykey); await copyText(raw, 'Vault key copied — handle like a master secret') }
    catch (err) { toast('✕ ' + err.message, true) }
  })
  wrap.querySelectorAll('[data-usekey]').forEach((b) => b.onclick = () => {
    setDecMode('vault'); showPage('decrypt'); fillDecryptVault()
    const sel = $('decVaultPick'); if (sel) sel.value = b.dataset.usekey
    toast('▣ Vault key staged for decryption')
  })
  wrap.querySelectorAll('[data-delkey]').forEach((b) => b.onclick = async () => {
    if (!await confirmAction('Delete vault entry?', 'This sealed key will be permanently removed from this device. Files sealed with it will no longer open via the vault.', 'Delete key')) return
    vaultDeleteEntry(b.dataset.delkey)
    await addLog('key_deleted', 'Vault entry deleted')
    renderVaultEntries(); refreshStats(); toast('Vault entry destroyed')
  })
}
function updateVaultMeter() {
  const s = passwordStrength($('vaultNewPass').value)
  const m = $('vaultMeter'); m.style.width = (s.score * 20) + '%'; m.className = s.score <= 1 ? '' : s.score === 2 ? 's2' : 's3'
}
$('vaultNewPass').addEventListener('input', updateVaultMeter)
$('vaultSetupBtn').onclick = async () => {
  const p1 = $('vaultNewPass').value, p2 = $('vaultNewPass2').value
  if (p1.length < 8) return toast('Master passphrase needs 8+ characters', true)
  if (p1 !== p2) return toast('Master passphrases do not match', true)
  try { await vaultSetup(p1); $('vaultNewPass').value = $('vaultNewPass2').value = ''; toast('✔ Vault created & unlocked'); renderVault(); refreshStats() }
  catch (e) { toast('✕ ' + e.message, true) }
}
$('vaultUnlockBtn').onclick = async () => {
  try { await vaultUnlock($('vaultPass').value); $('vaultPass').value = ''; toast('✔ Vault unlocked'); renderVault(); fillDecryptVault() }
  catch (e) { toast('✕ ' + e.message, true) }
}
$('vaultPass').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('vaultUnlockBtn').click() })
$('vaultLockBtn').onclick = async () => { vaultLock(); await addLog('vault_locked', 'Vault locked by operator'); renderVault(); fillDecryptVault(); toast('Vault locked') }
$('vaultDestroyBtn').onclick = async () => {
  if (!await confirmAction('Destroy the vault?', 'ALL sealed keys on this device will be permanently deleted. Files sealed with those keys cannot be opened via this vault again.', '☠ Destroy vault')) return
  localStorage.removeItem('lb_vault'); localStorage.removeItem('lb_vault_entries'); vaultLock()
  await addLog('vault_destroyed', 'Vault and all sealed entries destroyed')
  renderVault(); refreshStats(); toast('Vault destroyed')
}

/* ================= LOGS ================= */
function logMatcher(l, filter, q) {
  let ok = true
  const t = String((l && l.type) || '')
  if (filter === 'encrypt') ok = t.startsWith('encrypt')
  else if (filter === 'decrypt') ok = t.startsWith('decrypt')
  else if (filter === 'vault') ok = t.startsWith('vault') || t.startsWith('key')
  else if (filter === 'note') ok = t.startsWith('note')
  else if (filter === 'key') ok = t.startsWith('key')
  else if (filter === 'error') ok = t.startsWith('error') || t.includes('failed')
  else if (filter === 'system') ok = t === 'system' || t.startsWith('connection')
  if (q) ok = ok && JSON.stringify(l).toLowerCase().includes(q.toLowerCase())
  return ok
}
function renderLogs() {
  const filter = $('logFilter').value, q = $('logSearch').value
  const readFilter = $('logReadFilter') ? $('logReadFilter').value : 'all'
  let logs = getLogs().filter((l) => logMatcher(l, filter, q))
  if (readFilter === 'unread') logs = logs.filter((l) => !l.read)
  else if (readFilter === 'read') logs = logs.filter((l) => l.read)
  const unread = getLogs().filter((l) => !l.read).length
  const uc = $('logUnreadCount')
  if (uc) uc.textContent = unread ? (unread + ' unread') : 'all caught up ✔'
  logs = logs.slice(0, 250)
  $('logsTableWrap').innerHTML = logs.length
    ? `<div style="overflow-x:auto"><table><tr><th>Timestamp</th><th>Event</th><th>Detail</th><th>Algo</th><th></th></tr>${logs.map((l) => `
      <tr class="${l.read ? 'log-read' : 'log-unread'}"><td class="mono-sm" style="white-space:nowrap">${l.read ? '' : '<span class="log-dot"></span>'}${esc(new Date(l.ts).toLocaleString())}</td><td>${typeChip(l.type)}</td>
      <td>${esc(l.detail)}${l.file ? `<div class="mono-sm">${esc(l.file)}</div>` : ''}</td>
      <td>${l.algo ? `<span class="chip cyan">${esc(ALGOS[l.algo]?.name || l.algo)}</span>` : '<span class="mono-sm">—</span>'}</td>
      <td style="white-space:nowrap"><button class="btn sm ${l.read ? '' : 'primary'}" data-logtoggle="${l.id}" title="${l.read ? 'Mark as unread' : 'Mark as read'}">${l.read ? 'Mark unread' : '● Mark read'}</button></td></tr>`).join('')}</table></div>`
    : '<div class="empty">No log entries match. Operations land here automatically.</div>'
}
$('logFilter').onchange = renderLogs
$('logReadFilter').onchange = renderLogs
$('logMarkAllBtn').onclick = async () => {
  markAllLogsRead()
  try { await markAllLogsReadCloud() } catch { /* local state still updated */ }
  renderLogs(); refreshStats()
  toast('✔ All audit logs marked as read')
}
$('logsTableWrap').addEventListener('click', async (ev) => {
  const b = ev.target.closest('[data-logtoggle]')
  if (!b) return
  const id = b.getAttribute('data-logtoggle')
  const entry = getLogs().find((l) => l.id === id)
  if (!entry) return
  const next = !entry.read
  setLogRead(id, next)
  try { await setLogReadCloud(id, next) } catch { /* local state still updated */ }
  renderLogs(); refreshStats()
})
$('logSearch').addEventListener('input', renderLogs)
$('exportLogsBtn').onclick = () => {
  downloadBytes(new TextEncoder().encode(JSON.stringify(getLogs(), null, 2)), 'lockbit-audit-logs.json', 'application/json')
  addLog('system', 'Audit log exported as JSON')
}
$('clearLogsBtn').onclick = async () => {
  if (!await confirmAction('Purge audit logs?', 'All local log entries will be deleted. (Copies already synced to Firebase are not affected.)', 'Purge logs')) return
  clearLogs(); await addLog('system', 'Audit log purged by operator'); renderLogs(); refreshStats(); toast('Logs purged')
}

/* ================= ARSENAL ================= */
let rsaPair = null
try { rsaPair = JSON.parse(localStorage.getItem('lb_rsa') || 'null') } catch { rsaPair = null }
async function renderRsa() {
  if (!rsaPair) { $('rsaOut').innerHTML = '<div class="hint">No keypair yet — generate one to run the GPG lab.</div>'; return }
  const fp = (await sha256Hex(JSON.stringify(rsaPair.pub))).slice(0, 32)
  $('rsaOut').innerHTML = `
    <div class="hint">Keypair fingerprint <span class="chip cyan">${fp}…</span> · RSA-OAEP-SHA256 2048 · stored only on this device</div>
    <label class="f">Public key (JWK) — shareable</label>
    <div class="keybox" style="border-color:var(--line2);color:var(--green-soft);max-height:90px;overflow:auto">${esc(JSON.stringify(rsaPair.pub))}</div>
    <div class="row mt"><button class="btn sm" id="rsaCopyPub">Copy public key</button><button class="btn sm" id="rsaCopyPriv">Copy private key ⚠</button></div>`
  $('rsaCopyPub').onclick = () => copyText(JSON.stringify(rsaPair.pub), 'Public key copied')
  $('rsaCopyPriv').onclick = () => copyText(JSON.stringify(rsaPair.priv), 'Private key copied — keep secret!')
}
$('rsaGenBtn').onclick = async () => {
  rsaPair = await rsaGenerate()
  localStorage.setItem('lb_rsa', JSON.stringify(rsaPair))
  await addLog('system', 'RSA-OAEP 2048 keypair generated (GPG lab)')
  renderRsa(); toast('✔ RSA keypair generated')
}
$('rsaEncBtn').onclick = async () => {
  if (!rsaPair) return toast('Generate a keypair first', true)
  const txt = $('rsaPlain').value
  if (!txt) return toast('Enter plaintext to encrypt', true)
  try { $('rsaCipher').value = await rsaEncryptText(rsaPair.pub, txt); await addLog('system', 'RSA-OAEP text encryption performed'); toast('✔ Encrypted with public key') }
  catch (e) { toast('✕ ' + e.message, true) }
}
$('rsaDecBtn').onclick = async () => {
  if (!rsaPair) return toast('No private key on this device', true)
  try { $('rsaPlain').value = await rsaDecryptText(rsaPair.priv, $('rsaCipher').value.trim()); await addLog('system', 'RSA-OAEP text decryption performed'); toast('✔ Decrypted with private key') }
  catch (e) { toast('✕ Decryption failed — wrong key or corrupted ciphertext', true) }
}
async function hashShow(label, buf) {
  const h256 = await sha256Hex(buf)
  let h512 = ''
  try { h512 = [...new Uint8Array(await crypto.subtle.digest('SHA-512', buf))].map((b) => b.toString(16).padStart(2, '0')).join('') } catch {}
  $('hashOut').innerHTML = `<div class="hint mb">${esc(label)}</div>
    <label class="f">SHA-256</label><div class="keybox" style="border-color:var(--line2);color:var(--green-soft)">${h256}</div>
    ${h512 ? `<label class="f">SHA-512</label><div class="keybox" style="border-color:var(--line2);color:var(--cyan);max-height:110px;overflow:auto">${h512}</div>` : ''}`
  await addLog('system', `Fingerprint computed (${label}) [SHA-256:${h256.slice(0, 12)}…]`)
}
$('hashTextBtn').onclick = () => {
  const t = $('hashText').value
  if (!t) return toast('Type some text first', true)
  hashShow(`text: "${t.slice(0, 40)}${t.length > 40 ? '…' : ''}"`, new TextEncoder().encode(t))
}
$('hashFile').onchange = async (e) => {
  const f = e.target.files[0]; if (!f) return
  hashShow(`file: ${f.name} (${fmtBytes(f.size)})`, await f.arrayBuffer())
  e.target.value = ''
}
$('forgeLen').addEventListener('input', () => $('forgeLenVal').textContent = $('forgeLen').value)
$('forgeBtn').onclick = () => {
  $('forgeOut').textContent = genPassword(+$('forgeLen').value, { digits: $('forgeDigits').checked, symbols: $('forgeSymbols').checked })
}
$('forgeCopyBtn').onclick = () => copyText($('forgeOut').textContent, 'Forged password copied')
$('diceBtn').onclick = () => { $('diceOut').textContent = genPassphrase(5) }
$('diceCopyBtn').onclick = () => copyText($('diceOut').textContent, 'Passphrase copied')
$('forgeStoreBtn').onclick = async () => {
  const pw = $('forgeOut').textContent.trim()
  if (!pw || pw.startsWith('—')) { toast('Forge a password first', true); return }
  const stamp = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  const stored = await pwdStoreGenerated(pw, 'Generated password · ' + stamp, '', '', 'Saved from Arsenal Password Forge')
  toast(stored ? '✔ Stored in Password Vault' : '⚠ Password Vault is locked — unlock it (Password Vault tab) to store', !stored)
}
$('diceStoreBtn').onclick = async () => {
  const pw = $('diceOut').textContent.trim()
  if (!pw || pw.startsWith('—')) { toast('Roll a passphrase first', true); return }
  const stamp = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  const stored = await pwdStoreGenerated(pw, 'Diceware passphrase · ' + stamp, '', '', 'Saved from Arsenal diceware roller')
  toast(stored ? '✔ Stored in Password Vault' : '⚠ Password Vault is locked — unlock it (Password Vault tab) to store', !stored)
}

/* ================= SETTINGS / FIREBASE ================= */
function renderFbSettings() {
  const cfg = storedConfig() || {}
  $('fbApiKey').value = cfg.apiKey || ''; $('fbAuthDomain').value = cfg.authDomain || ''
  $('fbProjectId').value = cfg.projectId || ''; $('fbStorageBucket').value = cfg.storageBucket || ''
  $('fbSender').value = cfg.messagingSenderId || ''; $('fbAppId').value = cfg.appId || ''
  $('fbState').innerHTML = isConfigured()
    ? `<span class="chip">● LIVE SYNC</span> <span class="hint">Mirroring audit logs to Firestore project <b style="color:var(--green-soft)">${esc(cfg.projectId)}</b> · collection <span class="kbd">lockbit_logs</span></span>`
    : `<span class="chip amber">● LOCAL DEMO MODE</span> <span class="hint">Logs &amp; vault live only in this browser until you connect Firebase below (or via VITE_FIREBASE_* env vars).</span>`
  refreshChrome()
}
$('fbSaveBtn').onclick = async () => {
  const cfg = {
    apiKey: $('fbApiKey').value.trim(), authDomain: $('fbAuthDomain').value.trim(),
    projectId: $('fbProjectId').value.trim(), storageBucket: $('fbStorageBucket').value.trim(),
    messagingSenderId: $('fbSender').value.trim(), appId: $('fbAppId').value.trim(),
  }
  if (!cfg.apiKey || !cfg.projectId || !cfg.appId) return toast('API key, Project ID and App ID are required', true)
  saveConfig(cfg); renderFbSettings(); refreshStats()
  await addLog('system', `Firebase config saved — syncing logs to project "${cfg.projectId}"`)
  toast('✔ Firebase config saved — logs now mirror to Firestore')
}
$('fbTestBtn').onclick = async () => {
  const btn = $('fbTestBtn'); btn.disabled = true; btn.textContent = 'Testing…'
  try { const r = await testConnection(); toast(`✔ Firebase connected — test doc ${r.id} written to lockbit_logs`); await addLog('connection_test', `Firestore connection test OK (project ${r.projectId})`) }
  catch (e) { toast('✕ Firebase test failed: ' + e.message, true); await addLog('error', 'Firebase connection test failed: ' + e.message) }
  btn.disabled = false; btn.textContent = 'Test connection'
}
$('fbClearBtn').onclick = async () => {
  saveConfig(null); renderFbSettings(); refreshStats()
  await addLog('system', 'Firebase disconnected — back to local demo mode')
  toast('Firebase disconnected')
}
$('wipeBtn').onclick = async () => {
  if (!await confirmAction('☠ WIPE EVERYTHING?', 'All local LockBit data (logs, vault & sealed keys, Firebase config, RSA keys) will be permanently deleted from this device. Downloaded .lockbit files are unaffected.', '☠ Wipe it all')) return
  wipeAll(); localStorage.removeItem('lb_rsa')
  rsaPair = null; encFiles = []; decFiles = []
  renderEncFiles(); renderDecInfo(); renderVault(); renderFbSettings(); renderRsa()
  await addLog('system', 'Local LockBit data wiped by operator — fresh install state')
  refreshStats(); renderDashLogs(); showPage('dashboard')
  toast('Local data wiped')
}

/* ================= boot ================= */
async function probeCrypto() {
  try {
    const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode('lockbit-probe'))
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, k, c)
    $('cryptoStatus').textContent = 'WebCrypto: AES-GCM ready'
    $('modCrypto').textContent = 'AES-GCM ✔'
  } catch {
    $('cryptoStatus').textContent = 'WebCrypto: NOT AVAILABLE (needs HTTPS / localhost)'
    $('cryptoDot').style.background = 'var(--red)'
    $('modCrypto').textContent = 'unavailable'
  }
}
;(async function boot() {
  window.__LOCKBIT_BOOTED__ = true
  const jsEl = $('jsStatus'); if (jsEl) jsEl.textContent = 'UI engine: full module online'
  const eb = $('engineBadge'); if (eb) eb.textContent = 'engine: inline ✔ + module ✔'
  renderAlgoPicker(); setEncKeyMode('passphrase'); setDecMode('passphrase')
  renderVaultEntries(); renderRsa(); renderFbSettings(); refreshStats(); renderDashLogs()
  await probeCrypto(); refreshChrome()
  if (!getLogs().length) await addLog('system', 'LockBit studio initialised — audit log database online (local)')
  await typeLines($('bootTerm'), [
    ['$ lockbit --boot --gui hacker-vibe', 't-dim', 10],
    ['▣ WebCrypto engine .......... ' + ($('modCrypto').textContent.includes('✔') ? 'ONLINE' : 'CHECK'), 't-green', 12],
    ['▣ Cipher suites ............. AES-256-GCM / AES-128-GCM / AES-256-CBC+HMAC', 't-green', 12],
    [`▣ Audit-log database ........ ${isConfigured() ? 'FIREBASE LIVE → ' + storedConfig().projectId : 'LOCAL DEMO (connect Firebase in Settings)'}`, 't-cyan', 12],
    [`▣ Key vault ................. ${vaultMeta() ? (isVaultUnlocked() ? 'UNLOCKED' : 'SEALED — unlock on Vault page') : 'NOT CREATED'}`, vaultMeta() ? 't-amber' : 't-dim', 12],
    ['▣ Plaintext egress .......... NONE — encryption is 100% on-device', 't-green', 12],
    ['', '', 5],
    ['root@lockbit:~# awaiting orders, operator_ █', 't-green', 18],
  ])
  refreshStats(); renderDashLogs()
  const h0 = pageFromUrl()
  if (h0 && h0 !== 'dashboard') showPage(h0)
  else if (h0 === 'dashboard' && location.hash.startsWith('#page-')) goAppRoute()
})().catch((e) => { console.error(e); if (window.__lbErr) window.__lbErr(e.message) })

/* ---------------- password vault (Google import) ---------------- */
const PWD_AUTOLOCK_MS = 5 * 60 * 1000
let pwdLockAt = 0
let pwdTimerInt = null
let pwdEditingId = null

function pwdMsg(id, text) { const el = $(id); if (el) el.textContent = text || '' }

/* Store a just-generated password into the vault (only when unlocked). Returns true when sealed. */
async function pwdStoreGenerated(password, name, url, username, note) {
  if (!password || !pwdIsUnlocked()) return false
  try {
    await pwdAddEntries([{ name: name || 'Generated password', url: url || '', username: username || '', password, note: note || '' }], 'generated')
    await addLog('password_generated_stored', `Stored generated password "${name || 'Generated password'}" in Password Vault`)
    return true
  } catch { return false }
}

async function pwdSaveEdit(id) {
  const name = $('pe-name').value.trim()
  const url = $('pe-url').value.trim()
  const username = $('pe-user').value.trim()
  const password = $('pe-pass').value
  const note = $('pe-note').value.trim()
  if (!password) { toast('Password cannot be empty', true); return }
  try {
    await pwdUpdateEntry(id, { name: name || 'Untitled', url, username, password, note })
    await addLog('password_updated', `Updated credential "${name || 'Untitled'}"${url ? ' (' + url + ')' : ''} in Password Vault`)
    pwdEditingId = null
    renderPwdEntries()
    toast('✔ Credential updated & re-sealed')
  } catch (e) { toast('⚠ ' + e.message, true) }
}

function renderPasswords() {
  const has = pwdHasVault()
  const open = pwdIsUnlocked()
  $('pwdNoVault').style.display = has ? 'none' : ''
  $('pwdLocked').style.display = has && !open ? '' : 'none'
  $('pwdUnlocked').style.display = open ? '' : 'none'
  if (open) { renderPwdEntries(); pwdArmLock() } else pwdDisarmLock()
}

function renderPwdEntries() {
  let list = []
  try { list = pwdList() } catch { list = [] }
  const q = ($('pwdSearch').value || '').trim().toLowerCase()
  $('pwdCount').textContent = String(list.length)
  const filtered = q ? list.filter((e) => [e.name, e.url, e.username, e.note].some((v) => String(v || '').toLowerCase().includes(q))) : list
  const box = $('pwdList')
  if (!filtered.length) {
    box.innerHTML = '<p class="hint" style="text-align:left">' + (list.length ? 'No credentials match your search.' : 'Vault is empty — import your Google CSV or add an entry above.') + '</p>'
    return
  }
  box.innerHTML = filtered.map((e) => {
    if (e.id === pwdEditingId) return `
    <div class="pwd-row pwd-editrow">
      <div class="pwd-editform">
        <div class="pwd-edit-grid">
          <div><label class="f">Site / app name</label><input type="text" id="pe-name" value="${esc(e.name)}" /></div>
          <div><label class="f">URL</label><input type="text" id="pe-url" value="${esc(e.url)}" /></div>
          <div><label class="f">Username</label><input type="text" id="pe-user" value="${esc(e.username)}" autocomplete="off" /></div>
          <div><label class="f">Note (optional)</label><input type="text" id="pe-note" value="${esc(e.note)}" /></div>
          <div class="full"><label class="f">Password</label><input type="text" id="pe-pass" value="${esc(e.password)}" autocomplete="off" /></div>
        </div>
        <div class="pwd-actions" style="justify-content:flex-start;margin-top:10px">
          <button class="btn sm primary" data-pwd-save="${e.id}">Save changes</button>
          <button class="btn sm" data-pwd-regen="${e.id}">⚄ Regenerate</button>
          <button class="btn sm danger" data-pwd-cancel="${e.id}">Cancel</button>
        </div>
      </div>
    </div>`
    return `
    <div class="pwd-row">
      <div class="pwd-meta">
        <div class="pwd-name">${esc(e.name || '(no name)')}</div>
        <div class="pwd-sub">${esc(e.username || '—')}${e.url ? ' · ' + esc(e.url) : ''}</div>
        ${e.note ? `<div class="pwd-note">${esc(e.note)}</div>` : ''}
      </div>
      <div class="pwd-passbox"><span class="pwd-pass">••••••••••</span></div>
      <div class="pwd-actions">
        <button class="btn sm" data-pwd-reveal="${e.id}">Reveal</button>
        <button class="btn sm" data-pwd-copy="${e.id}">Copy</button>
        <button class="btn sm" data-pwd-edit="${e.id}">Edit</button>
        <button class="btn sm danger" data-pwd-del="${e.id}">Delete</button>
      </div>
    </div>`}).join('')
}

$('pwdList').addEventListener('click', async (ev) => {
  const t = ev.target.closest('button')
  if (!t) return
  const id = t.getAttribute('data-pwd-reveal') || t.getAttribute('data-pwd-copy') || t.getAttribute('data-pwd-del') || t.getAttribute('data-pwd-edit') || t.getAttribute('data-pwd-save') || t.getAttribute('data-pwd-cancel') || t.getAttribute('data-pwd-regen')
  if (!id) return
  let entry = null
  try { entry = pwdList().find((e) => e.id === id) } catch { entry = null }
  if (t.hasAttribute('data-pwd-edit')) {
    pwdEditingId = id
    renderPwdEntries()
    const f = $('pe-name'); if (f) { f.focus(); f.select() }
    return
  }
  if (t.hasAttribute('data-pwd-cancel')) { pwdEditingId = null; renderPwdEntries(); return }
  if (t.hasAttribute('data-pwd-regen')) {
    const el = $('pe-pass')
    if (el) el.value = genPassword(+$('pgLen').value || 20, { digits: $('pgDigits').checked, symbols: $('pgSymbols').checked })
    return
  }
  if (t.hasAttribute('data-pwd-save')) { await pwdSaveEdit(id); return }
  if (t.hasAttribute('data-pwd-reveal') && entry) {
    const row = t.closest('.pwd-row')
    const passEl = row ? row.querySelector('.pwd-pass') : null
    if (!passEl) return
    const shown = passEl.textContent !== '••••••••••'
    passEl.textContent = shown ? '••••••••••' : entry.password
    t.textContent = shown ? 'Reveal' : 'Hide'
  } else if (t.hasAttribute('data-pwd-copy') && entry) {
    await copyText(entry.password, 'Password copied to clipboard')
  } else if (t.hasAttribute('data-pwd-del')) {
    const ok = await confirmAction('Delete credential', 'Remove this entry from the sealed password vault? This cannot be undone.', 'Delete')
    if (!ok) return
    await pwdRemoveEntry(id)
    if (pwdEditingId === id) pwdEditingId = null
    await addLog('password_deleted', 'Removed a credential from the password vault')
    renderPwdEntries()
    toast('Entry deleted from vault')
  }
})
$('pwdList').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && pwdEditingId) { e.preventDefault(); pwdSaveEdit(pwdEditingId) }
})
$('pwdSearch').addEventListener('input', () => renderPwdEntries())

function pwdArmLock() {
  pwdLockAt = Date.now() + PWD_AUTOLOCK_MS
  if (pwdTimerInt) return
  pwdTimerInt = setInterval(() => {
    if (!pwdIsUnlocked()) { pwdDisarmLock(); return }
    const left = Math.max(0, pwdLockAt - Date.now())
    const el = $('pwdLockTimer')
    if (el) el.textContent = String(Math.floor(left / 60000)).padStart(2, '0') + ':' + String(Math.floor((left % 60000) / 1000)).padStart(2, '0')
    if (left <= 0) pwdDoLock(true)
  }, 1000)
}
function pwdDisarmLock() { if (pwdTimerInt) { clearInterval(pwdTimerInt); pwdTimerInt = null } }
;['pointerdown', 'keydown'].forEach((ev) => document.addEventListener(ev, () => { if (pwdIsUnlocked()) pwdLockAt = Date.now() + PWD_AUTOLOCK_MS }, true))

async function pwdDoLock(auto = false) {
  pwdLock()
  pwdEditingId = null
  const s = $('pwdSearch'); if (s) s.value = ''
  renderPasswords()
  toast(auto ? 'Password vault auto-locked after 5 minutes idle' : 'Password vault locked')
  try { await addLog('password_locked', auto ? 'Password vault auto-locked (idle timeout)' : 'Password vault locked by user') } catch { /* ignore */ }
}
$('pwdLockBtn').onclick = () => { pwdDoLock(false) }

$('pwdNewPass').addEventListener('input', () => {
  const v = $('pwdNewPass').value
  if (!v) { pwdMsg('pwdStrength', ''); return }
  const s = passwordStrength(v)
  pwdMsg('pwdStrength', 'Strength: ' + s.label + ' · score ' + s.score + '/5 · entropy ~' + s.entropy + ' bits')
})
$('pwdCreateBtn').onclick = async () => {
  const p1 = $('pwdNewPass').value; const p2 = $('pwdNewPass2').value
  if (p1.length < 8) { pwdMsg('pwdCreateMsg', '⚠ Passphrase must be at least 8 characters.'); return }
  if (p1 !== p2) { pwdMsg('pwdCreateMsg', '⚠ Passphrases do not match.'); return }
  try {
    $('pwdCreateBtn').disabled = true
    await pwdCreateVault(p1)
    $('pwdNewPass').value = ''; $('pwdNewPass2').value = ''
    await addLog('password_vault_created', 'Password vault created (AES-256-GCM sealed, PBKDF2-SHA256 600k rounds)')
    toast('Password vault created and unlocked')
    renderPasswords()
  } catch (e) { pwdMsg('pwdCreateMsg', '⚠ ' + e.message) }
  finally { $('pwdCreateBtn').disabled = false }
}

$('pwdUnlockBtn').onclick = async () => {
  try {
    await pwdUnlock($('pwdPass').value)
    await addLog('password_unlocked', 'Password vault unlocked for this session')
    toast('Password vault unlocked')
    renderPasswords()
  } catch (e) { pwdMsg('pwdLockMsg', '⚠ ' + e.message) }
  finally { $('pwdPass').value = '' }
}
$('pwdPass').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('pwdUnlockBtn').click() })

$('pwdRestoreCloudBtn').onclick = async () => {
  try {
    if (!isConfigured()) { pwdMsg('pwdLockMsg', '⚠ Firebase is not configured (see Settings) — no cloud backup exists yet.'); return }
    pwdMsg('pwdLockMsg', 'Fetching cloud backup…')
    const blob = await fetchPasswordBlob()
    if (!blob) { pwdMsg('pwdLockMsg', '⚠ No cloud backup found yet.'); return }
    if (pwdHasVault()) {
      const ok = await confirmAction('Restore cloud backup?', 'A local password vault already exists. Restoring replaces the local sealed blob with the cloud copy (you will still need its passphrase to open).', 'Restore')
      if (!ok) { pwdMsg('pwdLockMsg', ''); return }
    }
    pwdImportBackup(JSON.stringify(blob))
    pwdMsg('pwdLockMsg', '✔ Cloud backup restored — unlock with its passphrase.')
    await addLog('password_backup_restored', 'Restored password-vault backup from cloud ciphertext')
    renderPasswords()
  } catch (e) { pwdMsg('pwdLockMsg', '⚠ ' + e.message) }
}

$('pwdBackupPicker').addEventListener('change', async () => {
  const f = $('pwdBackupPicker').files[0]
  $('pwdBackupPicker').value = ''
  if (!f) return
  try {
    if (pwdHasVault()) {
      const ok = await confirmAction('Restore backup file?', 'A local password vault already exists. Restoring replaces the local sealed blob with the backup file (you will still need its passphrase to open).', 'Restore')
      if (!ok) return
    }
    pwdImportBackup(await f.text())
    pwdMsg('pwdLockMsg', '✔ Backup restored — unlock with its passphrase.')
    await addLog('password_backup_restored', 'Restored password-vault backup from encrypted backup file')
    renderPasswords()
  } catch (e) { pwdMsg('pwdLockMsg', '⚠ ' + e.message) }
})

$('pwdCsvPicker').addEventListener('change', async () => {
  const f = $('pwdCsvPicker').files[0]
  $('pwdCsvPicker').value = ''
  if (!f) return
  try {
    const { entries, skipped } = parsePasswordCsv(await f.text())
    if (!entries.length) { pwdMsg('pwdImportMsg', '⚠ No password rows found in that CSV.'); return }
    const res = await pwdAddEntries(entries, 'google-import')
    await addLog('password_import', `Imported Google/Chrome CSV into password vault (+${res.added} new, ${res.updated} updated, ${skipped} skipped)`)
    pwdMsg('pwdImportMsg', `✔ Imported ${entries.length} rows: ${res.added} new, ${res.updated} updated, ${skipped} skipped — ${res.total} sealed credentials total. Now securely delete the plaintext CSV file.`)
    toast(`Imported ${res.added} new credential(s) into the vault`)
    renderPwdEntries()
  } catch (e) { pwdMsg('pwdImportMsg', '⚠ ' + e.message) }
})

$('npAddBtn').onclick = async () => {
  const e = { name: $('npName').value.trim(), url: $('npUrl').value.trim(), username: $('npUser').value.trim(), password: $('npPass').value, note: $('npNote').value.trim() }
  if (!e.name && !e.url && !e.username && !e.password) { toast('Fill in at least a name/username and password', true); return }
  try {
    const res = await pwdAddEntries([e], 'manual')
    await addLog('password_added', `Added credential "${e.name || e.username || e.url}" to password vault`)
    ;['npName', 'npUrl', 'npUser', 'npPass', 'npNote'].forEach((id) => { $(id).value = '' })
    toast(res.updated ? 'Existing entry updated in vault' : 'Entry sealed in vault')
    renderPwdEntries()
  } catch (err) { toast('⚠ ' + err.message, true) }
}

$('pwdBackupBtn').onclick = async () => {
  try {
    downloadBytes(new TextEncoder().encode(pwdExportBackup()), 'lockbit-password-vault-backup.json', 'application/json')
    await addLog('password_backup_exported', 'Downloaded encrypted password-vault backup (ciphertext only)')
    toast('Encrypted backup downloaded')
  } catch (e) { toast('⚠ ' + e.message, true) }
}

$('pwdCsvBtn').onclick = async () => {
  const ok = await confirmAction('Export plaintext CSV?', 'This downloads ALL passwords in PLAINTEXT — exactly what this vault protects against. Only continue on a trusted device, and delete the file immediately afterwards.', 'Export plaintext')
  if (!ok) return
  try {
    downloadBytes(new TextEncoder().encode(pwdToCsv()), 'lockbit-passwords-plaintext-export.csv', 'text/csv')
    await addLog('password_exported', 'Exported PLAINTEXT password CSV from password vault')
    toast('Plaintext CSV exported — keep it safe and delete it after use', true)
  } catch (e) { toast('⚠ ' + e.message, true) }
}

$('pwdChangeBtn').onclick = async () => {
  const p1 = $('pwdChNew').value; const p2 = $('pwdChNew2').value
  if (p1.length < 8) { pwdMsg('pwdChangeMsg', '⚠ New passphrase must be at least 8 characters.'); return }
  if (p1 !== p2) { pwdMsg('pwdChangeMsg', '⚠ Passphrases do not match.'); return }
  try {
    await pwdChangePassphrase(p1)
    $('pwdChNew').value = ''; $('pwdChNew2').value = ''
    pwdMsg('pwdChangeMsg', '✔ Vault re-sealed under the new passphrase (fresh salt).')
    await addLog('password_passphrase_changed', 'Password vault passphrase changed (re-sealed with fresh salt)')
    toast('Passphrase changed')
  } catch (e) { pwdMsg('pwdChangeMsg', '⚠ ' + e.message) }
}

/* ---- in-vault password generator: forge + seal with full details ---- */
function pgGenerate() {
  return genPassword(+$('pgLen').value, { digits: $('pgDigits').checked, symbols: $('pgSymbols').checked })
}
$('pgGenBtn').onclick = () => { $('pgOut').value = pgGenerate(); pwdMsg('pgMsg', '') }
$('pgCopyBtn').onclick = () => {
  if (!$('pgOut').value) { toast('Generate a password first', true); return }
  copyText($('pgOut').value, 'Generated password copied')
}
$('pgStoreBtn').onclick = async () => {
  const pw = $('pgOut').value || pgGenerate()
  $('pgOut').value = pw
  const name = $('pgName').value.trim() || 'Generated password'
  const stored = await pwdStoreGenerated(pw, name, $('pgUrl').value.trim(), $('pgUser').value.trim(), $('pgNote').value.trim())
  if (!stored) { pwdMsg('pgMsg', '⚠ Password Vault is locked — unlock it first. The generated password is shown above; copy it somewhere safe.'); return }
  pwdMsg('pgMsg', '✔ Sealed in vault as "' + name + '" — see the credentials list below (Reveal / Copy).')
  renderPwdEntries()
  toast('✔ Password generated & stored in vault')
}

renderPasswords()

/* ---------------- accounts (Firebase Auth gate) ---------------- */
let authMode = 'signin'
let offlineMode = false
let authResolvedFlag = false
let signedInUser = null
let lastHandledUid = null
let lastHandledAt = 0

function authMsg(t) { const el = $('authErr'); if (el) el.textContent = t || '' }
function setAuthBusy(b) {
  const btn = $('authPrimaryBtn')
  if (!btn) return
  btn.disabled = b
  btn.textContent = b ? 'Working…' : (authMode === 'signup' ? 'Create account' : 'Sign in')
}
/* Separate public/app URLs: / (landing) · /login · /signup · /app (studio).
   Hash aliases #/, #/login, #/signup, #/app also work. While signed out the
   app shell is hidden (body.lb-locked) so the dashboard never shows/scrolls
   behind the landing or login page. */
const ROUTE_PATHS = { landing: '/', login: '/login', signup: '/signup', app: '/app' }
function pageFromUrl() {
  try {
    const p = (window.location.pathname || '').replace(/\/+$/, '')
    if (p === '/app') return 'dashboard'
    const m = p.match(/^\/app\/([a-z]+)$/)
    if (m && PAGE_NAMES.includes(m[1])) return m[1]
  } catch { /* ignore */ }
  const h = (window.location.hash || '').slice(1).replace(/^page-/, '')
  return PAGE_NAMES.includes(h) ? h : null
}
function appPathFor(page) { return page && page !== 'dashboard' ? '/app/' + page : '/app' }
function routeFromUrl() {
  let path = '/'
  try { path = (window.location.pathname || '/').replace(/\/+$/, '') || '/' } catch { /* ignore */ }
  const h = (window.location.hash || '').replace(/\/+$/, '')
  if (path === '/login' || h === '#/login') return 'login'
  if (path === '/signup' || h === '#/signup') return 'signup'
  if (path === '/app' || path.indexOf('/app/') === 0 || h === '#/app') return 'app'
  return 'landing'
}
function navigateRoute(route, replace) {
  const url = ROUTE_PATHS[route] || '/'
  try {
    if (window.location.pathname + window.location.hash === url) return
    if (replace) window.history.replaceState({}, '', url)
    else window.history.pushState({}, '', url)
  } catch {
    try { window.location.hash = route === 'app' ? '#page-dashboard' : '#/' + (route === 'landing' ? '' : route) } catch { /* ignore */ }
  }
}
function goAppRoute() {
  try { window.history.replaceState({}, '', appPathFor(pageFromUrl())) } catch { /* keep current URL */ }
}
function paintLanding() {
  const l = $('landingView'); const a = $('authView')
  if (l) l.style.display = ''
  if (a) a.style.display = 'none'
  document.title = 'LockBit — File Encryption Studio'
  try { window.scrollTo(0, 0) } catch { /* ignore */ }
}
function paintAuth(mode) {
  const l = $('landingView'); const a = $('authView')
  if (l) l.style.display = 'none'
  if (a) a.style.display = ''
  setAuthMode(mode === 'signup' ? 'signup' : 'signin')
  document.title = mode === 'signup' ? 'Create account — LockBit' : 'Sign in — LockBit'
  try { window.scrollTo(0, 0) } catch { /* ignore */ }
}
function applyPublicRoute() {
  const r = routeFromUrl()
  if (r === 'login') paintAuth('signin')
  else if (r === 'signup') paintAuth('signup')
  else { paintLanding(); if (r === 'app') navigateRoute('landing', true) }
}
function syncRouteToAuth() {
  const authed = !!signedInUser || offlineMode
  const r = routeFromUrl()
  if (!authed) applyPublicRoute()
  else if (r === 'app') {
    const pg = pageFromUrl()
    if (pg && pg !== currentPage) {
      if (window.lockbitShowPage) window.lockbitShowPage(pg)
      else showPage(pg)
    } else if (pg === 'dashboard' && window.location.hash.startsWith('#page-')) goAppRoute()
  }
  else if (r === 'landing' || r === 'login' || r === 'signup') goAppRoute()
}
function renderAuthState(u) {
  const gate = $('authGate')
  const showGate = !u && !offlineMode
  if (gate) gate.style.display = showGate ? 'block' : 'none'
  document.body.classList.toggle('lb-locked', showGate)
  document.documentElement.classList.toggle('lb-locked', showGate)
  try {
    if (u) localStorage.setItem('lb_session_uid', u.uid)
    else if (!offlineMode) localStorage.removeItem('lb_session_uid')
  } catch { /* storage unavailable */ }
  if (showGate) applyPublicRoute()
  else {
    const r = routeFromUrl()
    if (r === 'landing' || r === 'login' || r === 'signup') goAppRoute()
  }
  const st = $('authStatus'); const dot = $('authDot'); const out = $('signOutBtn')
  const label = offlineMode ? 'Account: offline/local' : !u ? 'Account: —' : u.isAnonymous ? 'Account: anonymous (this device)' : 'Account: ' + (u.email || u.displayName || 'signed in')
  if (st) st.textContent = label
  if (dot) {
    const on = !!u
    dot.style.background = on ? 'var(--green)' : 'var(--amber)'
    dot.style.boxShadow = on ? '0 0 8px var(--green)' : '0 0 8px var(--amber)'
  }
  if (out) out.style.display = u ? '' : 'none'
}
function refreshAllData() {
  try { refreshChrome() } catch { /* ignore */ }
  try { refreshStats() } catch { /* ignore */ }
  try { renderVault() } catch { /* ignore */ }
  try { renderLogs() } catch { /* ignore */ }
  try { renderDashLogs() } catch { /* ignore */ }
  try { renderPasswords() } catch { /* ignore */ }
  try { fillDecryptVault() } catch { /* ignore */ }
  try { renderEncFiles() } catch { /* ignore */ }
  try { renderDecInfo() } catch { /* ignore */ }
  try { renderFbSettings() } catch { /* ignore */ }
  try { renderRsa() } catch { /* ignore */ }
}
async function handleAuthUser(u) {
  const now = Date.now()
  // Same sign-in reported twice (popup promise + auth-state event, or
  // redirect result + auth-state event): process the heavy path once.
  if (u && u.uid === lastHandledUid && now - lastHandledAt < 15000) {
    signedInUser = u
    renderAuthState(u)
    return
  }
  // Stale "signed out" emission racing a just-completed popup/redirect
  // sign-in must not bounce the user back to the login page.
  if (!u && signedInUser && now - lastHandledAt < 8000) {
    renderAuthState(signedInUser)
    return
  }
  lastHandledUid = u ? u.uid : null
  lastHandledAt = now
  offlineMode = false
  signedInUser = u || null
  // Open/close the gate FIRST — vault locking, scoping and cloud sync below
  // must never be able to strand a signed-in user on the login page.
  renderAuthState(u)
  vaultLock(); pwdLock()
  const uid = u && u.uid ? u.uid : null
  setScope(uid); pwdSetScope(uid)
  if (u) {
    const moved = migrateLegacyToScope() + (pwdMigrateLegacy() ? 1 : 0)
    if (moved) { try { await addLog('account_migrated', 'Migrated this browser’s existing LockBit data into your account') } catch { /* ignore */ } }
    try {
      if (!pwdHasVault()) {
        const blob = await fetchPasswordBlob()
        if (blob) pwdImportBackup(JSON.stringify(blob))
      }
    } catch { /* offline: local data still works */ }
    try {
      const cloud = await fetchUserLogs(800)
      if (cloud.length) {
        const local = getLogs()
        const seen = new Set(local.map((l) => l.id))
        const fresh = cloud.filter((l) => l.id && !seen.has(l.id))
        if (fresh.length) {
          const merged = [...local, ...fresh].sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')))
          setLogs(merged.slice(0, 800))
        }
      }
    } catch { /* offline: local-only */ }
  }
  refreshAllData()
}
function setAuthMode(m) {
  authMode = m
  $('authPrimaryBtn').textContent = m === 'signup' ? 'Create account' : 'Sign in'
  $('authModeBtn').textContent = m === 'signup' ? 'Have an account? Sign in' : 'New here? Create an account'
  $('authPass').autocomplete = m === 'signup' ? 'new-password' : 'current-password'
  const ts = $('tabSignin'); const tu = $('tabSignup')
  if (ts) ts.classList.toggle('active', m === 'signin')
  if (tu) tu.classList.toggle('active', m === 'signup')
  const st = $('authStrength')
  if (st) st.style.display = m === 'signup' ? '' : 'none'
  authMsg('')
}
function showLanding() { paintLanding(); navigateRoute('landing') }
function showAuthView(mode) {
  paintAuth(mode)
  navigateRoute(mode === 'signup' ? 'signup' : 'login')
  const e = $('authEmail'); if (e) e.focus()
}
function wireAuth() {
  $('authForm').addEventListener('submit', async (e) => {
    e.preventDefault()
    const email = $('authEmail').value.trim()
    const pass = $('authPass').value
    authMsg(''); setAuthBusy(true)
    try {
      if (authMode === 'signup') await signUpEmail(email, pass)
      else await signInEmail(email, pass)
    } catch (err) { authMsg(authErrorMessage(err)) }
    finally { setAuthBusy(false) }
  })
  $('authModeBtn').onclick = () => { const mm = authMode === 'signin' ? 'signup' : 'signin'; paintAuth(mm); navigateRoute(mm) }
  $('tabSignin').onclick = () => { paintAuth('signin'); navigateRoute('login') }
  $('tabSignup').onclick = () => { paintAuth('signup'); navigateRoute('signup') }
  $('landSigninBtn').onclick = () => showAuthView('signin')
  $('landCtaSigninBtn').onclick = () => showAuthView('signin')
  $('landStartBtn').onclick = () => showAuthView('signup')
  $('landCtaBtn').onclick = () => showAuthView('signup')
  $('landFootBtn').onclick = () => showAuthView('signup')
  $('authBackBtn').onclick = () => showLanding()
  $('authShowPass').onclick = () => {
    const i = $('authPass')
    i.type = i.type === 'password' ? 'text' : 'password'
  }
  $('authPass').addEventListener('input', () => {
    const st = $('authStrength')
    if (!st) return
    const v = $('authPass').value
    if (authMode !== 'signup' || !v) { st.textContent = ''; return }
    const s = passwordStrength(v)
    st.textContent = 'Strength: ' + s.label + ' · ~' + s.entropy + ' bits'
  })
  $('authForgotBtn').onclick = async () => {
    const email = $('authEmail').value.trim()
    if (!email) { authMsg('Enter your account email above first, then tap Forgot password.'); return }
    authMsg('')
    try { await sendReset(email); authMsg('✔ Password reset email sent — check your inbox (and spam folder).') }
    catch (e) { authMsg(authErrorMessage(e)) }
  }
  const provider = (fn) => async () => {
    authMsg('')
    try {
      const r = await fn()
      if (!r) authMsg('Redirecting to sign in…')
      else if (r.user) {
        // Popup sign-in completed: enter the app now instead of only
        // waiting for the auth-state event (which can race/be missed).
        authResolvedFlag = true
        handleAuthUser(r.user).catch(() => { /* auth-state event will also fire */ })
      }
    } catch (e) { authMsg(authErrorMessage(e)) }
  }
  $('authGoogleBtn').onclick = provider(signInGoogle)
  $('authGithubBtn').onclick = provider(signInGitHub)
  $('authAnonBtn').onclick = provider(signInAnon)
  $('authOfflineBtn').onclick = () => {
    offlineMode = true
    vaultLock(); pwdLock()
    setScope(null); pwdSetScope(null)
    renderAuthState(null)
    refreshAllData()
  }
  $('signOutBtn').onclick = async () => {
    signedInUser = null
    lastHandledUid = null
    lastHandledAt = 0
    try { await signOutUser() } catch (e) { toast('⚠ ' + authErrorMessage(e), true) }
  }
  window.addEventListener('popstate', syncRouteToAuth)
  window.addEventListener('hashchange', () => {
    const h = (window.location.hash || '').replace(/\/+$/, '')
    if (h === '#/' || h === '#/login' || h === '#/signup' || h === '#/app') syncRouteToAuth()
  })
  startAuthWatch().catch(() => { /* timeout fallback offers offline mode */ })
  onAuthChange((u) => { authResolvedFlag = true; handleAuthUser(u) })
  consumeRedirectResult()
    .then((res) => {
      let wasRedirect = false
      try {
        wasRedirect = !!sessionStorage.getItem('lb_social_redirect')
        sessionStorage.removeItem('lb_social_redirect')
      } catch { /* ignore */ }
      if (res && res.user) {
        authResolvedFlag = true
        handleAuthUser(res.user).catch(() => { /* auth-state event will also fire */ })
      } else if (wasRedirect && !signedInUser) {
        authMsg('Sign-in went to the provider but no account came back — please try again. If it keeps happening, open this site directly in Chrome/Safari (not inside another app’s in-built browser).')
      }
    })
    .catch((e) => authMsg(authErrorMessage(e)))
  setTimeout(() => {
    if (!authResolvedFlag && !offlineMode) {
      const gate = $('authGate'); const off = $('authOfflineBtn')
      if (gate && off) { gate.style.display = 'block'; off.style.display = ''; document.body.classList.add('lb-locked'); document.documentElement.classList.add('lb-locked'); applyPublicRoute() }
    }
  }, 5000)
}
wireAuth()
