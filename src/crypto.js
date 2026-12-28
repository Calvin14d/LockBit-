/* LockBit crypto core — WebCrypto only. Plaintext never leaves the browser. */

export const MAGIC = 'LOCKBIT1\n'

export const ALGOS = {
  aes256gcm: { id: 'aes256gcm', name: 'AES-256-GCM', bits: 256, cipher: 'AES-GCM', ivLen: 12, auth: true, blurb: 'Recommended · authenticated · industry standard' },
  aes128gcm: { id: 'aes128gcm', name: 'AES-128-GCM', bits: 128, cipher: 'AES-GCM', ivLen: 12, auth: true, blurb: 'Faster · still authenticated · 128-bit key' },
  aes256cbc: { id: 'aes256cbc', name: 'AES-256-CBC + HMAC', bits: 256, cipher: 'AES-CBC', ivLen: 16, auth: true, blurb: 'Legacy mode · CBC with HMAC-SHA256 integrity' },
}

const te = new TextEncoder()
const td = new TextDecoder()

export function b64encode(u8) {
  let s = ''
  const chunk = 0x8000
  for (let i = 0; i < u8.length; i += chunk) {
    s += String.fromCharCode.apply(null, u8.subarray(i, i + chunk))
  }
  return btoa(s)
}
export function b64decode(str) {
  const bin = atob(str.trim())
  const u8 = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i)
  return u8
}
export function randomBytes(n) {
  const a = new Uint8Array(n)
  crypto.getRandomValues(a)
  return a
}
export async function sha256Hex(data) {
  const buf = typeof data === 'string' ? te.encode(data) : data
  const h = await crypto.subtle.digest('SHA-256', buf)
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/* ---------- PBKDF2 derivation ---------- */
async function deriveBits(passphrase, saltBytes, iterations, numBytes, info = '') {
  const base = await crypto.subtle.importKey('raw', te.encode(passphrase), 'PBKDF2', false, ['deriveBits'])
  const salt = info ? new Uint8Array([...saltBytes, ...te.encode(':' + info)]) : saltBytes
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base, numBytes * 8,
  )
  return new Uint8Array(bits)
}
async function importAes(raw, algo) {
  return crypto.subtle.importKey('raw', raw, { name: algo.cipher, length: algo.bits }, false, ['encrypt', 'decrypt'])
}
async function importHmac(raw) {
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
}
async function hmacHex(key, dataU8) {
  const sig = await crypto.subtle.sign('HMAC', key, dataU8)
  return b64encode(new Uint8Array(sig))
}

/* Build encrypt keys. Returns { encKey, macKey, saltB64, iter, rawKeyB64|null } */
export async function buildEncryptKeys({ algoId, keyMode, passphrase, iterations = 200000 }) {
  const algo = ALGOS[algoId]
  if (!algo) throw new Error('Unknown algorithm')
  if (keyMode === 'passphrase') {
    if (!passphrase || passphrase.length < 6) throw new Error('Passphrase must be at least 6 characters')
    const salt = randomBytes(16)
    const raw = await deriveBits(passphrase, salt, iterations, algo.bits / 8)
    const encKey = await importAes(raw, algo)
    let macKey = null
    if (algo.cipher === 'AES-CBC') {
      const macRaw = await deriveBits(passphrase, salt, iterations, 32, 'mac')
      macKey = await importHmac(macRaw)
    }
    return { encKey, macKey, saltB64: b64encode(salt), iter: iterations, rawKeyB64: null }
  }
  // generated raw key
  const raw = randomBytes(algo.bits / 8)
  const encKey = await importAes(raw, algo)
  let macKey = null
  if (algo.cipher === 'AES-CBC') {
    const macRaw = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...raw, ...te.encode(':lockbit-mac')])))
    macKey = await importHmac(macRaw)
  }
  return { encKey, macKey, saltB64: '', iter: 0, rawKeyB64: b64encode(raw) }
}

export async function buildDecryptKeys(header, secret) {
  const algo = ALGOS[header.algo]
  if (!algo) throw new Error('Unknown algorithm in file header')
  if (header.keyMode === 'passphrase') {
    const salt = b64decode(header.salt)
    const raw = await deriveBits(secret, salt, header.iter, algo.bits / 8)
    const encKey = await importAes(raw, algo)
    let macKey = null
    if (algo.cipher === 'AES-CBC') macKey = await importHmac(await deriveBits(secret, salt, header.iter, 32, 'mac'))
    return { encKey, macKey }
  }
  const raw = b64decode(secret)
  if (raw.length !== algo.bits / 8) throw new Error(`Wrong key length for ${algo.name} (expected ${algo.bits / 8} bytes)`)
  const encKey = await importAes(raw, algo)
  let macKey = null
  if (algo.cipher === 'AES-CBC') {
    const macRaw = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...raw, ...te.encode(':lockbit-mac')])))
    macKey = await importHmac(macRaw)
  }
  return { encKey, macKey }
}

/* ---------- Container encrypt / decrypt (.lockbit) ---------- */
export async function encryptContainer({ data, name, mime, algoId, keyMode, passphrase, iterations, hideName, onStep }) {
  const algo = ALGOS[algoId]
  const step = onStep || (() => {})
  step('hash', 'Computing SHA-256 fingerprint of plaintext…')
  const sha = await sha256Hex(data)
  const manifest = te.encode(JSON.stringify({ name, mime: mime || 'application/octet-stream', size: data.length, sha256: sha }))
  const payload = new Uint8Array(4 + manifest.length + data.length)
  new DataView(payload.buffer).setUint32(0, manifest.length)
  payload.set(manifest, 4)
  payload.set(data, 4 + manifest.length)

  step('keys', keyMode === 'passphrase' ? `Deriving ${algo.name} key via PBKDF2-SHA256 (${iterations?.toLocaleString()} rounds)…` : `Generating random ${algo.bits}-bit data key…`)
  const keys = await buildEncryptKeys({ algoId, keyMode, passphrase, iterations })
  const iv = randomBytes(algo.ivLen)

  step('encrypt', `Encrypting ${algo.name} · sealing payload (${fmtBytes(payload.length)})…`)
  const cipherParams = algo.cipher === 'AES-GCM' ? { name: 'AES-GCM', iv } : { name: 'AES-CBC', iv }
  const cipher = new Uint8Array(await crypto.subtle.encrypt(cipherParams, keys.encKey, payload))

  let mac = null
  if (keys.macKey) {
    step('hmac', 'Signing ciphertext with HMAC-SHA256 (integrity seal)…')
    mac = await hmacHex(keys.macKey, new Uint8Array([...iv, ...cipher]))
  }

  const header = {
    v: 1, algo: algoId, keyMode, kdf: keyMode === 'passphrase' ? 'PBKDF2-SHA256' : 'RAW',
    iter: keys.iter, salt: keys.saltB64, iv: b64encode(iv),
    name: hideName ? 'sealed.bin' : name, mime: mime || 'application/octet-stream',
    size: data.length, sha256: sha, hideName: !!hideName, created: new Date().toISOString(),
    ...(keys.rawKeyB64 ? { keyFp: (await sha256Hex(keys.rawKeyB64)).slice(0, 16) } : {}),
    ...(mac ? { mac } : {}),
  }
  const headerBytes = te.encode(JSON.stringify(header))
  const out = new Uint8Array(te.encode(MAGIC).length + 4 + headerBytes.length + cipher.length)
  let off = 0
  out.set(te.encode(MAGIC), off); off += te.encode(MAGIC).length
  new DataView(out.buffer, out.byteOffset).setUint32(off, headerBytes.length); off += 4
  out.set(headerBytes, off); off += headerBytes.length
  out.set(cipher, off)
  step('done', 'Container sealed ✔')
  return { bytes: out, header, rawKeyB64: keys.rawKeyB64, sha256: sha }
}

export function parseContainer(bytes) {
  const magic = te.encode(MAGIC)
  if (bytes.length < magic.length + 4) throw new Error('File too small — not a .lockbit container')
  for (let i = 0; i < magic.length; i++) if (bytes[i] !== magic[i]) throw new Error('Bad magic — not a LockBit .lockbit file')
  const hLen = new DataView(bytes.buffer, bytes.byteOffset).getUint32(magic.length)
  const hStart = magic.length + 4
  const header = JSON.parse(td.decode(bytes.subarray(hStart, hStart + hLen)))
  return { header, cipher: bytes.subarray(hStart + hLen) }
}

export async function decryptContainer(bytes, secret) {
  const { header, cipher } = parseContainer(bytes)
  const algo = ALGOS[header.algo]
  const keys = await buildDecryptKeys(header, secret)
  if (keys.macKey) {
    const expect = await hmacHex(keys.macKey, new Uint8Array([...b64decode(header.iv), ...cipher]))
    if (expect !== header.mac) throw new Error('Integrity check failed — HMAC mismatch')
  }
  const params = algo.cipher === 'AES-GCM' ? { name: 'AES-GCM', iv: b64decode(header.iv) } : { name: 'AES-CBC', iv: b64decode(header.iv) }
  let plain
  try {
    plain = new Uint8Array(await crypto.subtle.decrypt(params, keys.encKey, cipher))
  } catch {
    throw new Error('Decryption failed — wrong key / passphrase or corrupted file')
  }
  const mLen = new DataView(plain.buffer, plain.byteOffset).getUint32(0)
  const manifest = JSON.parse(td.decode(plain.subarray(4, 4 + mLen)))
  return { data: plain.subarray(4 + mLen), manifest, header }
}

/* ---------- Vault wrapping (master password -> KEK) ---------- */
export async function deriveMasterKey(passphrase, saltB64, iter) {
  const raw = await deriveBits(passphrase, b64decode(saltB64), iter, 32)
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
}
export async function sealWithMaster(rawKeyB64, masterKey) {
  const iv = randomBytes(12)
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, masterKey, b64decode(rawKeyB64)))
  return { iv: b64encode(iv), data: b64encode(cipher) }
}
export async function unsealWithMaster(sealed, masterKey) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(sealed.iv) }, masterKey, b64decode(sealed.data))
  return b64encode(new Uint8Array(plain))
}

/* ---------- Notes / text encryption (per-note passphrase) ---------- */
export async function encryptTextPass(text, passphrase) {
  const salt = randomBytes(16)
  const iter = 200000
  const raw = await deriveBits(passphrase, salt, iter, 32)
  const key = await importAes(raw, ALGOS.aes256gcm)
  const iv = randomBytes(12)
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(text)))
  return { salt: b64encode(salt), iter, iv: b64encode(iv), data: b64encode(cipher) }
}
export async function decryptTextPass(note, passphrase) {
  const raw = await deriveBits(passphrase, b64decode(note.salt), note.iter, 32)
  const key = await importAes(raw, ALGOS.aes256gcm)
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(note.iv) }, key, b64decode(note.data))
  return td.decode(plain)
}

/* ---------- RSA-OAEP (GPG-style asymmetric demo) ---------- */
export async function rsaGenerate() {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt'],
  )
  const pub = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const priv = await crypto.subtle.exportKey('jwk', pair.privateKey)
  return { pub, priv }
}
export async function rsaEncryptText(pubJwk, text) {
  const key = await crypto.subtle.importKey('jwk', pubJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt'])
  const cipher = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, te.encode(text))
  return b64encode(new Uint8Array(cipher))
}
export async function rsaDecryptText(privJwk, b64) {
  const key = await crypto.subtle.importKey('jwk', privJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt'])
  const plain = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, key, b64decode(b64))
  return td.decode(plain)
}

/* ---------- Password forge / strength ---------- */
export function genPassword(len = 20, { upper = true, digits = true, symbols = true } = {}) {
  let chars = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  if (upper) chars += 'ABCDEFGHJKLMNPQRSTUVWXYZ'
  if (digits) chars += '23456789'
  if (symbols) chars += '!@#$%^&*()-_=+[]{}<>?'
  const a = new Uint8Array(len)
  crypto.getRandomValues(a)
  return [...a].map((n) => chars[n % chars.length]).join('')
}
const WORDS = ('orbit|falcon|violet|matrix|cipher|thunder|velvet|harbor|onyx|quartz|rune|zenith|pixel|nova|cobalt|ember|phantom|vector|sable|tundra|vortex|umbra|glacier|havoc|iron|jade|lunar|mirage|neon|obsidian|prism|raven|solar|tempest|ultra|void|wander|xenon|yield|zephyr|anchor|bastion|crimson|delta|echo|flint|garnet|helios|indigo|jolt|karma|lagoon|magnet|nomad|opal|piston|quiver|ridge|sigma|titan|urban|vandal|walnut|yonder|zodiac').split('|')
export function genPassphrase(words = 5) {
  const a = new Uint8Array(words)
  crypto.getRandomValues(a)
  return [...a].map((n) => WORDS[n % WORDS.length]).join('-')
}
export function passwordStrength(pw) {
  if (!pw) return { score: 0, label: '—', entropy: 0 }
  let pool = 0
  if (/[a-z]/.test(pw)) pool += 26
  if (/[A-Z]/.test(pw)) pool += 26
  if (/[0-9]/.test(pw)) pool += 10
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33
  const entropy = Math.round(pw.length * Math.log2(pool || 1))
  const score = entropy < 40 ? 1 : entropy < 60 ? 2 : entropy < 80 ? 3 : entropy < 110 ? 4 : 5
  const label = ['very weak', 'weak', 'okay', 'strong', 'very strong', 'fortress'][score]
  return { score, label, entropy }
}

/* ---------- misc ---------- */
export function fmtBytes(n) {
  if (n < 1024) return n + ' B'
  const u = ['KB', 'MB', 'GB', 'TB']
  let i = -1
  do { n /= 1024; i++ } while (n >= 1024 && i < u.length - 1)
  return n.toFixed(2) + ' ' + u[i]
}
export function uid() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 8)
}
export function downloadBytes(bytes, filename, mime = 'application/octet-stream') {
  const blob = bytes instanceof Blob ? bytes : new Blob([bytes], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = filename
  document.body.appendChild(a); a.click(); a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 4000)
}
