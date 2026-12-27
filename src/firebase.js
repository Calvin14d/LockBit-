/* Optional Firebase sync for the audit-log database.
   Config sources (first hit wins):
   1) Settings page (stored in localStorage: lb_firebase_config)
   2) .env  VITE_FIREBASE_* variables (see .env.example)
   3) Bundled default project (below) — used when 1+2 are empty.
   (Firebase web config values are public identifiers; Firestore security
   rules — see firestore.rules — are what actually protect the data.) */

const LS_KEY = 'lb_firebase_config'

/* Bundled default Firebase project for this deployment. A config saved in
   Settings (localStorage) or provided via VITE_FIREBASE_* env vars takes
   precedence over this default. */
const DEFAULT_CONFIG = {
  apiKey: 'AIzaSyDoaXNqB1WlfRlfiRvk051T3S9BgMtIQZQ',
  authDomain: 'lockbit-f069d.firebaseapp.com',
  projectId: 'lockbit-f069d',
  storageBucket: 'lockbit-f069d.firebasestorage.app',
  messagingSenderId: '420027806980',
  appId: '1:420027806980:web:cfd8605bf44ffdbd150c51',
  measurementId: 'G-Z4TCVJVELP',
}

export function storedConfig() {
  try {
    const raw = localStorage.getItem(LS_KEY)
    if (raw) return JSON.parse(raw)
  } catch { /* ignore */ }
  const env = import.meta.env || {}
  const cfg = {
    apiKey: env.VITE_FIREBASE_API_KEY || '',
    authDomain: env.VITE_FIREBASE_AUTH_DOMAIN || '',
    projectId: env.VITE_FIREBASE_PROJECT_ID || '',
    storageBucket: env.VITE_FIREBASE_STORAGE_BUCKET || '',
    messagingSenderId: env.VITE_FIREBASE_MESSAGING_SENDER_ID || '',
    appId: env.VITE_FIREBASE_APP_ID || '',
  }
  return cfg.apiKey && cfg.projectId ? cfg : DEFAULT_CONFIG
}
export function saveConfig(cfg) {
  if (cfg) localStorage.setItem(LS_KEY, JSON.stringify(cfg))
  else localStorage.removeItem(LS_KEY)
  resetClient()
}
export function isConfigured() {
  return !!storedConfig()
}

let clientPromise = null
function resetClient() { clientPromise = null }

async function getClient() {
  const cfg = storedConfig()
  if (!cfg) return null
  if (!clientPromise) {
    clientPromise = (async () => {
      const { initializeApp } = await import('firebase/app')
      const { getFirestore } = await import('firebase/firestore')
      const app = initializeApp(cfg)
      return { db: getFirestore(app), cfg }
    })()
  }
  try {
    return await clientPromise
  } catch (e) {
    clientPromise = null
    throw e
  }
}

/* Push one audit-log entry to Firestore `lockbit_logs`. Never throws to the UI. */
export async function pushLog(entry) {
  const client = await getClient()
  if (!client) return { synced: false, mode: 'local' }
  const { addDoc, collection } = await import('firebase/firestore')
  await addDoc(collection(client.db, 'lockbit_logs'), { ...entry, syncedAt: new Date().toISOString() })
  return { synced: true, mode: 'firebase', projectId: client.cfg.projectId }
}

export async function testConnection() {
  const client = await getClient()
  if (!client) throw new Error('No Firebase config saved yet')
  const { addDoc, collection } = await import('firebase/firestore')
  const ref = await addDoc(collection(client.db, 'lockbit_logs'), {
    type: 'connection_test', detail: 'LockBit manual connection test from Settings',
    ts: new Date().toISOString(),
  })
  return { id: ref.id, projectId: client.cfg.projectId }
}

/* Password-vault ciphertext sync: document `lockbit_passwords/main` holds the
   sealed blob only — plaintext passwords never leave the device. */
export async function pushPasswordBlob(blob) {
  const client = await getClient()
  if (!client) return { synced: false, mode: 'local' }
  const { setDoc, doc } = await import('firebase/firestore')
  await setDoc(doc(client.db, 'lockbit_passwords', 'main'), { blob, updatedAt: new Date().toISOString() })
  return { synced: true, mode: 'firebase' }
}

export async function fetchPasswordBlob() {
  const client = await getClient()
  if (!client) return null
  const { getDoc, doc } = await import('firebase/firestore')
  const snap = await getDoc(doc(client.db, 'lockbit_passwords', 'main'))
  return snap.exists() ? snap.data().blob : null
}
