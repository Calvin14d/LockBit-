/* Firebase: per-account sync (Auth) + Firestore data.
   Config sources (first hit wins):
   1) Settings page (stored in localStorage: lb_firebase_config)
   2) .env  VITE_FIREBASE_* variables (see .env.example)
   3) Bundled default project (below).
   (Firebase web config values are public identifiers; Firestore security
   rules — see firestore.rules — are what actually protect the data.)

   Data layout (per account, owner-only via rules):
   - Audit logs:        users/{uid}/lockbit_logs/{autoId}
   - Password vault:    users/{uid}/lockbit_passwords/main  (sealed blob only)
   With no signed-in user (offline/local mode) writes fall back to the legacy
   root collections. Plaintext passwords/keys/files never leave the device. */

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

/* ---------------- shared app / db / auth clients ---------------- */
let appPromise = null
let authPromise = null
let authUser = null
let authResolved = false
const authCallbacks = new Set()
let authWatchStarted = false

function resetClient() {
  appPromise = null
  authPromise = null
}

async function getApp() {
  const cfg = storedConfig()
  if (!cfg) return null
  if (!appPromise) {
    appPromise = (async () => {
      const { initializeApp } = await import('firebase/app')
      return initializeApp(cfg)
    })()
  }
  try {
    return await appPromise
  } catch (e) {
    appPromise = null
    throw e
  }
}

async function getDb() {
  const app = await getApp()
  if (!app) return null
  const { getFirestore } = await import('firebase/firestore')
  return getFirestore(app)
}

async function getAuthClient() {
  const app = await getApp()
  if (!app) return null
  if (!authPromise) {
    authPromise = (async () => {
      const { getAuth, setPersistence, browserLocalPersistence } = await import('firebase/auth')
      const auth = getAuth(app)
      // Stay signed in across visits (local persistence), so returning
      // users are auto-logged-in instead of landing back on the login page.
      try { await setPersistence(auth, browserLocalPersistence) } catch { /* keep default persistence */ }
      return auth
    })()
  }
  try {
    return await authPromise
  } catch (e) {
    authPromise = null
    throw e
  }
}

/* ---------------- Auth ---------------- */
export function currentUser() { return authUser }
export function authIsResolved() { return authResolved }

export function onAuthChange(cb) {
  authCallbacks.add(cb)
  if (authResolved) {
    try { cb(authUser) } catch { /* ignore */ }
  }
  return () => authCallbacks.delete(cb)
}

export async function startAuthWatch() {
  if (authWatchStarted) return
  authWatchStarted = true
  const auth = await getAuthClient()
  if (!auth) return
  const { onAuthStateChanged } = await import('firebase/auth')
  onAuthStateChanged(auth, (u) => {
    authUser = u
    authResolved = true
    authCallbacks.forEach((cb) => { try { cb(u) } catch { /* ignore */ } })
  })
}

export async function signInEmail(email, password) {
  const auth = await getAuthClient()
  if (!auth) throw new Error('Firebase is not configured')
  const { signInWithEmailAndPassword } = await import('firebase/auth')
  return signInWithEmailAndPassword(auth, email, password)
}

export async function signUpEmail(email, password) {
  const auth = await getAuthClient()
  if (!auth) throw new Error('Firebase is not configured')
  const { createUserWithEmailAndPassword } = await import('firebase/auth')
  return createUserWithEmailAndPassword(auth, email, password)
}

/* Social sign-in uses the full-page REDIRECT flow (no popup).
   Popup sign-in leaves the opener dependent on a cross-window handshake
   (postMessage + storage access to the auth handler); browsers that block
   popups or partition storage let you pick your account in the popup but
   never deliver the result back, stranding users on the login page.
   Redirect mode is deterministic: navigate to the provider, return to this
   page, then consumeRedirectResult() + onAuthStateChanged complete sign-in.
   Resolves null (the page is navigating away). A sessionStorage flag marks
   the attempt so the return page can tell the user if no account came back. */
async function signInSocial(makeProvider, providerName) {
  const auth = await getAuthClient()
  if (!auth) throw new Error('Firebase is not configured')
  const mod = await import('firebase/auth')
  try {
    sessionStorage.setItem('lb_social_redirect', JSON.stringify({ provider: providerName, at: Date.now() }))
  } catch { /* private mode: sign-in still proceeds */ }
  await mod.signInWithRedirect(auth, makeProvider(mod))
  return null
}

export async function signInGoogle() {
  return signInSocial((m) => new m.GoogleAuthProvider(), 'Google')
}

export async function signInGitHub() {
  return signInSocial((m) => new m.GitHubAuthProvider(), 'GitHub')
}

/* Finish a redirect sign-in after returning from Google/GitHub.
   Returns the UserCredential (or null when no redirect was pending);
   onAuthStateChanged also fires with the signed-in user. */
export async function consumeRedirectResult() {
  const auth = await getAuthClient()
  if (!auth) return null
  const { getRedirectResult } = await import('firebase/auth')
  return getRedirectResult(auth)
}

export async function signInAnon() {
  const auth = await getAuthClient()
  if (!auth) throw new Error('Firebase is not configured')
  const { signInAnonymously } = await import('firebase/auth')
  return signInAnonymously(auth)
}

export async function signOutUser() {
  const auth = await getAuthClient()
  if (auth) await auth.signOut()
}

export function authErrorMessage(e) {
  const code = (e && e.code) || ''
  if (code === 'auth/unauthorized-domain') {
    let host = ''
    try { host = window.location.hostname || '' } catch { /* non-browser */ }
    return 'Domain not authorized yet: ' + (host || 'this site') +
      ' — add it in Firebase Console → Authentication → Settings → Authorized domains (type it exactly, no https://).'
  }
  const map = {
    'auth/invalid-email': 'That email address doesn’t look valid.',
    'auth/user-not-found': 'No account with that email yet — create one below.',
    'auth/wrong-password': 'Wrong password — try again.',
    'auth/invalid-credential': 'Wrong email or password.',
    'auth/email-already-in-use': 'An account with that email already exists — sign in instead.',
    'auth/weak-password': 'Password is too weak — use at least 6 characters.',
    'auth/popup-closed-by-user': 'Sign-in popup was closed.',
    'auth/popup-blocked': 'Popup blocked by the browser.',
    'auth/cancelled-popup-request': 'Sign-in popup was cancelled.',
    'auth/operation-not-allowed': 'This sign-in method isn’t enabled yet. Enable it in Firebase Console → Authentication → Sign-in method.',
    'auth/unauthorized-domain': 'This domain isn’t authorized for sign-in. Add it in Firebase Console → Authentication → Settings → Authorized domains.',
    'auth/account-exists-with-different-credential': 'An account already exists with that email via another provider — sign in with that provider first.',
    'auth/network-request-failed': 'Network error — check your connection and retry.',
    'auth/too-many-requests': 'Too many attempts — wait a bit and try again.',
  }
  return map[code] || (e && e.message) || 'Sign-in failed.'
}

/* ---------------- Firestore data (per-account) ---------------- */

/* Push one audit-log entry. Signed-in → users/{uid}/lockbit_logs;
   otherwise the legacy root collection. Never throws to the UI. */
export async function pushLog(entry) {
  const db = await getDb()
  if (!db) return { synced: false, mode: 'local' }
  const { addDoc, collection } = await import('firebase/firestore')
  const uid = authUser ? authUser.uid : null
  const path = uid ? `users/${uid}/lockbit_logs` : 'lockbit_logs'
  await addDoc(collection(db, path), { ...entry, uid, syncedAt: new Date().toISOString() })
  return { synced: true, mode: 'firebase', projectId: storedConfig()?.projectId }
}

/* Pull the signed-in user's cloud audit logs (latest first). */
export async function fetchUserLogs(limit = 800) {
  const db = await getDb()
  if (!db || !authUser) return []
  const fs = await import('firebase/firestore')
  const q = fs.query(
    fs.collection(db, `users/${authUser.uid}/lockbit_logs`),
    fs.orderBy('ts', 'desc'),
    fs.limit(limit),
  )
  const snap = await fs.getDocs(q)
  return snap.docs.map((d) => d.data())
}

/* Password-vault ciphertext sync: document `users/{uid}/lockbit_passwords/main`
   holds the sealed blob only — plaintext passwords never leave the device. */
function pwdBlobPath() {
  return authUser ? `users/${authUser.uid}/lockbit_passwords/main` : 'lockbit_passwords/main'
}

export async function pushPasswordBlob(blob) {
  const db = await getDb()
  if (!db) return { synced: false, mode: 'local' }
  const { setDoc, doc } = await import('firebase/firestore')
  await setDoc(doc(db, pwdBlobPath()), { blob, updatedAt: new Date().toISOString() })
  return { synced: true, mode: 'firebase' }
}

export async function fetchPasswordBlob() {
  const db = await getDb()
  if (!db) return null
  const { getDoc, doc } = await import('firebase/firestore')
  const snap = await getDoc(doc(db, pwdBlobPath()))
  return snap.exists() ? snap.data().blob : null
}

export async function sendReset(email) {
  const auth = await getAuthClient()
  if (!auth) throw new Error('Firebase is not configured')
  const { sendPasswordResetEmail } = await import('firebase/auth')
  return sendPasswordResetEmail(auth, email)
}

/* Sync one log's read flag to the owner's cloud copy (matched by entry id). */
export async function setLogReadCloud(id, read) {
  const db = await getDb()
  if (!db || !authUser) return
  const fs = await import('firebase/firestore')
  const q = fs.query(fs.collection(db, `users/${authUser.uid}/lockbit_logs`), fs.where('id', '==', id))
  const snap = await fs.getDocs(q)
  await Promise.all(snap.docs.map((d) => fs.updateDoc(d.ref, { read: !!read })))
}

export async function markAllLogsReadCloud() {
  const db = await getDb()
  if (!db || !authUser) return
  const fs = await import('firebase/firestore')
  const q = fs.query(fs.collection(db, `users/${authUser.uid}/lockbit_logs`), fs.where('read', '==', false))
  const snap = await fs.getDocs(q)
  await Promise.all(snap.docs.map((d) => fs.updateDoc(d.ref, { read: true })))
}

export async function testConnection() {
  const db = await getDb()
  if (!db) throw new Error('No Firebase config saved yet')
  const { addDoc, collection } = await import('firebase/firestore')
  const uid = authUser ? authUser.uid : null
  const path = uid ? `users/${uid}/lockbit_logs` : 'lockbit_logs'
  const ref = await addDoc(collection(db, path), {
    type: 'connection_test', detail: 'LockBit manual connection test from Settings',
    ts: new Date().toISOString(), uid,
  })
  return { id: ref.id, projectId: storedConfig()?.projectId }
}
