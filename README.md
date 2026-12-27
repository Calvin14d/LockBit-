# LockBit — File Encryption Studio

A hacker-vibe, **local-first** web app that encrypts your files and folders
in the browser. Plaintext never leaves your device: encryption happens with
the WebCrypto API, and you download sealed `.lockbit` containers.

> Encrypt only files you own or are authorised to protect.

## Features

- **Encrypt files & folders** — pick files, pick a whole folder (recursive),
  or drag-and-drop a folder. Every path is listed before anything runs.
  Typed paths are labels only (browsers can't — and shouldn't — read an
  arbitrary path without your picker gesture).
- **Choose your algorithm**
  - `AES-256-GCM` (recommended, authenticated)
  - `AES-128-GCM` (faster, authenticated)
  - `AES-256-CBC + HMAC-SHA256` (legacy containers, integrity-sealed)
- **Two key modes** — derive a key from a passphrase (PBKDF2-SHA256,
  100k/200k/600k rounds), or generate a fresh random data key per file.
- **Key Vault** — a VeraCrypt-style sealed volume for keys. A master
  passphrase derives a key-encrypting key; each generated file key is
  AES-256-GCM-wrapped and stored with a fingerprint. Unlock per session
  (master key lives in memory only), copy keys, auto-match keys to
  containers by fingerprint when decrypting, delete entries, or destroy
  the vault. Every vault event is logged — including failed unlocks.
- **Audit-log database** — every encrypt/decrypt/vault/notes/tools event is
  recorded (timestamp, event, algorithm, file metadata — never contents or
  keys). Local browser database by default; optionally mirrored to
  **Firebase Firestore** (`lockbit_logs` collection).
- **Secure Notes** — private notebook; each note is AES-256-GCM-encrypted
  under its own passphrase. Only ciphertext is stored.
- **Decrypt** — drop `.lockbit` files, supply passphrase / raw key / keyfile
  / vault entry. SHA-256 fingerprint is verified before files are returned.
- **Arsenal tools** (inspired by the classic Kali encryption toolkit):
  GnuPG-style RSA-OAEP 2048 lab · OpenSSL-style SHA-256/512 fingerprint bench
  · password forge & Diceware passphrases · volume ops desk linking the
  VeraCrypt-style vault, eCryptfs-style folder sealing and TrueCrypt-legacy
  CBC decryption.
- **Hacker ambience** — matrix rain, scanlines, CRT vignette, boot terminal,
  live encryption-pipeline terminal with progress, glitch logo.

## Run locally

```bash
npm install
npm run dev        # http://localhost:5173
```

## Build & deploy (Vercel)

```bash
npm run build      # outputs dist/
```

On Vercel: import this repo → framework preset **Vite** → deploy. Zero
config needed. Optionally add the Firebase env vars below.

## Connect Firebase (optional log sync)

This deployment bundles Firebase project **`lockbit-f069d`** as the default
config (in `src/firebase.js`), so sync targets Firestore collections
**`lockbit_logs`** (audit metadata) and **`lockbit_passwords`** (sealed
password-vault blob) out of the box. One step still needs you: **publish
[`firestore.rules`](firestore.rules)** in your project (step 3 below) so the
database isn't left on permissive default rules. A config saved under
**Settings → Firebase** in LockBit, or `VITE_FIREBASE_*` env vars, overrides
the bundled default.

1. [Firebase Console](https://console.firebase.google.com) → Create project.
2. Build → **Firestore Database** → Create database.
3. Apply the rules in [`firestore.rules`](firestore.rules) (Rules tab) —
   or start in test mode for quick trials.
4. Project settings → *Your apps* → Web (`</>`) → copy the config.
5. Paste it in LockBit → **Settings → Firebase**, click *Save config* then
   *Test connection*. (Or set `VITE_FIREBASE_*` env vars — see
   [`.env.example`](.env.example) — e.g. in Vercel Project Settings.)

Only log metadata and the sealed password-vault blob sync. File contents,
raw keys and password plaintext are **never** sent to Firebase by this app.

## In-place mode (no upload, no download)

LockBit never uploads your files — encryption is 100% local in every mode.
`Encrypt now` above downloads new `.lockbit` containers because that is the
only write mechanism available to every browser.

Where the **File System Access API** is available (**Chrome/Edge on
desktop**), LockBit also offers *in-place* buttons:

- **Encrypt files/folder in place** — you pick the exact files/folder and
  grant read/write permission; LockBit encrypts each file and rewrites it
  on disk immediately (`report.txt` → `report.txt.lockbit`), removing the
  plaintext original after a successful write. Nothing is downloaded.
- **Restore in place** — `.lockbit` containers are decrypted back to the
  original files on disk, realtime.

In-place mode is destructive by design (it overwrites the originals), so
LockBit asks for explicit confirmation and you should keep backups + your
key. Typing an arbitrary path (e.g. `C:\\…`) without the browser picker
remains impossible for any website — that boundary is what stops malicious
pages from touching your disk; the picker is your consent gesture. Truly
path-driven, in-place encryption on any OS/browser would require a native
desktop build (Electron/Tauri) wrapping this same UI.

## Security model

- Encryption: WebCrypto AES-GCM (12-byte random IV per file) or AES-CBC +
  HMAC-SHA256. Passphrase keys via PBKDF2-SHA256 with a random 16-byte salt.
- `.lockbit` container: magic header + JSON header (algorithm, KDF params,
  optional key fingerprint, SHA-256 of plaintext) + ciphertext. Original
  filename can be hidden inside the encrypted payload.
- Your source files are never modified, moved or deleted by the browser app
  (browsers don't allow that) — you download new containers, and should
  manage originals yourself (e.g. secure-delete after verifying backups).
- If you lose a passphrase/raw key and it isn't sealed in the vault, the
  data is unrecoverable **by design**. Back up keys offline.
- Serve over HTTPS (Vercel does by default) so WebCrypto is available.

## Project layout

```
index.html          SPA shell (all pages/views)
src/main.js         UI wiring, flows, animations, matrix bg
src/crypto.js       WebCrypto core (AES, PBKDF2, vault wrapping, RSA lab)
src/store.js        local audit log + vault + notes storage
src/firebase.js     optional Firestore log sync
src/style.css       hacker theme
firestore.rules     suggested Firestore rules for lockbit_logs
```

## Password Vault — Google Password Manager import

LockBit imports the CSV exported from Google Password Manager / Chrome and
seals every credential locally with AES-256-GCM under its own passphrase
(PBKDF2-SHA256, 600,000 iterations, random per-vault salt).

- **Export from Google:** open `passwords.google.com` (or Chrome → Settings →
  Autofill → Password Manager → gear icon → *Download file*) → **Export
  passwords**.
- **Import:** Password Vault page → *Import Google CSV*. The file is parsed in
  the browser tab only and upserted by (name, url, username).
- **Storage:** one sealed blob (`lb_pwdvault_v1`). Plaintext exists only in
  memory while unlocked; the vault auto-locks after 5 minutes idle.
- **Backups:** download the encrypted backup JSON, or let the ciphertext blob
  sync to Firestore `lockbit_passwords/main` when Firebase is configured.
  Restoring still requires the passphrase — there is no reset, by design.
- ⚠ Delete the plaintext Google CSV after importing. The vault's own CSV
  export is plaintext too and is gated behind a confirmation warning.
