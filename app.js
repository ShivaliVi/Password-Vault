// app.js
// Password Generator + Secure Vault (client-only)
// Save this file as app.js in the same folder as index.html and style.css

/* -----------------------
   Utilities (Base64, html escape)
   ----------------------- */
const toBase64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromBase64 = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const escapeHtml = (s) => {
  if (!s) return '';
  return s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
};

/* -----------------------
   WebCrypto helpers
   PBKDF2 -> AES-GCM
   ----------------------- */
async function deriveKey(password, salt, iterations = 200000) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptData(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return { iv: toBase64(iv), data: toBase64(ct) };
}

async function decryptData(key, ivB64, dataB64) {
  const iv = fromBase64(ivB64);
  const ct = fromBase64(dataB64);
  const dec = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return JSON.parse(new TextDecoder().decode(dec));
}

/* -----------------------
   Storage keys & state
   ----------------------- */
const STORAGE = { vault: 'pw_vault_data', salt: 'pw_vault_salt' };
let cryptoKey = null;        // CryptoKey when unlocked
let masterSalt = null;       // Uint8Array
let vault = { entries: [] }; // in-memory vault
let unlocked = false;

/* -----------------------
   DOM refs
   ----------------------- */
const masterInput = document.getElementById('masterInput');
const unlockBtn = document.getElementById('unlockBtn');
const wipeBtn = document.getElementById('wipeBtn');
const lockedMsg = document.getElementById('lockedMsg');
const lockedView = document.getElementById('lockedView');
const unlockedView = document.getElementById('unlockedView');
const statusBox = document.getElementById('statusBox');

const genBtn = document.getElementById('genBtn');
const generated = document.getElementById('generated');
const genLen = document.getElementById('genLen');
const genLenText = document.getElementById('genLenText');
const useLower = document.getElementById('useLower');
const useUpper = document.getElementById('useUpper');
const useNumbers = document.getElementById('useNumbers');
const useSymbols = document.getElementById('useSymbols');
const copyGen = document.getElementById('copyGen');
const fillGen = document.getElementById('fillGen');

const siteInput = document.getElementById('siteInput');
const userInput = document.getElementById('userInput');
const passInput = document.getElementById('passInput');
const saveEntry = document.getElementById('saveEntry');
const entriesList = document.getElementById('entriesList');

const logoutBtn = document.getElementById('logoutBtn');
const changeMasterBtn = document.getElementById('changeMasterBtn');

const exportBtn = document.getElementById('exportBtn');
const importBtn = document.getElementById('importBtn');
const importFile = document.getElementById('importFile');

/* -----------------------
   Initialization
   ----------------------- */
(function init() {
  if (localStorage.getItem(STORAGE.salt)) {
    lockedMsg.textContent = 'Existing vault detected in this browser.';
  } else {
    lockedMsg.textContent = 'No existing vault. Creating one will set a master password.';
  }
  genLenText.textContent = genLen.value;
})();

/* -----------------------
   Password generator
   ----------------------- */
function generatePassword(len, lower, upper, nums, syms) {
  const lowers = 'abcdefghijklmnopqrstuvwxyz';
  const uppers = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const numbers = '0123456789';
  const symbols = '!@#$%^&*()_+-=[]{}|;:,.<>?';
  let pool = '';
  if (lower) pool += lowers;
  if (upper) pool += uppers;
  if (nums) pool += numbers;
  if (syms) pool += symbols;
  if (!pool) pool = lowers + uppers + numbers;
  let out = '';
  const rnd = new Uint32Array(1);
  for (let i = 0; i < len; i++) {
    crypto.getRandomValues(rnd);
    out += pool[rnd[0] % pool.length];
  }
  return out;
}

genLen.addEventListener('input', () => { genLenText.textContent = genLen.value; });

genBtn.addEventListener('click', () => {
  generated.value = generatePassword(
    parseInt(genLen.value, 10),
    useLower.checked,
    useUpper.checked,
    useNumbers.checked,
    useSymbols.checked
  );
});

copyGen.addEventListener('click', async () => {
  if (!generated.value) return alert('Nothing to copy');
  await navigator.clipboard.writeText(generated.value);
  alert('Copied to clipboard');
});

fillGen.addEventListener('click', () => {
  if (!generated.value) {
    generated.value = generatePassword(
      parseInt(genLen.value, 10),
      useLower.checked,
      useUpper.checked,
      useNumbers.checked,
      useSymbols.checked
    );
  }
  passInput.value = generated.value;
});

/* -----------------------
   Storage helpers
   ----------------------- */
function saveToStorage(saltB64, encObj) {
  localStorage.setItem(STORAGE.salt, saltB64);
  localStorage.setItem(STORAGE.vault, JSON.stringify(encObj));
}

async function loadFromStorage() {
  const saltB64 = localStorage.getItem(STORAGE.salt);
  const vaultStr = localStorage.getItem(STORAGE.vault);
  if (!saltB64 || !vaultStr) return null;
  const encObj = JSON.parse(vaultStr);
  return { saltB64, encObj };
}

/* -----------------------
   Render entries
   ----------------------- */
function renderEntries() {
  entriesList.innerHTML = '';
  if (!vault.entries || vault.entries.length === 0) {
    entriesList.innerHTML = `<div class="muted small" style="padding:8px">No entries yet</div>`;
    return;
  }
  vault.entries.forEach((e, idx) => {
    const div = document.createElement('div');
    div.className = 'entry';

    const meta = document.createElement('div');
    meta.className = 'meta';
    meta.innerHTML = `<div style="font-weight:600">${escapeHtml(e.site)}</div>
                      <div class="muted small">${escapeHtml(e.user || '')}</div>`;

    const controls = document.createElement('div');
    controls.className = 'controls';

    const reveal = document.createElement('button'); reveal.textContent = 'Reveal'; reveal.title = 'Show password';
    const copy = document.createElement('button'); copy.textContent = 'Copy'; copy.title = 'Copy password';
    const del = document.createElement('button'); del.textContent = 'Delete'; del.className = 'danger'; del.title = 'Delete entry';

    controls.appendChild(reveal);
    controls.appendChild(copy);
    controls.appendChild(del);

    div.appendChild(meta);
    div.appendChild(controls);

    entriesList.appendChild(div);

    // events
    reveal.addEventListener('click', () => {
      // simple reveal — prompt so it doesn't stay visible on screen
      const safe = prompt(`Password for ${e.site}:`, e.pass);
      // user sees it in prompt; nothing persisted to clipboard here
      if (safe) { /* user closed or copied */ }
    });

    copy.addEventListener('click', async () => {
      await navigator.clipboard.writeText(e.pass);
      alert('Password copied to clipboard');
    });

    del.addEventListener('click', async () => {
      if (!confirm(`Delete entry "${e.site}"?`)) return;
      vault.entries.splice(idx, 1);
      await persistVault();
      renderEntries();
    });
  });
}

/* -----------------------
   Persist vault (encrypt & store)
   ----------------------- */
async function persistVault() {
  if (!cryptoKey || !masterSalt) throw new Error('Vault not unlocked');
  const enc = await encryptData(cryptoKey, vault);
  const saltB64 = toBase64(masterSalt);
  saveToStorage(saltB64, enc);
}

/* -----------------------
   Unlock / Create vault
   ----------------------- */
unlockBtn.addEventListener('click', async () => {
  const pw = masterInput.value;
  if (!pw) return alert('Please enter a master password');

  try {
    const stored = await loadFromStorage();
    if (!stored) {
      // create new vault
      masterSalt = crypto.getRandomValues(new Uint8Array(16));
      cryptoKey = await deriveKey(pw, masterSalt);
      vault = { entries: [] };
      await persistVault();
      unlocked = true;
      showUnlocked();
      alert('Vault created and unlocked');
      masterInput.value = '';
    } else {
      masterSalt = fromBase64(stored.saltB64);
      cryptoKey = await deriveKey(pw, masterSalt);
      const dec = await decryptData(cryptoKey, stored.encObj.iv, stored.encObj.data);
      vault = dec || { entries: [] };
      unlocked = true;
      showUnlocked();
      masterInput.value = '';
    }
  } catch (err) {
    console.error(err);
    alert('Failed to unlock. Wrong password or corrupted data.');
    // clear any partially set state
    cryptoKey = null; masterSalt = null; vault = { entries: [] }; unlocked = false;
  }
});

/* -----------------------
   Wipe vault (local only)
   ----------------------- */
wipeBtn.addEventListener('click', () => {
  if (!confirm('This will delete all vault data in this browser. Continue?')) return;
  localStorage.removeItem(STORAGE.salt);
  localStorage.removeItem(STORAGE.vault);
  cryptoKey = null; masterSalt = null; vault = { entries: [] }; unlocked = false;
  showLocked();
  alert('Vault wiped from this browser');
});

/* -----------------------
   Save an entry
   ----------------------- */
saveEntry.addEventListener('click', async () => {
  if (!unlocked) return alert('Unlock the vault first');
  const site = siteInput.value.trim();
  const user = userInput.value.trim();
  const pass = passInput.value;

  if (!site || !pass) return alert('Please provide site and password');

  vault.entries.unshift({ site, user, pass, created: Date.now() });
  await persistVault();
  renderEntries();

  siteInput.value = '';
  userInput.value = '';
  passInput.value = '';
});

/* -----------------------
   Lock / Logout
   ----------------------- */
logoutBtn.addEventListener('click', () => {
  // clear in-memory keys only
  cryptoKey = null; masterSalt = null; vault = { entries: [] }; unlocked = false;
  showLocked();
});

/* -----------------------
   Change master password
   ----------------------- */
changeMasterBtn.addEventListener('click', async () => {
  if (!unlocked) return alert('Unlock first');

  const newPw = prompt('Enter new master password (will re-encrypt vault):');
  if (!newPw) return;

  try {
    const newSalt = crypto.getRandomValues(new Uint8Array(16));
    const newKey = await deriveKey(newPw, newSalt);
    const enc = await encryptData(newKey, vault);
    saveToStorage(toBase64(newSalt), enc);
    masterSalt = newSalt;
    cryptoKey = newKey;
    alert('Master password changed');
  } catch (err) {
    console.error(err);
    alert('Failed to change master password');
  }
});

/* -----------------------
   Export / Import (encrypted)
   ----------------------- */
exportBtn.addEventListener('click', async () => {
  const stored = await loadFromStorage();
  if (!stored) return alert('No vault to export');
  const payload = { salt: stored.saltB64, enc: stored.encObj };
  const blob = new Blob([JSON.stringify(payload)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'vault-export.json';
  a.click();
  URL.revokeObjectURL(url);
});

importBtn.addEventListener('click', () => importFile.click());

importFile.addEventListener('change', async (ev) => {
  const f = ev.target.files[0];
  if (!f) return;
  const txt = await f.text();
  try {
    const o = JSON.parse(txt);
    if (!o.salt || !o.enc) throw new Error('invalid');
    localStorage.setItem(STORAGE.salt, o.salt);
    localStorage.setItem(STORAGE.vault, JSON.stringify(o.enc));
    alert('Imported. Now unlock with the master password used when exporting.');
    location.reload();
  } catch (err) {
    console.error(err);
    alert('Invalid file');
  }
});

/* -----------------------
   UI helpers: show/hide
   ----------------------- */
function showUnlocked() {
  lockedView.classList.add('hidden');
  unlockedView.classList.remove('hidden');
  statusBox.textContent = 'Unlocked';
  renderEntries();
}

function showLocked() {
  lockedView.classList.remove('hidden');
  unlockedView.classList.add('hidden');
  statusBox.textContent = 'Locked';
  // update message
  if (localStorage.getItem(STORAGE.salt)) {
    lockedMsg.textContent = 'Existing vault detected in this browser.';
  } else {
    lockedMsg.textContent = 'No existing vault. Creating one will set a master password.';
  }
  entriesList.innerHTML = '';
}

/* -----------------------
   Optional: auto-lock logic (basic)
   ----------------------- */
// For now we do not automatically clear storage — only in-memory keys are cleared on lock/logout.
// You can implement a timeout-based auto-lock if you want.

/* -----------------------
   Final: try to detect stored vault (do nothing else)
   ----------------------- */
(async () => {
  // no auto-unlock; we only show message in locked view
  const stored = await loadFromStorage();
  if (!stored) {
    // nothing
  }
})();
