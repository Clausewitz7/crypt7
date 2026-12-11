"use strict";

/* ===================== Helpers ===================== */

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function bytesToHex(buffer) {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/* ===================== Classical ciphers ===================== */

function shiftLetter(ch, shift) {
  const code = ch.charCodeAt(0);
  if (code >= 65 && code <= 90) return String.fromCharCode(((code - 65 + shift) % 26 + 26) % 26 + 65);
  if (code >= 97 && code <= 122) return String.fromCharCode(((code - 97 + shift) % 26 + 26) % 26 + 97);
  return ch;
}

function caesar(text, shift) {
  return [...text].map((ch) => shiftLetter(ch, shift)).join("");
}

function vigenere(text, keyword, direction) {
  const key = keyword.toLowerCase().replace(/[^a-z]/g, "");
  if (!key) throw new Error("Keyword must contain at least one letter (A-Z).");
  let k = 0;
  return [...text].map((ch) => {
    if (!/[A-Za-z]/.test(ch)) return ch;
    const s = (key.charCodeAt(k++ % key.length) - 97) * direction;
    return shiftLetter(ch, s);
  }).join("");
}

/* ===================== AES-256-GCM ===================== */

const PBKDF2_ITERATIONS = 600000;
const SALT_LEN = 16;
const IV_LEN = 12;

async function deriveKey(password, salt) {
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function aesEncrypt(plaintext, password) {
  if (!password) throw new Error("Password is required.");
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const key = await deriveKey(password, salt);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(plaintext)));
  const out = new Uint8Array(SALT_LEN + IV_LEN + ct.length);
  out.set(salt, 0);
  out.set(iv, SALT_LEN);
  out.set(ct, SALT_LEN + IV_LEN);
  return bytesToBase64(out);
}

async function aesDecrypt(b64, password) {
  if (!password) throw new Error("Password is required.");
  let data;
  try {
    data = base64ToBytes(b64);
  } catch {
    throw new Error("Input is not valid Base64.");
  }
  if (data.length < SALT_LEN + IV_LEN + 16) throw new Error("Input is too short to be valid AES-GCM data.");
  const salt = data.slice(0, SALT_LEN);
  const iv = data.slice(SALT_LEN, SALT_LEN + IV_LEN);
  const ct = data.slice(SALT_LEN + IV_LEN);
  const key = await deriveKey(password, salt);
  try {
    return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
  } catch {
    throw new Error("Decryption failed: wrong password or corrupted/tampered data.");
  }
}

/* ===================== Base64 / Hash ===================== */

function base64Encode(text) {
  return bytesToBase64(enc.encode(text));
}

function base64Decode(b64) {
  try {
    return dec.decode(base64ToBytes(b64));
  } catch {
    throw new Error("Invalid Base64 or non UTF-8 content.");
  }
}

async function digest(algo, text) {
  return bytesToHex(await crypto.subtle.digest(algo, enc.encode(text)));
}

/* ===================== Algorithm registry ===================== */

const ALGORITHMS = {
  rot13: {
    label: "ROT13",
    description: "Substitutes each letter with the one 13 places later. Encrypt and decrypt are identical.",
    params: [],
    encryptLabel: "Encrypt", decryptLabel: "Decrypt",
    encrypt: (t) => caesar(t, 13),
    decrypt: (t) => caesar(t, 13),
  },
  caesar: {
    label: "Caesar Cipher",
    description: "Shifts each letter by a fixed number of positions in the alphabet.",
    params: ["shift"],
    encryptLabel: "Encrypt", decryptLabel: "Decrypt",
    encrypt: (t, p) => caesar(t, p.shift),
    decrypt: (t, p) => caesar(t, -p.shift),
  },
  vigenere: {
    label: "Vigenère Cipher",
    description: "Polyalphabetic cipher: each letter is shifted by the matching letter of a repeating keyword.",
    params: ["keyword"],
    encryptLabel: "Encrypt", decryptLabel: "Decrypt",
    encrypt: (t, p) => vigenere(t, p.keyword, 1),
    decrypt: (t, p) => vigenere(t, p.keyword, -1),
  },
  aes: {
    label: "AES-256-GCM",
    description: "Authenticated encryption. Key derived via PBKDF2 (SHA-256, 600k iterations); random salt & IV; output is Base64 (salt|iv|ciphertext).",
    params: ["password"],
    encryptLabel: "Encrypt", decryptLabel: "Decrypt",
    encrypt: (t, p) => aesEncrypt(t, p.password),
    decrypt: (t, p) => aesDecrypt(t, p.password),
  },
  base64: {
    label: "Base64",
    description: "Encoding (not encryption). UTF-8 safe.",
    params: [],
    encryptLabel: "Encode", decryptLabel: "Decode",
    encrypt: (t) => base64Encode(t),
    decrypt: (t) => base64Decode(t),
  },
  sha256: {
    label: "SHA-256",
    description: "One-way hash producing a 256-bit (64 hex chars) digest. Cannot be reversed.",
    params: [],
    encryptLabel: "Hash", decryptLabel: null,
    encrypt: (t) => digest("SHA-256", t),
    decrypt: null,
  },
  sha512: {
    label: "SHA-512",
    description: "One-way hash producing a 512-bit (128 hex chars) digest. Cannot be reversed.",
    params: [],
    encryptLabel: "Hash", decryptLabel: null,
    encrypt: (t) => digest("SHA-512", t),
    decrypt: null,
  },
};

/* ===================== UI ===================== */

const $ = (id) => document.getElementById(id);
const els = {
  algorithm: $("algorithm"), description: $("description"),
  input: $("input"), output: $("output"),
  encryptBtn: $("encryptBtn"), decryptBtn: $("decryptBtn"),
  swapBtn: $("swapBtn"), clearBtn: $("clearBtn"), copyBtn: $("copyBtn"),
  message: $("message"),
  shift: $("shift"), keyword: $("keyword"), password: $("password"),
};

function showMessage(text, type = "error") {
  els.message.textContent = text;
  els.message.className = "message" + (type === "info" ? " info" : "");
  els.message.hidden = false;
}

function hideMessage() {
  els.message.hidden = true;
}

function updateUI() {
  const algo = ALGORITHMS[els.algorithm.value];
  els.description.textContent = algo.description;
  document.querySelectorAll(".param").forEach((el) => {
    el.hidden = !algo.params.includes(el.dataset.param);
  });
  els.encryptBtn.textContent = algo.encryptLabel;
  els.decryptBtn.textContent = algo.decryptLabel || "Decrypt";
  els.decryptBtn.disabled = !algo.decrypt;
  els.decryptBtn.title = algo.decrypt ? "" : "Hashes are one-way and cannot be reversed.";
  hideMessage();
}

async function run(mode) {
  hideMessage();
  const algo = ALGORITHMS[els.algorithm.value];
  const fn = algo[mode];
  if (!fn) return;

  const text = els.input.value;
  if (!text) {
    showMessage("Please enter some input first.");
    return;
  }

  const params = {
    shift: parseInt(els.shift.value, 10),
    keyword: els.keyword.value,
    password: els.password.value,
  };
  if (algo.params.includes("shift") && Number.isNaN(params.shift)) {
    showMessage("Shift must be a whole number.");
    return;
  }

  els.encryptBtn.disabled = els.decryptBtn.disabled = true;
  try {
    els.output.value = await fn(text, params);
  } catch (err) {
    els.output.value = "";
    showMessage(err.message);
  } finally {
    els.encryptBtn.disabled = false;
    els.decryptBtn.disabled = !algo.decrypt;
  }
}

async function copyOutput() {
  if (!els.output.value) {
    showMessage("Nothing to copy.");
    return;
  }
  try {
    await navigator.clipboard.writeText(els.output.value);
  } catch {
    els.output.select();
    document.execCommand("copy");
  }
  showMessage("Copied to clipboard.", "info");
  els.copyBtn.textContent = "Copied!";
  setTimeout(() => (els.copyBtn.textContent = "Copy"), 1200);
}

function init() {
  for (const [id, a] of Object.entries(ALGORITHMS)) {
    els.algorithm.add(new Option(a.label, id));
  }
  els.algorithm.addEventListener("change", updateUI);
  els.encryptBtn.addEventListener("click", () => run("encrypt"));
  els.decryptBtn.addEventListener("click", () => run("decrypt"));
  els.copyBtn.addEventListener("click", copyOutput);
  els.swapBtn.addEventListener("click", () => {
    els.input.value = els.output.value;
    els.output.value = "";
  });
  els.clearBtn.addEventListener("click", () => {
    els.input.value = els.output.value = "";
    hideMessage();
  });
  updateUI();
  if (!window.crypto || !crypto.subtle) {
    showMessage("Web Crypto API is unavailable. Use a modern browser over HTTPS or open the file locally.");
  }
}

init();
