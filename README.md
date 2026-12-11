<p align="center">
  <img src="crypt7.png" alt="Crypt7" width="400">
</p>

<p align="center">
  A client-side cryptography toolkit. Runs entirely in your browser, nothing is ever sent to a server.
</p>

---

## Features

| Category | Algorithms |
| :--- | :--- |
| **Classical ciphers** | ROT13, Caesar Cipher (custom shift), Vigenère Cipher (keyword) |
| **Modern encryption** | AES-256-GCM (password-based, PBKDF2 key derivation) |
| **Encoding** | Base64 (UTF-8 safe) |
| **Hashing** | SHA-256, SHA-512 (one-way) |

- One-click copy, swap and clear buttons
- Parameters shown only for the selected algorithm
- Clear error messages (e.g. wrong AES password)
- Dark, terminal-style interface

## Usage

No installation, no dependencies, no build step.

1. Download or clone the repository.
2. Open `index.html` in any modern browser.

It works fully offline. Live demo: https://clausewitz7.github.io/crypt7/

```bash
git clone https://github.com/Clausewitz7/crypt7.git
cd crypt7
# then open index.html in your browser
```

## Project structure

```
├── index.html   # page layout
├── style.css    # dark theme
├── script.js    # algorithms and UI logic
└── crypt7.png   # logo
```

## Notes

- **AES-256-GCM** uses the browser's built-in [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) — keys are derived via **PBKDF2** (SHA-256, 600k iterations) with a random 16-byte salt and 12-byte IV (`Base64(salt | iv | ciphertext)`).
- **Base64 is encoding, not encryption.** Anyone can decode it.
- **SHA-256 / SHA-512 are one-way.** They cannot be decrypted.
- **ROT13, Caesar and Vigenère are not secure.** They are included for learning and CTFs. Use AES-256-GCM for anything real.
- Web Crypto requires a secure context: opening the file locally or serving over HTTPS (e.g. GitHub Pages) works.

## License

See the [LICENSE](https://github.com/Clausewitz7/crypt7/blob/main/LICENSE) file for details.
