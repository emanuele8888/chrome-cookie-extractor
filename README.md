# Chrome Cookie Extractor

A tiny, dependency-free pair of Python scripts to **migrate your own browser
session** between two of your own Macs — in this case, an Amazon Prime login —
without third-party browser extensions and without resetting any password.

> ⚠️ Use only on your own machines, with your own accounts. This tool reads and
> writes your own Chrome cookies using your own macOS Keychain. Treat the
> exported session file like a password.

## What it does

Chrome on macOS stores cookies encrypted with AES-128-CBC. The key is derived
(PBKDF2-HMAC-SHA1, 1003 iterations, salt `saltysalt`) from the `"Chrome Safe
Storage"` item in your login Keychain. Since Chrome 130 the plaintext is also
prefixed with `SHA256(host_key)`.

- `estrai_cookie_amazon.py` — decrypts and exports all Amazon cookies from
  Chrome into `amazon_cookies.json` (plus a Netscape-format `amazon_cookies.txt`).
- `importa_cookie_amazon.py` — re-encrypts those cookies with the *target*
  Mac's key and writes them into its Chrome cookie database (with a backup).

No third-party libraries are used: only the Python standard library and Apple's
`security` command. The AES-128 cipher is implemented in pure Python.

## Requirements

- macOS.
- Python 3 (any 3.x).
- Google Chrome.
- Access to your login Keychain (macOS will prompt you to allow `security`
  to read the `"Chrome Safe Storage"` item).

## Usage

### 1. On the Mac where you are already logged in (source)

```bash
python3 estrai_cookie_amazon.py
```

This produces `amazon_cookies.json`. Transfer it to the other Mac (AirDrop, etc.).

![Output of the extractor](assets/terminal-extract.png)

### 2. On the target Mac

```bash
python3 importa_cookie_amazon.py
```

This quits Chrome, backs up the cookie database, injects the cookies, then you
reopen Chrome and visit Amazon.

![Output of the importer](assets/terminal-import.png)

Useful options:

```bash
python3 importa_cookie_amazon.py --dry-run                      # preview only
python3 importa_cookie_amazon.py --input=/path/amazon_cookies.json
python3 importa_cookie_amazon.py --self-test                   # verify the cipher
```

## Encryption details (for the curious)

![Encryption / decryption flow](assets/encryption-flow.png)

| Part        | Value                                                        |
|-------------|--------------------------------------------------------------|
| Key         | `PBKDF2-HMAC-SHA1("Chrome Safe Storage", salt="saltysalt", 1003, dkLen=16)` |
| Cipher      | AES-128-CBC, IV = 16 space bytes (`0x20`)                    |
| Stored blob | `"v10"` + ciphertext                                         |
| Plaintext   | `SHA256(host_key)` (32 bytes) + cookie value (Chrome 130+)   |
| Padding     | PKCS#7                                                       |

## Security notes

- Session cookies **expire** after days or weeks — this is a temporary bridge,
  not a permanent login.
- `amazon_cookies.json` contains a live session: never share it.
- This is a session-migration utility for your own devices. Do not use it on
  accounts or machines that are not yours.

## Author

[Emanuele Migliazzo](https://github.com/emanuele8888)

## License

MIT
