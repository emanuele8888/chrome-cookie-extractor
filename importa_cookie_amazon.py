#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Importatore dei cookie di Amazon nel Chrome di QUESTO Mac.

Va eseguito SUL MAC DI DESTINAZIONE (quello dove vuoi guardare), dopo aver
portato qui il file "amazon_cookies.json" prodotto dall'estrattore sul MacBook Air.

Come si usa:
    python3 importa_cookie_amazon.py              -> importa (chiude Chrome, fa backup)
    python3 importa_cookie_amazon.py --dry-run    -> mostra cosa farebbe, senza toccare nulla
    python3 importa_cookie_amazon.py --self-test  -> verifica la cifratura

Sicurezza:
  - Prima di scrivere fa una copia di backup del database cookie di Chrome.
  - Chiude Chrome automaticamente (le schede verranno ripristinate alla riapertura).
"""

import os
import sys
import json
import time
import sqlite3
import shutil
import hashlib
import tempfile
import subprocess

# ---------------------------------------------------------------------------
# AES-128 (solo cifratura, Python puro)
# ---------------------------------------------------------------------------

SBOX = bytes.fromhex(
    "63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76"
    "ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0"
    "b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15"
    "04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75"
    "09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84"
    "53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf"
    "d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8"
    "51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2"
    "cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73"
    "60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db"
    "e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79"
    "e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08"
    "ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a"
    "70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e"
    "e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df"
    "8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16"
)

RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def key_expansion(key):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        temp = w[i - 1][:]
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // 4]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def add_round_key(s, k):
    return [s[i] ^ k[i] for i in range(16)]


def sub_bytes(s):
    return [SBOX[b] for b in s]


def shift_rows(s):
    out = s[:]
    for r in range(4):
        for c in range(4):
            out[r + 4 * c] = s[r + 4 * ((c + r) % 4)]
    return out


def mix_columns(s):
    out = s[:]
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
        out[4 * c + 0] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3
        out[4 * c + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3
        out[4 * c + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3)
        out[4 * c + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2)
    return out


def aes128_encrypt_block(key, block):
    rk = key_expansion(key)
    s = add_round_key(list(block), rk[0])
    for r in range(1, 10):
        s = sub_bytes(s)
        s = shift_rows(s)
        s = mix_columns(s)
        s = add_round_key(s, rk[r])
    s = sub_bytes(s)
    s = shift_rows(s)
    s = add_round_key(s, rk[10])
    return bytes(s)


def aes128_cbc_encrypt(key, iv, data):
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        x = bytes(block[j] ^ prev[j] for j in range(16))
        enc = aes128_encrypt_block(key, x)
        out.extend(enc)
        prev = enc
    return bytes(out)


def self_test():
    # FIPS-197: plaintext -> ciphertext con chiave nota
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    want = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    got = aes128_encrypt_block(key, pt)
    assert got == want, "AES self-test fallito: %s != %s" % (got.hex(), want.hex())
    return True


# ---------------------------------------------------------------------------
# Chiave dal Portachiavi
# ---------------------------------------------------------------------------

def get_aes_key():
    r = subprocess.run(
        ["security", "find-generic-password", "-w", "-s", "Chrome Safe Storage"],
        capture_output=True,
    )
    if r.returncode != 0:
        print("Errore: non riesco a leggere 'Chrome Safe Storage' dal Portachiavi.")
        sys.exit(1)
    return hashlib.pbkdf2_hmac("sha1", r.stdout.rstrip(b"\n"), b"saltysalt", 1003, 16)


def encrypt_value(value, host_key, key):
    payload = hashlib.sha256(host_key.encode()).digest() + value.encode("utf-8")
    pad = 16 - (len(payload) % 16)
    if pad == 0:
        pad = 16
    payload += bytes([pad]) * pad
    return b"v10" + aes128_cbc_encrypt(key, b" " * 16, payload)


# ---------------------------------------------------------------------------
# Path del database e utilità
# ---------------------------------------------------------------------------

def find_cookie_db(profile="Default"):
    base = os.path.expanduser("~/Library/Application Support/Google/Chrome")
    for name in ("Network/Cookies", "Cookies"):
        p = os.path.join(base, profile, name)
        if os.path.exists(p):
            return p
    return None


def webkit_now():
    return int((time.time() + 11644473600) * 1_000_000)


def chrome_running():
    r = subprocess.run(["pgrep", "-x", "Google Chrome"], capture_output=True)
    return r.returncode == 0


def quit_chrome():
    subprocess.run(["osascript", "-e", 'quit app "Google Chrome"'], capture_output=True)
    for _ in range(20):
        if not chrome_running():
            return True
        time.sleep(0.5)
    return not chrome_running()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if "--self-test" in sys.argv:
        self_test()
        print("Self-test cifratura AES-128 superato.")
        return

    self_test()

    json_path = "amazon_cookies.json"
    for a in sys.argv[1:]:
        if a.startswith("--input="):
            json_path = a.split("=", 1)[1]
            json_path = os.path.expanduser(json_path)
    if not os.path.exists(json_path):
        print("File %s non trovato." % json_path)
        print("Porta qui il file prodotto dall'estrattore (eseguito sul MacBook Air).")
        sys.exit(1)

    with open(json_path) as f:
        cookies = json.load(f)

    if not cookies:
        print("Il file JSON non contiene cookie.")
        return

    key = get_aes_key()

    # prepara le righe cifrate
    rows = []
    for c in cookies:
        blob = encrypt_value(c["value"], c["host"], key)
        rows.append((c, blob))

    if "--dry-run" in sys.argv:
        print("DRY-RUN: verrei questi %d cookie (niente viene scritto):" % len(rows))
        # verifica di coerenza: decifriamo con l'estrattore per controllare
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import estrai_cookie_amazon as ext
        for c, blob in rows:
            back = ext.decrypt_value(blob, c["host"], key)
            ok = (back == c["value"])
            print("  %-16s %-22s roundtrip=%-5s" % (c["name"], c["host"], ok))
        return

    # --- scrittura reale ---
    db = find_cookie_db()
    if db is None:
        print("Database dei cookie Chrome non trovato.")
        sys.exit(1)

    if chrome_running():
        print("Chrome è aperto: lo chiudo per poter scrivere i cookie (le schede si ripristineranno)...")
        if not quit_chrome():
            print("Non sono riuscito a chiudere Chrome. Chiudilo a mano (Cmd+Q) e riprova.")
            sys.exit(1)

    # backup
    backup = db + ".backup-" + time.strftime("%Y%m%d-%H%M%S")
    for suffix in ("", "-wal", "-shm"):
        src = db + suffix
        if os.path.exists(src):
            shutil.copy2(src, backup + suffix)
    print("Backup del database creato: %s" % backup)

    now = webkit_now()
    con = sqlite3.connect(db)
    cur = con.cursor()
    for c, blob in rows:
        host = c["host"]
        name = c["name"]
        path = c["path"]
        exp = c.get("expires_utc", 0)
        secure = 1 if c.get("secure") else 0
        httponly = 1 if c.get("httpOnly") else 0
        samesite = c.get("sameSite", -1)
        has_exp = 1 if exp and exp > 0 else 0
        source_scheme = 2 if secure else 1
        cur.execute("DELETE FROM cookies WHERE host_key=? AND name=? AND path=?", (host, name, path))
        cur.execute(
            "INSERT INTO cookies "
            "(creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, path, "
            " expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, "
            " priority, samesite, source_scheme, source_port, last_update_utc, source_type, "
            " has_cross_site_ancestor) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now, host, "", name, "", blob, path,
             exp, secure, httponly, now, has_exp, has_exp,
             1, samesite, source_scheme, -1, now, 0, 0),
        )
    con.commit()
    con.close()

    print()
    print("Fatto! Importati %d cookie Amazon in Chrome." % len(rows))
    print("Ora riapri Chrome e vai su amazon.it (o Prime Video): dovresti essere loggato.")


if __name__ == "__main__":
    main()
