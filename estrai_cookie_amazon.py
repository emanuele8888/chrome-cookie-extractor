#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Estrattore dei cookie di Amazon dal Chrome su macOS.

Funziona SOLO con strumenti già presenti sul Mac:
  - Python standard (nessuna libreria da installare)
  - il comando "security" di Apple (per leggere la chiave dal Portachiavi)

Come si usa (DA LANCIARE SUL MAC DOVE SEI GIÀ LOGGATO SU AMAZON):
    python3 estrai_cookie_amazon.py

Cosa produce:
    amazon_cookies.json  -> tutti i cookie di amazon.it / amazon.com decifrati
    amazon_cookies.txt   -> stesso contenuto in formato "Netscape cookies.txt"

Attenzione: il file JSON contiene la TUA sessione di accesso. Trattalo come
una password: non condividerlo con nessuno.
"""

import os
import sys
import json
import shutil
import sqlite3
import hashlib
import tempfile
import subprocess

# ---------------------------------------------------------------------------
# AES-128 (solo decifratura, implementata in Python puro)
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

INV_SBOX = bytes.fromhex(
    "52 09 6a d5 30 36 a5 38 bf 40 a3 9e 81 f3 d7 fb"
    "7c e3 39 82 9b 2f ff 87 34 8e 43 44 c4 de e9 cb"
    "54 7b 94 32 a6 c2 23 3d ee 4c 95 0b 42 fa c3 4e"
    "08 2e a1 66 28 d9 24 b2 76 5b a2 49 6d 8b d1 25"
    "72 f8 f6 64 86 68 98 16 d4 a4 5c cc 5d 65 b6 92"
    "6c 70 48 50 fd ed b9 da 5e 15 46 57 a7 8d 9d 84"
    "90 d8 ab 00 8c bc d3 0a f7 e4 58 05 b8 b3 45 06"
    "d0 2c 1e 8f ca 3f 0f 02 c1 af bd 03 01 13 8a 6b"
    "3a 91 11 41 4f 67 dc ea 97 f2 cf ce f0 b4 e6 73"
    "96 ac 74 22 e7 ad 35 85 e2 f9 37 e8 1c 75 df 6e"
    "47 f1 1a 71 1d 29 c5 89 6f b7 62 0e aa 18 be 1b"
    "fc 56 3e 4b c6 d2 79 20 9a db c0 fe 78 cd 5a f4"
    "1f dd a8 33 88 07 c7 31 b1 12 10 59 27 80 ec 5f"
    "60 51 7f a9 19 b5 4a 0d 2d e5 7a 9f 93 c9 9c ef"
    "a0 e0 3b 4d ae 2a f5 b0 c8 eb bb 3c 83 53 99 61"
    "17 2b 04 7e ba 77 d6 26 e1 69 14 63 55 21 0c 7d"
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
            temp = temp[1:] + temp[:1]          # RotWord
            temp = [SBOX[b] for b in temp]      # SubWord
            temp[0] ^= RCON[i // 4]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(11)]


def add_round_key(s, k):
    return [s[i] ^ k[i] for i in range(16)]


def inv_sub_bytes(s):
    return [INV_SBOX[b] for b in s]


def inv_shift_rows(s):
    out = s[:]
    for r in range(4):
        for c in range(4):
            # InvShiftRows: s'[r][c] = s[r][(c - r) mod 4]
            out[r + 4 * c] = s[r + 4 * ((c - r) % 4)]
    return out


def inv_mix_columns(s):
    out = s[:]
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]
        out[4 * c + 0] = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09)
        out[4 * c + 1] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d)
        out[4 * c + 2] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b)
        out[4 * c + 3] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e)
    return out


def aes128_decrypt_block(key, block):
    rk = key_expansion(key)
    s = add_round_key(list(block), rk[10])
    for r in range(9, 0, -1):
        s = inv_shift_rows(s)
        s = inv_sub_bytes(s)
        s = add_round_key(s, rk[r])
        s = inv_mix_columns(s)
    s = inv_shift_rows(s)
    s = inv_sub_bytes(s)
    s = add_round_key(s, rk[0])
    return bytes(s)


def aes128_cbc_decrypt(key, iv, data):
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        dec = aes128_decrypt_block(key, block)
        out.extend(dec[j] ^ prev[j] for j in range(16))
        prev = block
    return bytes(out)


def self_test():
    # Vettore ufficiale FIPS-197 (AES-128)
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    got = aes128_decrypt_block(key, ct)
    assert got == pt, "AES self-test fallito: %s != %s" % (got.hex(), pt.hex())
    return True


# ---------------------------------------------------------------------------
# Lettura della chiave dal Portachiavi
# ---------------------------------------------------------------------------

def get_aes_key():
    r = subprocess.run(
        ["security", "find-generic-password", "-w", "-s", "Chrome Safe Storage"],
        capture_output=True,
    )
    if r.returncode != 0:
        print("Errore: non riesco a leggere 'Chrome Safe Storage' dal Portachiavi.")
        print("(Il Portachiavi potrebbe averti chiesto l'autorizzazione: confermala e riprova.)")
        sys.exit(1)
    password = r.stdout.rstrip(b"\n")
    # PBKDF2-HMAC-SHA1, sale fisso "saltysalt", 1003 iterazioni -> chiave AES-128
    return hashlib.pbkdf2_hmac("sha1", password, b"saltysalt", 1003, 16)


# ---------------------------------------------------------------------------
# Lettura del database dei cookie (copia temporanea per non bloccare Chrome)
# ---------------------------------------------------------------------------

def find_cookie_db(profile):
    base = os.path.expanduser("~/Library/Application Support/Google/Chrome")
    for name in ("Network/Cookies", "Cookies"):
        p = os.path.join(base, profile, name)
        if os.path.exists(p):
            return p
    return None


def read_cookies(profile):
    db_path = find_cookie_db(profile)
    if db_path is None:
        print("Errore: database dei cookie non trovato per il profilo '%s'." % profile)
        sys.exit(1)

    tmp = tempfile.mkdtemp()
    try:
        for suffix in ("", "-wal", "-shm"):
            src = db_path + suffix
            if os.path.exists(src):
                shutil.copy2(src, os.path.join(tmp, "Cookies" + suffix))
        con = sqlite3.connect(os.path.join(tmp, "Cookies"))
        cur = con.cursor()
        cur.execute(
            "SELECT name, host_key, path, encrypted_value, expires_utc, "
            "is_secure, is_httponly, samesite "
            "FROM cookies WHERE host_key LIKE '%amazon%' "
            "ORDER BY host_key, name"
        )
        rows = cur.fetchall()
        con.close()
        return rows
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def decrypt_value(blob, host_key, key):
    if not blob:
        return ""
    if blob[:3] != b"v10":
        return ""  # non cifrato o formato diverso
    plain = aes128_cbc_decrypt(key, b" " * 16, blob[3:])
    # rimozione padding PKCS7
    pad = plain[-1]
    if 1 <= pad <= 16 and plain[-pad:] == bytes([pad]) * pad:
        plain = plain[:-pad]
    # Chrome 130+: i primi 32 byte sono SHA256(host_key)
    if len(plain) >= 32 and plain[:32] == hashlib.sha256(host_key.encode()).digest():
        plain = plain[32:]
    return plain.decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if "--self-test" in sys.argv:
        self_test()
        print("Self-test AES-128 superato: la decifratura funziona correttamente.")
        return

    self_test()

    profile = "Default"
    for a in sys.argv[1:]:
        if a.startswith("--profile="):
            profile = a.split("=", 1)[1]

    key = get_aes_key()
    rows = read_cookies(profile)

    if not rows:
        print("Nessun cookie Amazon trovato nel profilo '%s'." % profile)
        print("(Questo Mac probabilmente non è quello loggato su Amazon Prime.)")
        return

    cookies = []
    for name, host, path, blob, exp, secure, httponly, samesite in rows:
        value = decrypt_value(blob, host, key)
        cookies.append({
            "name": name,
            "value": value,
            "host": host,
            "path": path,
            "expires_utc": exp,
            "secure": bool(secure),
            "httpOnly": bool(httponly),
            "sameSite": samesite,
        })

    with open("amazon_cookies.json", "w") as f:
        json.dump(cookies, f, indent=2, ensure_ascii=False)

    # formato Netscape cookies.txt (utile per import in altri strumenti)
    WEBKIT_TO_UNIX = 11644473600000000
    with open("amazon_cookies.txt", "w") as f:
        f.write("# Netscape HTTP Cookie File\n")
        for c in cookies:
            host = c["host"] if not c["host"].startswith(".") else c["host"]
            flag = "TRUE" if host.startswith(".") else "FALSE"
            secure = "TRUE" if c["secure"] else "FALSE"
            exp_unix = (c["expires_utc"] - WEBKIT_TO_UNIX) // 1000000
            f.write("%s\t%s\t%s\t%s\t%s\t%s\t%s\n" % (
                host, flag, c["path"], secure, exp_unix, c["name"], c["value"]))

    print("Fatto! Estratti %d cookie Amazon." % len(cookies))
    print("  -> amazon_cookies.json  (per il trasferimento)")
    print("  -> amazon_cookies.txt   (formato Netscape)")
    print()
    print("Cookie di accesso piu' importanti trovati:")
    important = ["session-id", "session-id-time", "ubid-main",
                 "at-main", "sess-at-main", "session-token"]
    for c in cookies:
        if c["name"] in important:
            v = c["value"]
            shown = (v[:4] + "..." + v[-4:]) if len(v) > 12 else "(vuoto)"
            print("  %-16s %-22s %s" % (c["name"], c["host"], shown))


if __name__ == "__main__":
    main()
