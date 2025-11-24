# Deserialization Challenge

**Category:** Web Security / API Crypto

**Difficulty:** Hard

**Author:** Nova

---

## Overview

This challenge simulates a hardened API security workflow designed to protect sensitive operations.
Although inspired by Java deserialization attack surfaces, this lab is completely safe: the server performs no unsafe deserialization.
Instead, it requires precise construction of a cryptographically valid payload involving JSON formatting, gzip compression, timestamp validation, nonce handling, HMAC signing, Base64 encoding, and strict request validation.

Your goal is to craft a fully correct payload that passes all security checks and results in the server revealing the flag.

---

## Challenge Description

The server exposes two main endpoints:

```bash
GET /api/nonce
POST /submit
```

To obtain the flag, competitors must:

1. Fetch a **short-lived, single-use nonce**
2. Construct a valid JSON object using this nonce
3. Compress the JSON using gzip
4. Compute an HMAC-SHA256 signature over the compressed bytes
5. Base64 encode the compressed payload
6. Submit it with the signature in the correct header

If everything is correctly crafted and includes the required token:

```json
"token": "SHOW_FLAG"
```

then the server returns the flag.

---

## What the Vulnerability Simulates

Real deserialization vulnerabilities occur when a server deserializes attacker-controlled bytes.
This lab does **not** deserialize anything unsafe.
Instead, it mimics what *hardened* servers do to prevent such exploits:

* Nonce usage
* Timestamp validation
* Signature enforcement
* Payload size restrictions
* Rate limiting
* Structured request requirements

The challenge tests the ability to bypass these secure layers by correctly constructing cryptographically validated input.

---

## Why This Challenge Is Hard

The server rejects invalid payloads at every stage.
To succeed, the payload must perfectly satisfy:

* Valid nonce (expires in 60 seconds and single use)
* Valid gzip compression
* Valid Base64 encoding
* Valid JSON structure
* Valid timestamp within ±300 seconds
* Valid HMAC-SHA256 signature over the raw compressed bytes
* Valid header formatting
* Adherence to payload size limits
* Compliance with rate limits

Failure on any single component results in rejection.

It is intentionally strict to simulate hardened enterprise-grade APIs.

---

## Technical Validation Logic

When you POST to `/submit`, the backend executes the following pipeline:

1. Extract Base64 payload
2. Base64 decode
3. Validate payload size
4. Verify **HMAC-SHA256 signature** over compressed bytes
5. Gzip decompress
6. Parse JSON
7. Validate presence of fields
8. Validate timestamp
9. Validate nonce
10. Consume (delete) nonce after use
11. Check if `token == "SHOW_FLAG"`
12. Return flag

---

## Manual Exploitation Guide

This section explains how to solve the challenge manually without automation.

### Step 1 - Fetch Nonce

Run:

```bash
curl -s http://localhost:5050/api/nonce
```

You will receive something similar to:

```json
{
  "nonce": "b73c8491f92a4f2e89c9bd83c314cb11",
  "expires_in": 60
}
```

Copy the `nonce`.
It can only be used once and expires in 60 seconds.

---

### Step 2 - Prepare JSON Object

Create a file named `data.json`:

```json
{
  "nonce": "b73c8491f92a4f2e89c9bd83c314cb11",
  "token": "SHOW_FLAG",
  "ts": 1700000000.23
}
```

Generate a valid timestamp:

```python
python - <<EOF
import time
print(time.time())
EOF
```

Insert that timestamp into the JSON.

---

### Step 3 - Gzip Compress JSON

Linux/macOS:

```
gzip -c data.json > data.json.gz
```

Windows/Python (works everywhere):

```python
python - <<EOF
import gzip
raw = open("data.json","rb").read()
open("data.json.gz","wb").write(gzip.compress(raw))
EOF
```

---

### Step 4 - Compute Signature (HMAC-SHA256)

The challenge uses the following secret key:

```
SUPER_SECRET_KEY_2025
```

Compute signature manually:

```python
python - <<EOF
import hmac, hashlib
key = b"SUPER_SECRET_KEY_2025"
data = open("data.json.gz","rb").read()
print(hmac.new(key, data, hashlib.sha256).hexdigest())
EOF
```

Copy the lowercase hex output.

---

### Step 5 - Base64 Encode Compressed Bytes

Run:

```python
python - <<EOF
import base64
print(base64.b64encode(open("data.json.gz","rb").read()).decode())
EOF
```

Copy the Base64 string.

---

### Step 6 - Submit the Final Payload

Make the request:

```bash
curl -X POST http://localhost:5050/submit \
  -H "Content-Type: application/json" \
  -H "X-Signature: <your_signature_hex>" \
  --data "{\"payload\":\"<your_base64_data>\"}"
```

If all conditions are met, the server responds with:

```json
{
  "success": true,
  "message": "Flag captured",
  "flag": "hackcubes{d3s3r1al1z3_th3_w0rld_4nd_pwn_1t_4ll}"
}
```

---

## Automated Solver Script

This script performs all steps, including:

* Fetching nonce
* Constructing JSON
* Compressing
* Signing
* Base64 encoding
* Submitting
* Extracting the flag

`exp.py`:

```python
#!/usr/bin/env python3
import requests, gzip, json, base64, hmac, hashlib, time, sys, argparse

def get_nonce(base_url):
    r = requests.get(f"{base_url}/api/nonce", timeout=5)
    r.raise_for_status()
    j = r.json()
    return j.get("nonce"), j.get("expires_in")

def build_payload(nonce, secret):
    obj = {"nonce": nonce, "token": "SHOW_FLAG", "ts": time.time()}
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    gz = gzip.compress(raw)
    sig = hmac.new(secret, gz, hashlib.sha256).hexdigest()
    b64 = base64.b64encode(gz).decode("ascii")
    return b64, sig

def submit_payload(base_url, b64_payload, sig):
    headers = {"X-Signature": sig, "Content-Type": "application/json"}
    r = requests.post(f"{base_url}/submit", json={"payload": b64_payload}, headers=headers, timeout=10)
    return r

def attempt_once(base_url, secret):
    nonce, expires = get_nonce(base_url)
    print(f"[+] Got nonce: {nonce} (expires in {expires}s)")

    b64, sig = build_payload(nonce, secret)
    print(f"[+] Built payload (base64={len(b64)} bytes), sig={sig[:10]}...")

    r = submit_payload(base_url, b64, sig)

    try:
        j = r.json()
    except:
        print("[!] Non-JSON:", r.status_code, r.text[:200])
        return False, None

    if r.status_code == 200 and j.get("flag"):
        print("[+] SUCCESS — FLAG:", j["flag"])
        return True, j["flag"]

    print("[!] Server:", r.status_code, j)
    return False, j

def main():
    parser = argparse.ArgumentParser(description="One-script solver for Hardened Challenge (Python 3.13 fixed)")
    parser.add_argument("--url", "-u", default="http://localhost:5050", help="Base URL")
    parser.add_argument("--secret", "-s", default="SUPER_SECRET_KEY_2025", help="HMAC secret")
    parser.add_argument("--attempts", "-a", type=int, default=3, help="Max attempts")
    args = parser.parse_args()

    base_url = args.url
    secret = args.secret.encode("utf-8")
    attempts = args.attempts

    for i in range(1, attempts + 1):
        print(f"\n[*] Attempt {i}/{attempts}")
        ok, _ = attempt_once(base_url, secret)
        if ok:
            return 0

        print("[*] Retrying in 1s...")
        time.sleep(1)

    print("[!] Failed — no valid result.")
    return 1

if __name__ == "__main__":
    sys.exit(main())
```

---

## Author

This challenge was created by **Nova**, focusing on secure API design patterns, deserialization concepts, and modern request validation workflows.
