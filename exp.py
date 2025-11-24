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
