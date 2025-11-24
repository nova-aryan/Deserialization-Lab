from flask import Flask, render_template, request, jsonify, abort
import base64, gzip, hmac, hashlib, time, os, secrets
from collections import defaultdict

app = Flask(__name__, template_folder='templates', static_folder='static')

# Fixed secret for instructor-only writeup. In a real contest, keep this secret private.
SECRET = b"SUPER_SECRET_KEY_2025"

FLAG = "hackcubes{d3s3r1al1z3_th3_w0rld_4nd_pwn_1t_4ll}"

# nonce store: nonce -> expiry timestamp
nonces = {}
RATE_LIMIT = defaultdict(lambda: {"count":0, "ts":0})
RATE_LIMIT_WINDOW = 60  # seconds
RATE_LIMIT_MAX = 10     # requests per window

MAX_PAYLOAD_SIZE = 2048  # bytes after base64 decoding

def clean_nonces():
    now = time.time()
    for k in list(nonces.keys()):
        if nonces[k] < now:
            del nonces[k]

@app.route('/')
def index():
    return render_template('index.html', challenge_name='Deserialization Challenge — Hardened')

@app.route('/challenge')
def challenge():
    return render_template('challenge_hard.html')

@app.route('/hints')
def hints():
    levels = [
        "Beginner: The server expects a signed, compressed, Base64 payload and a short-lived nonce.",
        "Intermediate: You must fetch a nonce first, compress the JSON, then HMAC it with the server secret.",
        "Advanced: The signature is HMAC-SHA256 over the RAW compressed bytes, hex-encoded in header X-Signature.",
        "Expert: Rate limits, size limits and nonce expiry (60s) are enforced. The writeup/recovery requires offline analysis."
    ]
    return render_template('hints.html', levels=levels)

@app.route('/api/nonce')
def api_nonce():
    ip = request.remote_addr or 'anon'
    # rate limit issuing nonces per IP as well
    rl = RATE_LIMIT[ip]
    now = time.time()
    if now - rl['ts'] > RATE_LIMIT_WINDOW:
        rl['ts'] = now; rl['count'] = 0
    rl['count'] += 1
    if rl['count'] > RATE_LIMIT_MAX:
        return jsonify(status='rate_limited', retry_after=RATE_LIMIT_WINDOW), 429
    # create nonce valid for 60s
    n = secrets.token_hex(16)
    nonces[n] = now + 60
    clean_nonces()
    return jsonify(nonce=n, expires_in=60)

@app.route('/submit', methods=['POST'])
def submit():
    ip = request.remote_addr or 'anon'
    # simple rate limiting on submits
    rl = RATE_LIMIT[ip]
    now = time.time()
    if now - rl['ts'] > RATE_LIMIT_WINDOW:
        rl['ts'] = now; rl['count'] = 0
    rl['count'] += 1
    if rl['count'] > RATE_LIMIT_MAX:
        return jsonify(success=False, message='Rate limit exceeded'), 429

    sig = request.headers.get('X-Signature','').strip()
    payload_b64 = (request.json or {}).get('payload','').strip()
    if not payload_b64 or not sig:
        return jsonify(success=False, message='Missing payload or signature header'), 400
    try:
        raw = base64.b64decode(payload_b64)
    except Exception:
        return jsonify(success=False, message='Invalid Base64'), 400
    if len(raw) > MAX_PAYLOAD_SIZE:
        return jsonify(success=False, message='Payload too large'), 400
    # verify signature: HMAC-SHA256 over raw bytes, hex lower
    expected = hmac.new(SECRET, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return jsonify(success=False, message='Invalid signature'), 403
    # decompress gzip
    try:
        decompressed = gzip.decompress(raw)
    except Exception:
        return jsonify(success=False, message='Payload not valid gzip compressed bytes'), 400
    try:
        import json as _j
        obj = _j.loads(decompressed.decode('utf-8'))
    except Exception:
        return jsonify(success=False, message='Payload not valid JSON'), 400
    # verify fields
    nonce = obj.get('nonce','')
    token = obj.get('token','')
    ts = obj.get('ts',0)
    if not nonce or nonce not in nonces:
        return jsonify(success=False, message='Invalid or expired nonce'), 400
    # expire nonce after one use
    del nonces[nonce]
    # timestamp check (5 minutes skew)
    now = time.time()
    if abs(now - float(ts)) > 300:
        return jsonify(success=False, message='Timestamp outside allowed window'), 400
    # final token check
    if token == 'SHOW_FLAG':
        return jsonify(success=True, message='Flag captured', flag=FLAG)
    else:
        return jsonify(success=True, message='Valid request (no flag)', echo=token)

@app.route('/api/status')
def status():
    return jsonify(status='online')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
