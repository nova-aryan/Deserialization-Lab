document.getElementById('get-nonce').addEventListener('click', async ()=>{
  const info = document.getElementById('nonce-info');
  info.textContent = 'Fetching...';
  try{
    const r = await fetch('/api/nonce');
    if(!r.ok){ info.textContent = 'Failed to get nonce'; return; }
    const j = await r.json();
    info.textContent = 'Nonce: ' + j.nonce + ' (expires in ' + j.expires_in + 's)';
    // store for example script convenience
    window._lab_nonce = j.nonce;
  }catch(e){ info.textContent = 'Network error'; }
});

document.getElementById('submit').addEventListener('click', async ()=>{
  const payload = document.getElementById('payload').value.trim();
  const sig = document.getElementById('signature').value.trim();
  const resEl = document.getElementById('result');
  if(!payload || !sig){ resEl.textContent = 'Provide both payload and X-Signature header'; return; }
  resEl.textContent = 'Submitting...';
  try{
    const resp = await fetch('/submit', {method:'POST',headers:{'Content-Type':'application/json','X-Signature': sig},body:JSON.stringify({payload})});
    const j = await resp.json();
    if(resp.ok && j.success){
      if(j.flag) resEl.textContent = '🎉 ' + j.flag;
      else resEl.textContent = 'OK: ' + (j.echo || j.message);
    } else {
      resEl.textContent = 'Error: ' + (j.message || JSON.stringify(j));
    }
  }catch(e){ resEl.textContent = 'Network error: ' + e.message }
});

document.getElementById('example').addEventListener('click', ()=>{
  // Show example Python script to craft a valid payload (instructor-only)
  const script = `# Example Python 3 script (instructor/writeup use)
import gzip, json, base64, hmac, hashlib, time
SECRET = b"SUPER_SECRET_KEY_2025"  # instructor secret
nonce = "<PASTE_NONCE_HERE>"
obj = {"nonce": nonce, "token": "SHOW_FLAG", "ts": time.time()}
raw = json.dumps(obj).encode('utf-8')
gz = gzip.compress(raw)
b64 = base64.b64encode(gz).decode('ascii')
sig = hmac.new(SECRET, gz, hashlib.sha256).hexdigest()
print("Payload (base64):", b64)
print("Signature (X-Signature):", sig)`;
  document.getElementById('result').textContent = script;
});
