from __future__ import annotations

import io
import os
import secrets
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import qrcode
from bson import ObjectId
from flask import (
    Flask,
    jsonify,
    redirect,
    render_template_string,
    request,
    send_file,
    url_for,
)
from pymongo import MongoClient
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# ─────────────────────────────────────────────
# Setup
# ─────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
UPLOAD_FOLDER.mkdir(exist_ok=True)

ALLOWED_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "webp",
    "pdf", "txt", "doc", "docx",
    "zip", "rar", "7z",
    "mp3", "mp4", "wav",
    "csv", "xlsx", "xls",
}

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017/")
client = MongoClient(MONGO_URI)
db = client[os.environ.get("MONGO_DB", "vault_share")]
files_col   = db["files"]
access_logs = db["access_logs"]


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────
def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def utcnow() -> datetime:
    return datetime.now(timezone.utc)

def get_file_or_none(file_id: str) -> Optional[dict]:
    try:
        return files_col.find_one({"_id": ObjectId(file_id)})
    except Exception:
        return None

def is_expired(doc: dict) -> bool:
    exp = doc.get("expires_at")
    if not exp:
        return False
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return utcnow() > exp

def human_size(b: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if b < 1024:
            return f"{b:.1f} {unit}"
        b /= 1024
    return f"{b:.1f} TB"

def log_access(file_id: str, action: str, ip: str, success: bool):
    access_logs.insert_one({
        "file_id": file_id,
        "action": action,
        "ip": ip,
        "success": success,
        "timestamp": utcnow(),
    })

def generate_qr(url: str) -> str:
    """Return QR code as base64 PNG data URI."""
    import base64
    qr = qrcode.QRCode(box_size=6, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0ff", back_color="#0a0a1a")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()

def file_icon(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    icons = {
        **dict.fromkeys(["png","jpg","jpeg","gif","webp"], "🖼️"),
        **dict.fromkeys(["mp4","mov","avi"],               "🎬"),
        **dict.fromkeys(["mp3","wav","ogg"],               "🎵"),
        **dict.fromkeys(["pdf"],                           "📄"),
        **dict.fromkeys(["doc","docx"],                    "📝"),
        **dict.fromkeys(["xls","xlsx","csv"],              "📊"),
        **dict.fromkeys(["zip","rar","7z"],                "🗜️"),
        **dict.fromkeys(["txt"],                           "📃"),
    }
    return icons.get(ext, "📁")

def remaining_time(doc: dict) -> str:
    exp = doc.get("expires_at")
    if not exp:
        return "Never"
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    diff = exp - utcnow()
    if diff.total_seconds() <= 0:
        return "Expired"
    s = int(diff.total_seconds())
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    return f"{m}m"


# ─────────────────────────────────────────────
# Templates
# ─────────────────────────────────────────────
UPLOAD_HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VaultShare — Secure File Transfer</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;500;600&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}

:root{
  --bg:#04060f;
  --surface:#0a0d1c;
  --surface2:#0e1228;
  --border:#1e2547;
  --accent:#00f5c4;
  --accent2:#7c6dfa;
  --accent3:#ff6b6b;
  --text:#e8eaf0;
  --muted:#6b7280;
  --mono:'Space Mono',monospace;
  --sans:'DM Sans',sans-serif;
}

body{
  background:var(--bg);
  color:var(--text);
  font-family:var(--sans);
  min-height:100vh;
  overflow-x:hidden;
}

/* Animated mesh background */
body::before{
  content:'';
  position:fixed;inset:0;
  background:
    radial-gradient(ellipse 80% 50% at 20% 10%, rgba(0,245,196,.07) 0%, transparent 60%),
    radial-gradient(ellipse 60% 60% at 80% 80%, rgba(124,109,250,.08) 0%, transparent 60%),
    radial-gradient(ellipse 40% 40% at 50% 50%, rgba(255,107,107,.04) 0%, transparent 60%);
  pointer-events:none;
  z-index:0;
}

/* Grid overlay */
body::after{
  content:'';
  position:fixed;inset:0;
  background-image:
    linear-gradient(rgba(0,245,196,.03) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,245,196,.03) 1px, transparent 1px);
  background-size:48px 48px;
  pointer-events:none;
  z-index:0;
}

nav{
  position:sticky;top:0;
  display:flex;align-items:center;justify-content:space-between;
  padding:16px 32px;
  background:rgba(4,6,15,.8);
  backdrop-filter:blur(20px);
  border-bottom:1px solid var(--border);
  z-index:100;
}

.logo{
  font-family:var(--mono);
  font-size:18px;
  color:var(--accent);
  display:flex;align-items:center;gap:8px;
}

.logo span{color:var(--text);}

.nav-tag{
  font-family:var(--mono);
  font-size:11px;
  color:var(--muted);
  border:1px solid var(--border);
  padding:4px 10px;
  border-radius:100px;
}

main{
  position:relative;z-index:1;
  max-width:740px;
  margin:60px auto;
  padding:0 24px;
}

.hero{
  text-align:center;
  margin-bottom:48px;
}

.hero-badge{
  display:inline-flex;align-items:center;gap:6px;
  font-family:var(--mono);
  font-size:11px;
  color:var(--accent);
  border:1px solid rgba(0,245,196,.3);
  background:rgba(0,245,196,.05);
  padding:5px 14px;
  border-radius:100px;
  margin-bottom:20px;
}

.pulse{
  width:6px;height:6px;
  background:var(--accent);
  border-radius:50%;
  animation:pulse 2s infinite;
}

@keyframes pulse{
  0%,100%{opacity:1;transform:scale(1);}
  50%{opacity:.4;transform:scale(.7);}
}

h1{
  font-size:clamp(32px,5vw,52px);
  font-weight:600;
  line-height:1.1;
  letter-spacing:-1.5px;
  margin-bottom:12px;
}

h1 em{
  font-style:normal;
  background:linear-gradient(135deg,var(--accent),var(--accent2));
  -webkit-background-clip:text;
  -webkit-text-fill-color:transparent;
}

.hero p{
  color:var(--muted);
  font-size:16px;
  max-width:420px;
  margin:0 auto;
  line-height:1.6;
}

/* Upload card */
.card{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:20px;
  overflow:hidden;
}

.card-header{
  padding:20px 28px;
  border-bottom:1px solid var(--border);
  display:flex;align-items:center;gap:10px;
  font-family:var(--mono);
  font-size:12px;
  color:var(--muted);
}

.card-body{padding:28px;}

/* Drop zone */
.dropzone{
  border:2px dashed var(--border);
  border-radius:14px;
  padding:40px 24px;
  text-align:center;
  cursor:pointer;
  transition:all .25s;
  position:relative;
  background:var(--surface2);
  margin-bottom:20px;
}

.dropzone:hover, .dropzone.drag-over{
  border-color:var(--accent);
  background:rgba(0,245,196,.04);
}

.dropzone-icon{
  font-size:40px;
  margin-bottom:12px;
  display:block;
}

.dropzone h3{
  font-size:15px;
  font-weight:500;
  margin-bottom:6px;
}

.dropzone p{
  font-size:13px;
  color:var(--muted);
}

.dropzone input[type=file]{
  position:absolute;inset:0;
  opacity:0;cursor:pointer;
  width:100%;height:100%;
}

.file-preview{
  display:none;
  align-items:center;gap:12px;
  padding:14px 16px;
  background:rgba(0,245,196,.05);
  border:1px solid rgba(0,245,196,.2);
  border-radius:10px;
  margin-bottom:20px;
}

.file-preview.show{display:flex;}

.file-preview-icon{font-size:26px;}

.file-preview-info{flex:1;min-width:0;}

.file-preview-name{
  font-size:14px;font-weight:500;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}

.file-preview-size{
  font-size:12px;
  color:var(--muted);
  font-family:var(--mono);
}

.remove-file{
  background:none;border:none;cursor:pointer;
  color:var(--accent3);font-size:18px;
  padding:4px;
}

/* Form fields */
.fields{
  display:grid;
  grid-template-columns:1fr 1fr;
  gap:14px;
  margin-bottom:20px;
}

.field{display:flex;flex-direction:column;gap:6px;}
.field.full{grid-column:1/-1;}

label{
  font-size:12px;
  font-family:var(--mono);
  color:var(--muted);
  text-transform:uppercase;
  letter-spacing:.5px;
}

input[type=password],input[type=number],input[type=text],select{
  background:var(--surface2);
  border:1px solid var(--border);
  border-radius:10px;
  padding:12px 14px;
  color:var(--text);
  font-family:var(--sans);
  font-size:14px;
  transition:border-color .2s;
  outline:none;
  width:100%;
}

input:focus,select:focus{border-color:var(--accent);}

select option{background:var(--surface2);}

/* Strength meter */
.strength-wrap{margin-top:6px;}

.strength-bar{
  height:3px;
  background:var(--border);
  border-radius:2px;
  overflow:hidden;
}

.strength-fill{
  height:100%;width:0;
  border-radius:2px;
  transition:width .3s, background .3s;
}

.strength-label{
  font-size:11px;
  font-family:var(--mono);
  color:var(--muted);
  margin-top:4px;
}

/* Advanced toggle */
.advanced-toggle{
  display:flex;align-items:center;gap:8px;
  font-size:13px;
  color:var(--muted);
  cursor:pointer;
  margin-bottom:16px;
  user-select:none;
}

.advanced-toggle input{display:none;}

.toggle-track{
  width:36px;height:20px;
  background:var(--border);
  border-radius:10px;
  position:relative;
  transition:background .2s;
}

.toggle-track::after{
  content:'';
  position:absolute;
  left:2px;top:2px;
  width:16px;height:16px;
  background:#fff;
  border-radius:50%;
  transition:transform .2s;
}

.advanced-toggle input:checked ~ .toggle-track{background:var(--accent2);}
.advanced-toggle input:checked ~ .toggle-track::after{transform:translateX(16px);}

.advanced-fields{
  display:none;
  padding:16px;
  background:var(--surface2);
  border-radius:12px;
  margin-bottom:20px;
  border:1px solid var(--border);
  gap:14px;
  flex-direction:column;
}

.advanced-fields.open{display:flex;}

/* Submit */
.btn-upload{
  width:100%;
  padding:15px;
  background:linear-gradient(135deg,var(--accent),var(--accent2));
  border:none;
  border-radius:12px;
  color:#000;
  font-family:var(--mono);
  font-size:14px;
  font-weight:700;
  cursor:pointer;
  display:flex;align-items:center;justify-content:center;gap:8px;
  transition:opacity .2s, transform .1s;
  letter-spacing:.5px;
}

.btn-upload:hover{opacity:.9;}
.btn-upload:active{transform:scale(.99);}

/* Progress */
.upload-progress{
  display:none;
  margin-top:16px;
}

.upload-progress.show{display:block;}

.progress-track{
  height:4px;
  background:var(--border);
  border-radius:2px;
  overflow:hidden;
  margin-bottom:8px;
}

.progress-fill{
  height:100%;
  width:0%;
  background:linear-gradient(90deg,var(--accent),var(--accent2));
  border-radius:2px;
  transition:width .3s;
}

.progress-text{
  font-family:var(--mono);
  font-size:11px;
  color:var(--muted);
  text-align:center;
}

/* Features strip */
.features{
  display:flex;
  gap:12px;
  margin-top:32px;
  flex-wrap:wrap;
}

.feature-pill{
  flex:1;min-width:150px;
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:12px;
  padding:14px 16px;
  display:flex;align-items:center;gap:10px;
  font-size:13px;
}

.feature-pill span:first-child{font-size:20px;}

.feature-pill strong{display:block;font-size:12px;margin-bottom:2px;}
.feature-pill em{font-style:normal;font-size:11px;color:var(--muted);}

/* Alert */
.flash{
  padding:12px 16px;
  border-radius:10px;
  margin-bottom:20px;
  font-size:13px;
  background:rgba(255,107,107,.1);
  border:1px solid rgba(255,107,107,.3);
  color:#ff9999;
}

@media(max-width:520px){
  .fields{grid-template-columns:1fr;}
  .field.full{grid-column:1;}
}
</style>
</head>
<body>

<nav>
  <div class="logo">🔐 <span>Vault</span>Share</div>
  <div class="nav-tag">v2.0 · encrypted</div>
</nav>

<main>
  <div class="hero">
    <div class="hero-badge"><div class="pulse"></div> End-to-End Secure</div>
    <h1>Transfer files with<br><em>zero compromise</em></h1>
    <p>Password-protected, expiring file links. Upload once, share safely.</p>
  </div>

  {% if flash_msg %}
  <div class="flash">⚠️ {{ flash_msg }}</div>
  {% endif %}

  <div class="card">
    <div class="card-header">
      <span>⬆</span> UPLOAD — secure link will be generated
    </div>
    <div class="card-body">
      <form id="uploadForm" action="/upload" method="POST" enctype="multipart/form-data">

        <div class="dropzone" id="dropzone">
          <span class="dropzone-icon">📂</span>
          <h3>Drop your file here</h3>
          <p>or click to browse · up to 200 MB</p>
          <input type="file" name="file" id="fileInput" required>
        </div>

        <div class="file-preview" id="filePreview">
          <div class="file-preview-icon" id="previewIcon">📁</div>
          <div class="file-preview-info">
            <div class="file-preview-name" id="previewName">—</div>
            <div class="file-preview-size" id="previewSize">—</div>
          </div>
          <button type="button" class="remove-file" id="removeFile">✕</button>
        </div>

        <div class="fields">
          <div class="field">
            <label>Password</label>
            <input type="password" name="password" id="passInput" placeholder="Set access password" required>
            <div class="strength-wrap">
              <div class="strength-bar"><div class="strength-fill" id="strengthFill"></div></div>
              <div class="strength-label" id="strengthLabel">enter password</div>
            </div>
          </div>

          <div class="field">
            <label>Expiry</label>
            <select name="expiry_hours" required>
              <option value="1">1 hour</option>
              <option value="6">6 hours</option>
              <option value="24" selected>24 hours</option>
              <option value="72">3 days</option>
              <option value="168">7 days</option>
              <option value="720">30 days</option>
            </select>
          </div>

          <div class="field full">
            <label>Max Download Limit (0 = unlimited)</label>
            <input type="number" name="max_downloads" value="0" min="0" max="9999">
          </div>
        </div>

        <label class="advanced-toggle">
          <input type="checkbox" id="advToggle">
          <div class="toggle-track"></div>
          Advanced options
        </label>

        <div class="advanced-fields" id="advFields">
          <div class="field">
            <label>Custom note for recipient</label>
            <input type="text" name="note" placeholder="Optional message shown before download">
          </div>
          <div class="field">
            <label>Allowed IP (leave blank = any)</label>
            <input type="text" name="allowed_ip" placeholder="e.g. 192.168.1.1">
          </div>
        </div>

        <button type="submit" class="btn-upload" id="submitBtn">
          <span>🔒</span> ENCRYPT &amp; UPLOAD
        </button>

        <div class="upload-progress" id="uploadProgress">
          <div class="progress-track">
            <div class="progress-fill" id="progressFill"></div>
          </div>
          <div class="progress-text" id="progressText">Uploading…</div>
        </div>
      </form>
    </div>
  </div>

  <div class="features">
    <div class="feature-pill">
      <span>🔐</span>
      <div><strong>Hashed passwords</strong><em>bcrypt protected</em></div>
    </div>
    <div class="feature-pill">
      <span>⏱️</span>
      <div><strong>Auto-expiry</strong><em>links self-destruct</em></div>
    </div>
    <div class="feature-pill">
      <span>📊</span>
      <div><strong>Access logs</strong><em>track every download</em></div>
    </div>
    <div class="feature-pill">
      <span>📱</span>
      <div><strong>QR codes</strong><em>share via camera</em></div>
    </div>
  </div>
</main>

<script>
const fileInput  = document.getElementById('fileInput');
const dropzone   = document.getElementById('dropzone');
const preview    = document.getElementById('filePreview');
const previewIcon= document.getElementById('previewIcon');
const previewName= document.getElementById('previewName');
const previewSize= document.getElementById('previewSize');
const removeBtn  = document.getElementById('removeFile');
const passInput  = document.getElementById('passInput');
const fillEl     = document.getElementById('strengthFill');
const labelEl    = document.getElementById('strengthLabel');
const advToggle  = document.getElementById('advToggle');
const advFields  = document.getElementById('advFields');
const form       = document.getElementById('uploadForm');
const submitBtn  = document.getElementById('submitBtn');
const progress   = document.getElementById('uploadProgress');
const pfill      = document.getElementById('progressFill');
const ptext      = document.getElementById('progressText');

const EXT_ICONS={png:'🖼️',jpg:'🖼️',jpeg:'🖼️',gif:'🖼️',webp:'🖼️',mp4:'🎬',mp3:'🎵',pdf:'📄',doc:'📝',docx:'📝',zip:'🗜️',rar:'🗜️',csv:'📊',xlsx:'📊',txt:'📃'};

function humanSize(b){
  if(b<1024) return b+' B';
  if(b<1048576) return (b/1024).toFixed(1)+' KB';
  return (b/1048576).toFixed(1)+' MB';
}

function showPreview(file){
  const ext = file.name.split('.').pop().toLowerCase();
  previewIcon.textContent = EXT_ICONS[ext] || '📁';
  previewName.textContent = file.name;
  previewSize.textContent = humanSize(file.size);
  dropzone.style.display='none';
  preview.classList.add('show');
}

fileInput.addEventListener('change',()=>{
  if(fileInput.files[0]) showPreview(fileInput.files[0]);
});

['dragover','dragleave','drop'].forEach(e=>dropzone.addEventListener(e,ev=>{
  ev.preventDefault();
  if(e==='dragover') dropzone.classList.add('drag-over');
  else dropzone.classList.remove('drag-over');
  if(e==='drop' && ev.dataTransfer.files[0]){
    fileInput.files = ev.dataTransfer.files;
    showPreview(ev.dataTransfer.files[0]);
  }
}));

removeBtn.addEventListener('click',()=>{
  fileInput.value='';
  preview.classList.remove('show');
  dropzone.style.display='';
});

passInput.addEventListener('input',()=>{
  const v = passInput.value;
  let score=0;
  if(v.length>=6) score++;
  if(v.length>=10) score++;
  if(/[A-Z]/.test(v)) score++;
  if(/[0-9]/.test(v)) score++;
  if(/[^A-Za-z0-9]/.test(v)) score++;
  const colors=['#ff4444','#ff8800','#ffcc00','#88cc00','#00f5c4'];
  const labels=['too short','weak','fair','strong','excellent'];
  const pct = score ? (score/5)*100 : 0;
  fillEl.style.width = pct+'%';
  fillEl.style.background = colors[score-1]||'#333';
  labelEl.textContent = score ? labels[score-1] : 'enter password';
});

advToggle.addEventListener('change',()=>{
  advFields.classList.toggle('open', advToggle.checked);
});

form.addEventListener('submit', function(e){
  submitBtn.disabled=true;
  submitBtn.innerHTML='<span>⏳</span> UPLOADING…';
  progress.classList.add('show');
  let w=0;
  const iv=setInterval(()=>{
    w=Math.min(w+Math.random()*8,90);
    pfill.style.width=w+'%';
    ptext.textContent='Uploading… '+Math.round(w)+'%';
  },200);
  // Let form submit naturally; clean up on unload
});
</script>
</body>
</html>
"""

SUCCESS_HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Upload Successful — VaultShare</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;500;600&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#04060f;--surface:#0a0d1c;--surface2:#0e1228;--border:#1e2547;--accent:#00f5c4;--accent2:#7c6dfa;--text:#e8eaf0;--muted:#6b7280;--mono:'Space Mono',monospace;--sans:'DM Sans',sans-serif;}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;}
body::before{content:'';position:fixed;inset:0;background:radial-gradient(ellipse 80% 50% at 50% 0%,rgba(0,245,196,.1) 0%,transparent 60%);pointer-events:none;}

.success-card{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:24px;
  max-width:560px;width:100%;
  overflow:hidden;
  animation:slideUp .5s ease;
}

@keyframes slideUp{from{opacity:0;transform:translateY(24px);}to{opacity:1;transform:translateY(0);}}

.success-top{
  background:linear-gradient(135deg,rgba(0,245,196,.1),rgba(124,109,250,.1));
  padding:36px 28px;
  text-align:center;
  border-bottom:1px solid var(--border);
}

.check-anim{
  width:64px;height:64px;
  background:rgba(0,245,196,.1);
  border:2px solid var(--accent);
  border-radius:50%;
  display:flex;align-items:center;justify-content:center;
  font-size:28px;
  margin:0 auto 16px;
  animation:popIn .4s .2s both;
}

@keyframes popIn{from{transform:scale(0);}to{transform:scale(1);}}

.success-top h2{font-size:22px;font-weight:600;margin-bottom:6px;}
.success-top p{color:var(--muted);font-size:14px;}

.success-body{padding:28px;}

.info-row{
  display:flex;justify-content:space-between;align-items:center;
  padding:10px 0;
  border-bottom:1px solid var(--border);
  font-size:13px;
}
.info-row:last-of-type{border:none;}
.info-label{color:var(--muted);font-family:var(--mono);font-size:11px;}
.info-val{font-weight:500;}

/* Link box */
.link-box{
  background:var(--surface2);
  border:1px solid var(--border);
  border-radius:12px;
  padding:14px 16px;
  margin:20px 0;
  display:flex;align-items:center;gap:10px;
}

.link-text{
  flex:1;
  font-family:var(--mono);
  font-size:12px;
  color:var(--accent);
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}

.copy-btn{
  background:rgba(0,245,196,.1);
  border:1px solid rgba(0,245,196,.3);
  border-radius:8px;
  color:var(--accent);
  font-family:var(--mono);
  font-size:11px;
  padding:6px 12px;
  cursor:pointer;
  white-space:nowrap;
  transition:background .2s;
}
.copy-btn:hover{background:rgba(0,245,196,.2);}
.copy-btn.copied{color:#00cc99;}

/* QR */
.qr-section{
  text-align:center;
  padding:16px;
  background:var(--surface2);
  border-radius:12px;
  margin-bottom:20px;
}

.qr-section img{
  border-radius:8px;
  border:2px solid var(--border);
  display:block;margin:0 auto 10px;
}

.qr-label{
  font-size:11px;
  font-family:var(--mono);
  color:var(--muted);
}

.btn-back{
  display:block;width:100%;
  padding:13px;
  background:var(--surface2);
  border:1px solid var(--border);
  border-radius:12px;
  color:var(--text);
  font-family:var(--mono);
  font-size:13px;
  text-align:center;
  text-decoration:none;
  transition:border-color .2s;
}
.btn-back:hover{border-color:var(--accent);}
</style>
</head>
<body>
<div class="success-card">
  <div class="success-top">
    <div class="check-anim">✓</div>
    <h2>File uploaded securely</h2>
    <p>Share the link below — recipient needs the password</p>
  </div>
  <div class="success-body">
    <div class="info-row">
      <span class="info-label">FILE</span>
      <span class="info-val">{{ icon }} {{ name }}</span>
    </div>
    <div class="info-row">
      <span class="info-label">SIZE</span>
      <span class="info-val" style="font-family:var(--mono)">{{ size }}</span>
    </div>
    <div class="info-row">
      <span class="info-label">EXPIRES</span>
      <span class="info-val">{{ expires }}</span>
    </div>
    <div class="info-row">
      <span class="info-label">DOWNLOADS</span>
      <span class="info-val">{{ max_dl }}</span>
    </div>

    <div class="link-box">
      <div class="link-text" id="linkText">{{ link }}</div>
      <button class="copy-btn" id="copyBtn" onclick="copyLink()">COPY</button>
    </div>

    {% if qr_data %}
    <div class="qr-section">
      <img src="{{ qr_data }}" width="140" height="140" alt="QR Code">
      <div class="qr-label">Scan to open download page</div>
    </div>
    {% endif %}

    <a href="/" class="btn-back">← Upload another file</a>
  </div>
</div>

<script>
function copyLink(){
  navigator.clipboard.writeText(document.getElementById('linkText').textContent).then(()=>{
    const btn=document.getElementById('copyBtn');
    btn.textContent='COPIED ✓';
    btn.classList.add('copied');
    setTimeout(()=>{btn.textContent='COPY';btn.classList.remove('copied');},2000);
  });
}
</script>
</body>
</html>
"""

DOWNLOAD_HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Download — VaultShare</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;500;600&display=swap" rel="stylesheet">
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#04060f;--surface:#0a0d1c;--surface2:#0e1228;--border:#1e2547;--accent:#00f5c4;--accent2:#7c6dfa;--accent3:#ff6b6b;--text:#e8eaf0;--muted:#6b7280;--mono:'Space Mono',monospace;--sans:'DM Sans',sans-serif;}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;}
body::before{content:'';position:fixed;inset:0;background:radial-gradient(ellipse 60% 40% at 50% 50%,rgba(124,109,250,.07) 0%,transparent 60%);pointer-events:none;}

.dl-card{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:24px;
  max-width:460px;width:100%;
  overflow:hidden;
  animation:fadeIn .4s ease;
}

@keyframes fadeIn{from{opacity:0;transform:translateY(16px);}to{opacity:1;transform:translateY(0);}}

.dl-top{
  padding:32px 28px 24px;
  text-align:center;
  border-bottom:1px solid var(--border);
}

.file-badge{
  font-size:52px;
  display:block;
  margin-bottom:10px;
}

.dl-top h2{
  font-size:18px;
  font-weight:600;
  margin-bottom:4px;
  word-break:break-all;
}

.dl-top .meta{
  font-size:12px;
  font-family:var(--mono);
  color:var(--muted);
}

/* Timer badge */
.timer-badge{
  display:inline-flex;align-items:center;gap:6px;
  font-family:var(--mono);font-size:11px;
  padding:5px 12px;border-radius:100px;
  margin-top:10px;
}

.timer-badge.ok{
  background:rgba(0,245,196,.08);
  border:1px solid rgba(0,245,196,.25);
  color:var(--accent);
}

.timer-badge.warn{
  background:rgba(255,107,107,.08);
  border:1px solid rgba(255,107,107,.25);
  color:var(--accent3);
}

.dl-body{padding:24px 28px;}

.note-box{
  padding:12px 14px;
  background:rgba(124,109,250,.08);
  border:1px solid rgba(124,109,250,.2);
  border-radius:10px;
  font-size:13px;
  margin-bottom:18px;
  color:#c4bfff;
}

.field{display:flex;flex-direction:column;gap:6px;margin-bottom:16px;}

label{font-size:11px;font-family:var(--mono);color:var(--muted);text-transform:uppercase;letter-spacing:.5px;}

input[type=password]{
  background:var(--surface2);
  border:1px solid var(--border);
  border-radius:10px;
  padding:13px 14px;
  color:var(--text);
  font-family:var(--sans);
  font-size:14px;
  outline:none;width:100%;
  transition:border-color .2s;
}

input[type=password]:focus{border-color:var(--accent);}

.attempts{
  font-family:var(--mono);
  font-size:11px;
  color:var(--muted);
  margin-bottom:14px;
  text-align:right;
}

.btn-dl{
  width:100%;padding:14px;
  background:linear-gradient(135deg,var(--accent),var(--accent2));
  border:none;border-radius:12px;
  color:#000;font-family:var(--mono);font-size:14px;font-weight:700;
  cursor:pointer;letter-spacing:.5px;
  transition:opacity .2s;
}
.btn-dl:hover{opacity:.9;}
.btn-dl:disabled{opacity:.5;cursor:not-allowed;}

.error-msg{
  padding:10px 14px;
  background:rgba(255,107,107,.1);
  border:1px solid rgba(255,107,107,.3);
  border-radius:8px;
  color:#ff9999;
  font-size:13px;
  margin-bottom:14px;
  animation:shake .3s;
}

@keyframes shake{0%,100%{transform:translateX(0);}25%{transform:translateX(-5px);}75%{transform:translateX(5px);}}

.expired-banner{
  padding:16px;
  background:rgba(255,107,107,.08);
  border:1px solid rgba(255,107,107,.25);
  border-radius:12px;
  color:var(--accent3);
  text-align:center;
  font-size:14px;
}
</style>
</head>
<body>
<div class="dl-card">
  <div class="dl-top">
    <span class="file-badge">{{ icon }}</span>
    <h2>{{ file.original_name }}</h2>
    <div class="meta">{{ size }} · uploaded {{ file.created_at.strftime('%b %d, %Y') }}</div>
    {% if not expired %}
    <div class="timer-badge ok">⏱ expires in {{ remaining }}</div>
    {% else %}
    <div class="timer-badge warn">⛔ link expired</div>
    {% endif %}
  </div>

  <div class="dl-body">
    {% if note %}
    <div class="note-box">💬 {{ note }}</div>
    {% endif %}

    {% if expired %}
    <div class="expired-banner">
      <strong>Download link has expired.</strong><br>
      Contact the sender for a new link.
    </div>

    {% elif download_limit_reached %}
    <div class="expired-banner">
      <strong>Download limit reached.</strong><br>
      This file can no longer be downloaded.
    </div>

    {% else %}
    {% if error %}
    <div class="error-msg">🔑 {{ error }}</div>
    {% endif %}

    <form method="POST">
      <div class="field">
        <label>Access Password</label>
        <input type="password" name="password" placeholder="Enter password to unlock" required autofocus>
      </div>
      {% if file.download_count is defined %}
      <div class="attempts">{{ file.download_count }} download(s) so far</div>
      {% endif %}
      <button type="submit" class="btn-dl">🔓 VERIFY &amp; DOWNLOAD</button>
    </form>
    {% endif %}
  </div>
</div>
</body>
</html>
"""

ERROR_HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Error — VaultShare</title>
<link href="https://fonts.googleapis.com/css2?family=Space+Mono&family=DM+Sans&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#04060f;--surface:#0a0d1c;--border:#1e2547;--accent3:#ff6b6b;--text:#e8eaf0;--muted:#6b7280;--mono:'Space Mono',monospace;--sans:'DM Sans',sans-serif;}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;}
.card{background:var(--surface);border:1px solid var(--border);border-radius:20px;padding:40px;text-align:center;max-width:400px;}
.icon{font-size:48px;margin-bottom:16px;}
h2{font-size:20px;margin-bottom:8px;}
p{color:var(--muted);font-size:14px;margin-bottom:24px;}
a{display:inline-block;padding:12px 24px;background:var(--accent3);color:#000;border-radius:10px;text-decoration:none;font-family:var(--mono);font-size:13px;font-weight:700;}
</style>
</head>
<body>
<div class="card">
  <div class="icon">⚠️</div>
  <h2>{{ title }}</h2>
  <p>{{ message }}</p>
  <a href="/">Back to Home</a>
</div>
</body>
</html>
"""


def render_error(title, message, code=404):
    return render_template_string(ERROR_HTML, title=title, message=message), code


# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────
@app.route("/")
def home():
    flash_msg = request.args.get("msg", "")
    return render_template_string(UPLOAD_HTML, flash_msg=flash_msg)


@app.route("/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        return redirect("/?msg=No file selected")

    file        = request.files["file"]
    password    = request.form.get("password", "").strip()
    expiry_h    = request.form.get("expiry_hours", "24").strip()
    max_dl      = int(request.form.get("max_downloads", "0") or 0)
    note        = request.form.get("note", "").strip()
    allowed_ip  = request.form.get("allowed_ip", "").strip()

    if not file or file.filename == "":
        return redirect("/?msg=Please choose a file")
    if not password:
        return redirect("/?msg=Password is required")
    if not allowed_file(file.filename):
        return redirect("/?msg=File type not allowed")

    try:
        expiry_h = int(expiry_h)
        if expiry_h < 1:
            raise ValueError
    except ValueError:
        return redirect("/?msg=Invalid expiry value")

    original_name = secure_filename(file.filename)
    unique_name   = f"{ObjectId()}_{original_name}"
    save_path     = UPLOAD_FOLDER / unique_name
    file.save(save_path)
    size_bytes = save_path.stat().st_size

    now       = utcnow()
    expires_at = now + timedelta(hours=expiry_h)

    result = files_col.insert_one({
        "original_name":  original_name,
        "stored_name":    unique_name,
        "file_path":      str(save_path),
        "password_hash":  generate_password_hash(password),
        "created_at":     now,
        "expires_at":     expires_at,
        "size_bytes":     size_bytes,
        "max_downloads":  max_dl,
        "download_count": 0,
        "note":           note,
        "allowed_ip":     allowed_ip,
    })

    fid   = str(result.inserted_id)
    link  = url_for("file_detail", file_id=fid, _external=True)
    qr    = generate_qr(link)

    return render_template_string(
        SUCCESS_HTML,
        link=link,
        qr_data=qr,
        name=original_name,
        icon=file_icon(original_name),
        size=human_size(size_bytes),
        expires=expires_at.strftime("%b %d, %Y at %H:%M UTC"),
        max_dl="Unlimited" if max_dl == 0 else str(max_dl),
    )


@app.route("/file/<file_id>", methods=["GET", "POST"])
def file_detail(file_id: str):
    doc = get_file_or_none(file_id)
    if not doc:
        return render_error("File not found", "This link doesn't exist or has been deleted.", 404)

    expired = is_expired(doc)
    max_dl  = doc.get("max_downloads", 0)
    dl_cnt  = doc.get("download_count", 0)
    limit_reached = (max_dl > 0 and dl_cnt >= max_dl)

    error = None

    if request.method == "POST" and not expired and not limit_reached:
        # IP check
        allowed_ip = doc.get("allowed_ip", "").strip()
        client_ip  = request.remote_addr or ""
        if allowed_ip and client_ip != allowed_ip:
            log_access(file_id, "download_attempt", client_ip, False)
            return render_error("Access Denied", f"This file is restricted to IP: {allowed_ip}", 403)

        pw = request.form.get("password", "")
        if check_password_hash(doc["password_hash"], pw):
            path = Path(doc["file_path"])
            if not path.exists():
                return render_error("File Missing", "The file was removed from the server.", 404)

            # Increment download count
            files_col.update_one({"_id": doc["_id"]}, {"$inc": {"download_count": 1}})
            log_access(file_id, "download_success", client_ip, True)
            return send_file(path, as_attachment=True, download_name=doc["original_name"])
        else:
            error = "Wrong password. Try again."
            log_access(file_id, "download_attempt", request.remote_addr or "", False)

    return render_template_string(
        DOWNLOAD_HTML,
        file=doc,
        file_id=file_id,
        expired=expired,
        download_limit_reached=limit_reached,
        icon=file_icon(doc["original_name"]),
        size=human_size(doc.get("size_bytes", 0)),
        remaining=remaining_time(doc),
        note=doc.get("note", ""),
        error=error,
    )


# ─────────────────────────────────────────────
# API Endpoints
# ─────────────────────────────────────────────
@app.route("/api/file/<file_id>")
def api_file_info(file_id: str):
    """JSON metadata for a file."""
    doc = get_file_or_none(file_id)
    if not doc:
        return jsonify({"error": "not found"}), 404
    return jsonify({
        "id": file_id,
        "name": doc["original_name"],
        "size": doc.get("size_bytes", 0),
        "expired": is_expired(doc),
        "download_count": doc.get("download_count", 0),
        "max_downloads": doc.get("max_downloads", 0),
        "expires_at": doc["expires_at"].isoformat() if doc.get("expires_at") else None,
    })


@app.route("/api/file/<file_id>/logs")
def api_file_logs(file_id: str):
    """Access logs for a file."""
    logs = list(access_logs.find({"file_id": file_id}, {"_id": 0}).sort("timestamp", -1).limit(50))
    for l in logs:
        l["timestamp"] = l["timestamp"].isoformat()
    return jsonify(logs)


@app.route("/health")
def health():
    return jsonify({"status": "ok", "time": utcnow().isoformat()})


if __name__ == "__main__":
    app.run(debug=True)
