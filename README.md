# EvidenceShield AI
## Digital Evidence Forensics & Integrity Verification Platform
### Cyber Hackathon 2026 — PS-05

---

### This is the admin panel page:  https://evidenceshield-ai.onrender.com/admin/login

##  This is the User Login/Register page: https://evidenceshield-ai.onrender.com/auth/login

> **Disclaimer:** Automated forensic analysis provides technical indicators, not a definitive legal conclusion. Findings require appropriate verification by a qualified examiner.

---

## Problem Statement

**PS-05:** Develop an intelligent digital forensics platform that examines images, audio recordings, videos, CCTV footage, and associated metadata to identify potential tampering, inconsistencies, suspicious modifications, and integrity violations.

---

## Solution

EvidenceShield AI is a full-stack Flask web application providing:

- **Secure evidence upload** with file-type validation and SHA-256 hashing
- **Image forensics:** EXIF metadata extraction, Error Level Analysis (ELA), perceptual hashing, OpenCV heuristic checks
- **Audio forensics:** Signal analysis, waveform and spectrogram visualization, anomaly detection
- **Video forensics:** Frame extraction, duplicate frame detection, timestamp gap analysis
- **Integrity verification:** SHA-256 hash comparison against trusted reference hashes
- **Forensic report generation:** Downloadable PDF reports via ReportLab
- **Analysis history:** Persistent SQLite records with search and filter
- **Evidence comparison:** Side-by-side image/video comparison with similarity scoring

---

## Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11, Flask 3.0, Flask Blueprints |
| Database | SQLite + SQLAlchemy 2.0 |
| Image | Pillow, OpenCV, ImageHash |
| Audio | SciPy, NumPy, Mutagen, Matplotlib |
| Video | OpenCV, FFprobe (optional) |
| PDF | ReportLab |
| Frontend | Bootstrap 5, Chart.js, HTML5/CSS3/JS |
| Auth | Flask-Login 0.6.3, Werkzeug password hashing |
| Security | Flask-WTF CSRF, Werkzeug secure filenames, ownership enforcement |

---

## Project Structure

```
EvidenceShield-AI/
├── app.py              # WSGI entry point
├── run.py              # Development server runner
├── config.py           # Configuration classes
├── requirements.txt
├── .env.example
├── README.md
├── app/
│   ├── __init__.py     # Application factory
│   ├── extensions.py   # Flask extensions (db, csrf)
│   ├── models.py       # SQLAlchemy models
│   ├── routes/         # Blueprint route modules
│   ├── services/       # Business logic / analysis engines
│   ├── templates/      # Jinja2 HTML templates
│   └── static/         # CSS, JS assets
├── instance/           # SQLite database (auto-created)
├── storage/            # Uploaded evidence files
├── reports/            # Generated PDF reports
└── tests/              # Automated tests
```

---

## Windows Installation (PowerShell)

### Prerequisites

- Python 3.11 or newer: https://www.python.org/downloads/
- (Optional) FFmpeg for video metadata: https://ffmpeg.org/download.html

### Step 1 — Navigate to project directory

```powershell
cd EvidenceShield-AI
```

### Step 2 — Create virtual environment

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

If execution policy blocks activation:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Step 3 — Install dependencies

```powershell
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4 — Configure environment

```powershell
Copy-Item .env.example .env
```

Edit `.env` to set a strong `SECRET_KEY`.

### Step 5 — Initialize the database and apply migration

If upgrading an existing installation run the migration script **once** to add the auth tables without losing existing data:

```powershell
python migrate_db.py
```

A fresh install creates all tables automatically on first startup.

### Step 6 — Create the first administrator account

```powershell
# Option A – standalone script (prompts for name, email, password)
python create_admin.py

# Option B – Flask CLI
$env:FLASK_APP = "run.py"
flask create-admin
```

Public registration always creates a regular **user** account. Admin access can only be granted through this step.

### Step 7 — Start the application

```powershell
python run.py
```

Open your browser at: **http://127.0.0.1:5000**

---

## Running Tests

```powershell
pip install pytest
python -m pytest tests/ -v
```

---

## Generating Sample Evidence Files

```powershell
python -c "
from PIL import Image, ImageDraw
import numpy as np, wave, struct

# Sample JPEG image
img = Image.new('RGB', (400, 300), color=(30, 60, 90))
d = ImageDraw.Draw(img)
d.rectangle([50, 50, 350, 250], fill=(60, 120, 180))
d.text((120, 140), 'EvidenceShield AI Test', fill=(255, 255, 255))
img.save('test_image.jpg', 'JPEG')
print('Created test_image.jpg')

# Sample WAV audio
sample_rate = 44100
duration = 3
samples = [int(32767 * 0.5 * (i % 100 / 50.0 - 1)) for i in range(sample_rate * duration)]
with wave.open('test_audio.wav', 'w') as wf:
    wf.setnchannels(1)
    wf.setsampwidth(2)
    wf.setframerate(sample_rate)
    wf.writeframes(struct.pack('<' + 'h' * len(samples), *samples))
print('Created test_audio.wav')
"
```

---

## Supported Formats

| Type | Extensions |
|---|---|
| Images | .jpg .jpeg .png .tiff .tif .webp |
| Audio | .wav .mp3 .flac .m4a .aac .ogg |
| Video | .mp4 .avi .mov .mkv .webm |

---

## FFmpeg Setup (Optional)

FFmpeg enables video metadata extraction and codec information.

1. Download from https://ffmpeg.org/download.html
2. Extract to `C:\ffmpeg\`
3. Add `C:\ffmpeg\bin` to your PATH:

```powershell
$env:PATH += ";C:\ffmpeg\bin"
```

Without FFmpeg, OpenCV is used as a fallback for basic video metadata.

---

## Known Limitations

- ELA is unreliable on images saved multiple times or heavily compressed images
- Audio analysis requires WAV format for signal analysis without librosa
- Video frame extraction is interval-based; short anomalies between intervals may be missed
- AI-generated voice/image detection requires specialised deep learning models not included
- Hash verification requires a known trusted reference hash to be meaningful
- No network-based analysis; all analysis is performed locally

---

## Security Considerations

- **Authentication required** on every route and API endpoint
- **Per-user data isolation** — users can only access their own evidence, analyses, reports, and downloads
- **IDOR prevention** — guessing or changing a UUID never reveals another user's data (returns 404)
- **No plain-text passwords** — Werkzeug `pbkdf2:sha256` hashing
- **Role enforcement** — admin routes protected server-side; public registration always creates `role=user`
- **Admin bootstrap** — first admin created via CLI command only; no public admin registration path
- Uploaded files are stored outside the public static directory; served via auth-gated routes
- Files are never executed or interpreted
- All file paths use server-generated UUIDs
- CSRF protection on all forms (Flask-WTF)
- SQLAlchemy parameterized queries prevent SQL injection
- Security headers added to all responses (X-Frame-Options, X-Content-Type-Options, etc.)
- Maximum file size enforced (500 MB default)

---

## Future Scope

- Deep learning-based image forgery detection (CNN models)
- AI-generated voice detection (specialized classifiers)
- Copy-move and splicing detection with SIFT/SURF features
- Blockchain-based evidence chain of custody
- Multi-examiner workflow and case management
- Integration with OSINT tools for metadata cross-referencing
- REST API for integration with existing SIEM/SOAR platforms
