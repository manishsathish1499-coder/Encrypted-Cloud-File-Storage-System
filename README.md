# Encrypted Cloud File Storage System

Simple mini-project demonstrating encryption-at-rest for uploaded files.

Features
- AES-GCM for file encryption (AES-256)
- RSA (OAEP) for encrypting per-file AES keys
- Flask endpoints for upload and download

Quick start

1. Create a virtual environment and install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

2. Run the server:

```powershell
python app.py
```

3. Initialize keys (optional; server does this automatically on start):

```powershell
curl http://localhost:5000/init_keys
```

4. Upload a file:

```powershell
curl -F "file=@sample.txt" http://localhost:5000/upload
```

5. Download a file:

```powershell
curl -o out.bin http://localhost:5000/download/<file_id>
```

Project layout

- `app.py` — Flask server
- `crypto.py` — encryption helpers
- `storage/` — encrypted blobs
- `metadata/` — JSON metadata per file
- `keys/` — RSA key pair (generated automatically)

Next steps
- Add authentication/authorization
- Use persistent database for metadata
- Add access logs and audit features
