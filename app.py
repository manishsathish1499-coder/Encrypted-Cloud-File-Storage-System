import os
import json
import uuid
import sqlite3
import bcrypt
from datetime import datetime
from flask import Flask, render_template, request, redirect, session, send_file
from cryptography.fernet import Fernet

app = Flask(__name__)
app.secret_key = "supersecretkey"

# =========================
# ===== FOLDERS ===========
# =========================
STORAGE_DIR = "storage"
META_DIR = "metadata"

os.makedirs(STORAGE_DIR, exist_ok=True)
os.makedirs(META_DIR, exist_ok=True)

# =========================
# ===== ENCRYPTION ========
# =========================
if not os.path.exists("secret.key"):
    with open("secret.key", "wb") as f:
        f.write(Fernet.generate_key())

with open("secret.key", "rb") as f:
    SECRET_KEY = f.read()

cipher = Fernet(SECRET_KEY)

# =========================
# ===== DATABASE ==========
# =========================
def init_db():
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password BLOB
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            file_name TEXT,
            action TEXT,
            timestamp TEXT
        )
    """)

    conn.commit()
    conn.close()

init_db()

# =========================
# ===== ADD LOG ===========
# =========================
def add_log(username, file_name, action):
    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute(
        "INSERT INTO logs (username, file_name, action, timestamp) VALUES (?, ?, ?, ?)",
        (username, file_name, action,
         datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    )

    conn.commit()
    conn.close()

# =========================
# ===== REGISTER ==========
# =========================
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()

        hashed_password = bcrypt.hashpw(
            password.encode('utf-8'),
            bcrypt.gensalt()
        )

        conn = sqlite3.connect("database.db")
        c = conn.cursor()

        try:
            c.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hashed_password)
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return "User already exists"

        conn.close()
        return "User Created Successfully"

    return render_template('register.html')

# =========================
# ===== LOGIN =============
# =========================
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()

        conn = sqlite3.connect("database.db")
        c = conn.cursor()

        c.execute("SELECT password FROM users WHERE username=?", (username,))
        user = c.fetchone()
        conn.close()

        if user:
            stored_password = user[0]

            # 🔥 Important fix for TypeError
            if isinstance(stored_password, str):
                stored_password = stored_password.encode('utf-8')

            if bcrypt.checkpw(password.encode('utf-8'), stored_password):
                session['user'] = username
                return redirect('/')

        return "Invalid credentials"

    return render_template('login.html')

# =========================
# ===== LOGOUT ============
# =========================
@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

# =========================
# ===== HOME ==============
# =========================
@app.route('/')
def index():
    if 'user' not in session:
        return redirect('/login')

    files = []

    for filename in os.listdir(META_DIR):
        if filename.endswith(".json"):
            file_id = filename.replace(".json", "")
            with open(os.path.join(META_DIR, filename), 'r') as f:
                meta = json.load(f)

            files.append({
                "file_id": file_id,
                "original_filename": meta.get("original_filename", "Unknown")
            })

    return render_template('index.html', files=files)

# =========================
# ===== UPLOAD ============
# =========================
@app.route('/upload', methods=['POST'])
def upload():
    if 'user' not in session:
        return redirect('/login')

    if 'file' not in request.files:
        return "No file selected"

    f = request.files['file']
    data = f.read()
    file_id = str(uuid.uuid4())

    encrypted_data = cipher.encrypt(data)

    with open(os.path.join(STORAGE_DIR, f"{file_id}.bin"), 'wb') as bf:
        bf.write(encrypted_data)

    meta = {
        "original_filename": f.filename
    }

    with open(os.path.join(META_DIR, f"{file_id}.json"), 'w') as mf:
        json.dump(meta, mf)

    add_log(session['user'], f.filename, "UPLOAD")

    return redirect('/')

# =========================
# ===== DOWNLOAD ==========
# =========================
@app.route('/download/<file_id>')
def download(file_id):
    if 'user' not in session:
        return redirect('/login')

    meta_path = os.path.join(META_DIR, f"{file_id}.json")
    blob_path = os.path.join(STORAGE_DIR, f"{file_id}.bin")

    if not os.path.exists(meta_path):
        return "File not found"

    with open(meta_path, 'r') as mf:
        meta = json.load(mf)

    with open(blob_path, 'rb') as bf:
        encrypted_data = bf.read()

    decrypted_data = cipher.decrypt(encrypted_data)

    temp_path = os.path.join(STORAGE_DIR, meta["original_filename"])

    with open(temp_path, 'wb') as temp_file:
        temp_file.write(decrypted_data)

    add_log(session['user'], meta["original_filename"], "DOWNLOAD")

    return send_file(temp_path, as_attachment=True)

# =========================
# ===== DELETE ============
# =========================
@app.route('/delete/<file_id>')
def delete_file(file_id):
    if 'user' not in session:
        return redirect('/login')

    meta_path = os.path.join(META_DIR, f"{file_id}.json")
    blob_path = os.path.join(STORAGE_DIR, f"{file_id}.bin")

    if os.path.exists(meta_path):
        with open(meta_path, 'r') as mf:
            meta = json.load(mf)
            add_log(session['user'], meta["original_filename"], "DELETE")

        os.remove(meta_path)

    if os.path.exists(blob_path):
        os.remove(blob_path)

    return redirect('/')

# =========================
# ===== ADMIN LOGS ========
# =========================
@app.route('/admin/logs')
def view_logs():
    if 'user' not in session:
        return redirect('/login')

    if session['user'] != "admin":
        return "Access Denied"

    conn = sqlite3.connect("database.db")
    c = conn.cursor()

    c.execute("SELECT username, file_name, action, timestamp FROM logs ORDER BY id DESC")
    logs = c.fetchall()

    conn.close()

    return render_template("logs.html", logs=logs)

# =========================
# ===== RUN ===============
# =========================
if __name__ == '__main__':
    app.run(debug=True)