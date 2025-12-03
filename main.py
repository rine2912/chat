# main.py
from fastapi import FastAPI, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Dict, List
import sqlite3, secrets, json, base64
from datetime import datetime

DB = "secure_chat.db"

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----------------- DB Init -----------------
def init_db():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        salt TEXT,
        public_key TEXT,
        encrypted_private_key TEXT
    )""")
    cur.execute("""
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender TEXT,
        recipient TEXT,
        enc_key TEXT,
        nonce TEXT,
        ciphertext TEXT,
        timestamp TEXT
    )""")
    conn.commit()
    conn.close()

init_db()

# ----------------- Models -----------------
class RegisterModel(BaseModel):
    username: str
    salt: str
    public_key: str
    encrypted_private_key: str

class MessageModel(BaseModel):
    sender: str
    recipient: str
    enc_key: str
    nonce: str
    ciphertext: str

# ----------------- In-memory WS clients -----------------
clients: Dict[str, List[WebSocket]] = {}

# ----------------- API -----------------
@app.post("/register")
def register(user: RegisterModel):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("INSERT OR IGNORE INTO users (username, salt, public_key, encrypted_private_key) VALUES (?, ?, ?, ?)",
                (user.username, user.salt, user.public_key, user.encrypted_private_key))
    conn.commit()
    conn.close()
    return {"status": "ok"}

@app.get("/users")
def list_users():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("SELECT username FROM users")
    rows = [r[0] for r in cur.fetchall()]
    conn.close()
    return rows

@app.get("/public_key/{username}")
def get_public_key(username: str):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("SELECT public_key FROM users WHERE username = ?", (username,))
    r = cur.fetchone()
    conn.close()
    if r:
        return {"public_key": r[0]}
    return {"error": "User not found"}

@app.get("/user_record/{username}")
def get_user_record(username: str):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("SELECT username, salt, public_key, encrypted_private_key FROM users WHERE username = ?", (username,))
    r = cur.fetchone()
    conn.close()
    if r:
        return {"username": r[0], "salt": r[1], "public_key": r[2], "encrypted_private_key": r[3]}
    return {"error": "User not found"}

@app.post("/send_message")
def send_message(msg: MessageModel):
    ts = datetime.utcnow().isoformat()
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("INSERT INTO messages (sender, recipient, enc_key, nonce, ciphertext, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
                (msg.sender, msg.recipient, msg.enc_key, msg.nonce, msg.ciphertext, ts))
    conn.commit()
    conn.close()
    # broadcast to recipient WS
    if msg.recipient in clients:
        for ws in clients[msg.recipient]:
            try:
                ws.send_json({
                    "sender": msg.sender,
                    "recipient": msg.recipient,
                    "enc_key": msg.enc_key,
                    "nonce": msg.nonce,
                    "ciphertext": msg.ciphertext,
                    "timestamp": ts
                })
            except:
                pass
    return {"status": "ok"}

@app.get("/fetch_messages")
def fetch_messages(username: str):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("SELECT sender, recipient, enc_key, nonce, ciphertext, timestamp FROM messages WHERE recipient=? ORDER BY id", (username,))
    rows = [{"sender": r[0], "recipient": r[1], "enc_key": r[2], "nonce": r[3], "ciphertext": r[4], "timestamp": r[5]} for r in cur.fetchall()]
    conn.close()
    return rows

# ----------------- WebSocket -----------------
@app.websocket("/ws/{username}")
async def websocket_endpoint(websocket: WebSocket, username: str):
    await websocket.accept()
    if username not in clients:
        clients[username] = []
    clients[username].append(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            # not needed for this client
    except:
        pass
    finally:
        clients[username].remove(websocket)
