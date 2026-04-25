# blackbox_bot_server.py
# Один файл: Discord-бот + API-сервер + SQLite-база + консольные команды.
# Python 3.10+

import asyncio
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
import uvicorn

import discord
from discord.ext import commands

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "blackbox.db"
ACCOUNTS_LOG_PATH = BASE_DIR / "accounts_log.txt"
ENV_PATH = BASE_DIR / ".env"

load_dotenv(ENV_PATH)

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "").strip()
DISCORD_GUILD_ID = int(os.getenv("DISCORD_GUILD_ID", "0") or 0)
DISCORD_CHANNEL_ID = int(os.getenv("DISCORD_CHANNEL_ID", "0") or 0)
API_HOST = os.getenv("API_HOST", "0.0.0.0").strip()
API_PORT = int(os.getenv("API_PORT", "8000") or 8000)
PUBLIC_SERVER_URL = os.getenv("PUBLIC_SERVER_URL", "").strip()

app = FastAPI(title="Virtual BlackBox API")
intents = discord.Intents.default()
intents.message_content = True
bot = commands.Bot(command_prefix="_", intents=intents)

# -------------------- Database --------------------
def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def hash_password(password: str, salt: Optional[str] = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return salt, digest

def init_db() -> None:
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            salt TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS flights (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            flight_number TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS telemetry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            flight_id INTEGER NOT NULL,
            ts TEXT NOT NULL,
            data_json TEXT NOT NULL,
            FOREIGN KEY(flight_id) REFERENCES flights(id)
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            flight_id INTEGER NOT NULL,
            ts TEXT NOT NULL,
            event_type TEXT NOT NULL,
            text TEXT NOT NULL,
            data_json TEXT,
            FOREIGN KEY(flight_id) REFERENCES flights(id)
        );
        """)


def append_account_log(username: str, password: str) -> None:
    # По просьбе владельца проекта пароль пишется в текстовый лог. Храните файл приватно.
    with ACCOUNTS_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(f"{now_iso()} | login={username} | password={password}\n")


def add_user(username: str, password: str) -> str:
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        raise ValueError("Логин должен быть 3-32 символа: A-Z, a-z, 0-9, _, ., -")
    if len(password) < 3:
        raise ValueError("Пароль слишком короткий")
    salt, pw_hash = hash_password(password)
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO users(username, salt, password_hash, created_at, active) VALUES (?, ?, ?, ?, 1)",
                (username, salt, pw_hash, now_iso()),
            )
        append_account_log(username, password)
        return f"Пользователь создан: {username}"
    except sqlite3.IntegrityError:
        raise ValueError("Такой логин уже существует")


def verify_user(username: str, password: str) -> Optional[sqlite3.Row]:
    with db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=? AND active=1", (username,)).fetchone()
    if not row:
        return None
    _, check_hash = hash_password(password, row["salt"])
    if secrets.compare_digest(check_hash, row["password_hash"]):
        return row
    return None


def get_user_by_token(token: str) -> sqlite3.Row:
    if not token:
        raise HTTPException(status_code=401, detail="No token")
    with db() as conn:
        row = conn.execute(
            """SELECT users.* FROM sessions
               JOIN users ON users.id=sessions.user_id
               WHERE sessions.token=? AND users.active=1""",
            (token,),
        ).fetchone()
        if row:
            conn.execute("UPDATE sessions SET last_seen=? WHERE token=?", (now_iso(), token))
    if not row:
        raise HTTPException(status_code=401, detail="Bad token")
    return row


def public_ip_and_port() -> str:
    if PUBLIC_SERVER_URL:
        return PUBLIC_SERVER_URL
    ip = None
    try:
        ip = requests.get("https://api.ipify.org", timeout=4).text.strip()
    except Exception:
        pass
    if not ip:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
        except Exception:
            ip = "127.0.0.1"
    return f"http://{ip}:{API_PORT}"

async def send_discord(text: str) -> None:
    if not DISCORD_CHANNEL_ID:
        return
    channel = bot.get_channel(DISCORD_CHANNEL_ID)
    if channel:
        try:
            await channel.send(text[:1900])
        except Exception as e:
            print(f"[DISCORD ERROR] {e}")

# -------------------- API models --------------------
class LoginRequest(BaseModel):
    username: str
    password: str

class StartFlightRequest(BaseModel):
    flight_number: str

class TelemetryRequest(BaseModel):
    flight_id: int
    data: dict
    events: list[dict] = []

class FinishFlightRequest(BaseModel):
    flight_id: int
    summary: dict = {}

@app.on_event("startup")
def startup():
    init_db()

@app.get("/")
def root():
    return {"ok": True, "server": public_ip_and_port()}

@app.post("/login")
def login(req: LoginRequest):
    user = verify_user(req.username, req.password)
    if not user:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    token = secrets.token_urlsafe(32)
    with db() as conn:
        conn.execute("INSERT INTO sessions(token, user_id, created_at, last_seen) VALUES (?, ?, ?, ?)",
                     (token, user["id"], now_iso(), now_iso()))
    return {"token": token, "username": user["username"]}

@app.post("/flight/start")
async def start_flight(req: StartFlightRequest, authorization: str = Header(default="")):
    token = authorization.replace("Bearer ", "").strip()
    user = get_user_by_token(token)
    flight_number = req.flight_number.strip().upper()
    if not re.fullmatch(r"[A-Z0-9-]{2,16}", flight_number):
        raise HTTPException(status_code=400, detail="Неверный номер рейса")
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO flights(user_id, flight_number, started_at, status) VALUES (?, ?, ?, 'active')",
            (user["id"], flight_number, now_iso()),
        )
        flight_id = cur.lastrowid
    await send_discord(f"🟢 **Рейс начат**\nПилот: `{user['username']}`\nРейс: `{flight_number}`\nID: `{flight_id}`")
    return {"flight_id": flight_id}

@app.post("/telemetry")
async def telemetry(req: TelemetryRequest, authorization: str = Header(default="")):
    token = authorization.replace("Bearer ", "").strip()
    user = get_user_by_token(token)
    with db() as conn:
        flight = conn.execute("SELECT * FROM flights WHERE id=? AND user_id=? AND status='active'", (req.flight_id, user["id"])).fetchone()
        if not flight:
            raise HTTPException(status_code=404, detail="Активный рейс не найден")
        conn.execute("INSERT INTO telemetry(flight_id, ts, data_json) VALUES (?, ?, ?)",
                     (req.flight_id, now_iso(), json.dumps(req.data, ensure_ascii=False)))
        for ev in req.events:
            text = str(ev.get("text", ""))[:500]
            typ = str(ev.get("type", "event"))[:64]
            conn.execute("INSERT INTO events(flight_id, ts, event_type, text, data_json) VALUES (?, ?, ?, ?, ?)",
                         (req.flight_id, now_iso(), typ, text, json.dumps(ev, ensure_ascii=False)))
            asyncio.create_task(send_discord(f"📌 **Событие рейса {flight['flight_number']}**\nПилот: `{user['username']}`\n{text}"))
    return {"ok": True}

@app.post("/flight/finish")
async def finish_flight(req: FinishFlightRequest, authorization: str = Header(default="")):
    token = authorization.replace("Bearer ", "").strip()
    user = get_user_by_token(token)
    with db() as conn:
        flight = conn.execute("SELECT * FROM flights WHERE id=? AND user_id=?", (req.flight_id, user["id"])).fetchone()
        if not flight:
            raise HTTPException(status_code=404, detail="Рейс не найден")
        conn.execute("UPDATE flights SET finished_at=?, status='finished' WHERE id=?", (now_iso(), req.flight_id))
        count = conn.execute("SELECT COUNT(*) c FROM telemetry WHERE flight_id=?", (req.flight_id,)).fetchone()["c"]
        events_count = conn.execute("SELECT COUNT(*) c FROM events WHERE flight_id=?", (req.flight_id,)).fetchone()["c"]
    s = req.summary or {}
    report = (
        f"🔴 **Рейс завершён**\n"
        f"Пилот: `{user['username']}`\n"
        f"Рейс: `{flight['flight_number']}`\n"
        f"Точек телеметрии: `{count}`\n"
        f"Событий: `{events_count}`\n"
        f"Макс. высота: `{s.get('max_altitude', '-')}`\n"
        f"Макс. скорость: `{s.get('max_speed', '-')}`\n"
        f"Посадочная вертикальная: `{s.get('landing_vs', '-')}`"
    )
    await send_discord(report)
    return {"ok": True}

# -------------------- Discord commands --------------------
@bot.event
async def on_ready():
    print(f"Discord bot online: {bot.user}")
    print(f"Server URL for pilots: {public_ip_and_port()}")
    if DISCORD_GUILD_ID:
        try:
            synced = await bot.tree.sync(guild=discord.Object(id=DISCORD_GUILD_ID))
            print(f"Slash commands synced: {len(synced)}")
        except Exception as e:
            print(f"Slash sync error: {e}")

@bot.command(name="ip")
async def ip_command(ctx):
    await ctx.reply(f"IP/API сервера для клиента: `{public_ip_and_port()}`")

@bot.event
async def on_message(message):
    if message.author.bot:
        return
    if message.content.strip().lower() == "_ip":
        await message.reply(f"IP/API сервера для клиента: `{public_ip_and_port()}`")
        return
    await bot.process_commands(message)

# -------------------- Console commands --------------------
def parse_add_user_command(line: str):
    # Поддерживает:
    # /adddduser login password
    # /adddduser (login) (password)
    m = re.match(r"^/?adddduser\s+\(?([^\s()]+)\)?\s+\(?([^\s()]+)\)?\s*$", line.strip(), re.I)
    if not m:
        return None
    return m.group(1), m.group(2)

def console_loop():
    print("Console commands:")
    print("  /adddduser login password")
    print("  /adddduser (login) (password)")
    print("  /ip")
    print("  /exit")
    while True:
        try:
            line = sys.stdin.readline()
            if not line:
                time.sleep(0.2)
                continue
            line = line.strip()
            if not line:
                continue
            if line.lower() in ("/exit", "exit"):
                os._exit(0)
            if line.lower() in ("/ip", "ip", "_ip"):
                print(public_ip_and_port())
                continue
            parsed = parse_add_user_command(line)
            if parsed:
                try:
                    print(add_user(parsed[0], parsed[1]))
                except Exception as e:
                    print(f"Ошибка: {e}")
                continue
            print("Неизвестная команда. Пример: /adddduser pilot01 pass123")
        except Exception as e:
            print(f"Console error: {e}")

async def run_api():
    config = uvicorn.Config(app, host=API_HOST, port=API_PORT, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()

async def main():
    init_db()
    ACCOUNTS_LOG_PATH.touch(exist_ok=True)
    threading.Thread(target=console_loop, daemon=True).start()
    api_task = asyncio.create_task(run_api())
    if DISCORD_TOKEN:
        bot_task = asyncio.create_task(bot.start(DISCORD_TOKEN))
        await asyncio.gather(api_task, bot_task)
    else:
        print("DISCORD_TOKEN не указан. API запущен без Discord-бота.")
        await api_task

if __name__ == "__main__":
    asyncio.run(main())
