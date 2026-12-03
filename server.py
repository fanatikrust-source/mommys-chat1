# -*- coding: utf-8 -*-
"""
Momy Chat — self-hosted desktop messenger.

Pure Python standard library server (plus Pillow for image thumbnails).
HTTP + Server-Sent Events for realtime, WebRTC signalling for calls,
SQLite for storage and plain files on disk for attachments.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import mimetypes
import os
import queue
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
import traceback
import urllib.parse
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable

try:
    from PIL import Image, ImageOps
except Exception:  # pragma: no cover - Pillow is expected but not fatal
    Image = None
    ImageOps = None

APP_NAME = "Momy Chat"
VERSION = "1.0.0"

ROOT = Path(__file__).resolve().parent
WEB_DIR = ROOT / "web"
ASSETS_DIR = ROOT / "assets"
DEFAULT_DATA_DIR = ROOT / "data"
DATA_DIR = Path(os.environ.get("MOMY_DATA") or DEFAULT_DATA_DIR)
UPLOAD_DIR = DATA_DIR / "uploads"
AVATAR_DIR = DATA_DIR / "avatars"
DB_PATH = DATA_DIR / "momy.db"
LOG_PATH = DATA_DIR / "server.log"

HOST = os.environ.get("MOMY_HOST", "0.0.0.0")
PORT = int(os.environ.get("MOMY_PORT", "8777"))

SESSION_COOKIE = "momy_session"
SESSION_MAX_AGE = 60 * 60 * 24 * 30
PBKDF2_ITERATIONS = 260_000
MAX_TEXT = 20_000
MAX_ATTACHMENTS = 24

USERNAME_RE = re.compile(r"^[a-z0-9_.]{3,24}$")
ACCENT_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
STATUSES = {"online", "idle", "dnd", "invisible"}

log = logging.getLogger("momy")


# ---------------------------------------------------------------------------
# tiny helpers
# ---------------------------------------------------------------------------

def now_ms() -> int:
    return int(time.time() * 1000)


def iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def js(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def clean_text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", "")
    return text[:limit]


def clean_name(value: Any, limit: int = 120) -> str:
    text = clean_text(value, 500).replace("\\", "/")
    text = text.split("/")[-1].strip().strip(".")
    text = re.sub(r"[\x00-\x1f\x7f]", "", text)
    return (text or "file")[:limit]


def parse_int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_json(text: str | None, default: Any) -> Any:
    if not text:
        return default
    try:
        value = json.loads(text)
        return value if isinstance(value, type(default)) else default
    except Exception:
        return default


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS
    )
    return digest.hex(), salt


def verify_password(password: str, salt: str, expected: str) -> bool:
    digest, _ = hash_password(password, salt)
    return hmac.compare_digest(digest, expected)


def duration_text(seconds: int | None) -> str:
    seconds = max(0, int(seconds or 0))
    if seconds < 60:
        return f"{seconds} сек"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}:{seconds:02d}"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}:{minutes:02d}:{seconds:02d}"


def human_size(size: int) -> str:
    size = float(size or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if size < 1024 or unit == "ТБ":
            return f"{size:.0f} {unit}" if unit == "Б" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} ТБ"


# ---------------------------------------------------------------------------
# database
# ---------------------------------------------------------------------------

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    bio TEXT NOT NULL DEFAULT '',
    avatar TEXT,
    accent TEXT NOT NULL DEFAULT '#8b5cf6',
    status TEXT NOT NULL DEFAULT 'online',
    theme TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    last_seen INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS friend_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    to_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    UNIQUE(from_id, to_id)
);
CREATE INDEX IF NOT EXISTS idx_requests_to ON friend_requests(to_id);

CREATE TABLE IF NOT EXISTS friendships (
    user_a INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_b INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_a, user_b)
);

CREATE TABLE IF NOT EXISTS blocks (
    blocker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (blocker_id, blocked_id)
);

CREATE TABLE IF NOT EXISTS conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    name TEXT,
    icon TEXT,
    owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS dm_pairs (
    user_a INTEGER NOT NULL,
    user_b INTEGER NOT NULL,
    conversation_id INTEGER NOT NULL UNIQUE REFERENCES conversations(id) ON DELETE CASCADE,
    PRIMARY KEY (user_a, user_b)
);

CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    joined_at INTEGER NOT NULL,
    last_read_id INTEGER NOT NULL DEFAULT 0,
    muted INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_members_user ON conversation_members(user_id);

CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL UNIQUE,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    mime TEXT NOT NULL,
    size INTEGER NOT NULL,
    width INTEGER,
    height INTEGER,
    thumb TEXT,
    kind TEXT NOT NULL DEFAULT 'file',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    edited_at INTEGER,
    deleted INTEGER NOT NULL DEFAULT 0,
    reply_to INTEGER REFERENCES messages(id) ON DELETE SET NULL,
    kind TEXT NOT NULL DEFAULT 'text',
    call_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages(conversation_id, id);
CREATE INDEX IF NOT EXISTS idx_messages_author ON messages(author_id);

CREATE TABLE IF NOT EXISTS message_attachments (
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    attachment_id INTEGER NOT NULL REFERENCES attachments(id) ON DELETE CASCADE,
    PRIMARY KEY (message_id, attachment_id)
);
CREATE INDEX IF NOT EXISTS idx_msg_att_message ON message_attachments(message_id);

CREATE TABLE IF NOT EXISTS calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    caller_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    callee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL DEFAULT 'audio',
    state TEXT NOT NULL DEFAULT 'ringing',
    created_at INTEGER NOT NULL,
    started_at INTEGER,
    ended_at INTEGER,
    duration INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_calls_state ON calls(state);
"""


@contextmanager
def db_cm():
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    AVATAR_DIR.mkdir(parents=True, exist_ok=True)
    with db_cm() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(SCHEMA)
    log.info("database ready: %s", DB_PATH)


def q1(conn: sqlite3.Connection, sql: str, params: Iterable[Any] = ()) -> dict | None:
    row = conn.execute(sql, tuple(params)).fetchone()
    return dict(row) if row else None


def qall(conn: sqlite3.Connection, sql: str, params: Iterable[Any] = ()) -> list[dict]:
    return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]


# ---------------------------------------------------------------------------
# presence + realtime event bus
# ---------------------------------------------------------------------------

_PRESENCE_LOCK = threading.RLock()
_SUBSCRIBERS: dict[int, set[queue.Queue]] = {}
_CONNECTION_COUNTS: dict[int, int] = {}
_SHUTDOWN = threading.Event()


def is_online(user_id: int) -> bool:
    with _PRESENCE_LOCK:
        return _CONNECTION_COUNTS.get(int(user_id), 0) > 0


def online_ids() -> list[int]:
    with _PRESENCE_LOCK:
        return [uid for uid, count in _CONNECTION_COUNTS.items() if count > 0]


def subscribe(user_id: int) -> queue.Queue:
    q: queue.Queue = queue.Queue(maxsize=1200)
    with _PRESENCE_LOCK:
        _SUBSCRIBERS.setdefault(int(user_id), set()).add(q)
    return q


def unsubscribe(user_id: int, q: queue.Queue) -> None:
    with _PRESENCE_LOCK:
        group = _SUBSCRIBERS.get(int(user_id))
        if group is not None:
            group.discard(q)
            if not group:
                _SUBSCRIBERS.pop(int(user_id), None)


def mark_online(user_id: int) -> bool:
    """Returns True when this is the first live connection for the user."""
    with _PRESENCE_LOCK:
        uid = int(user_id)
        first = _CONNECTION_COUNTS.get(uid, 0) == 0
        _CONNECTION_COUNTS[uid] = _CONNECTION_COUNTS.get(uid, 0) + 1
        return first


def mark_offline(user_id: int) -> bool:
    """Returns True when the user's last live connection has gone away."""
    with _PRESENCE_LOCK:
        uid = int(user_id)
        count = _CONNECTION_COUNTS.get(uid, 0) - 1
        if count > 0:
            _CONNECTION_COUNTS[uid] = count
            return False
        _CONNECTION_COUNTS.pop(uid, None)
        return True


def publish(user_ids: Iterable[int], event: str, data: Any) -> None:
    payload = f"event: {event}\ndata: {js(data)}\n\n"
    for uid in {int(x) for x in user_ids}:
        with _PRESENCE_LOCK:
            queues = list(_SUBSCRIBERS.get(uid, ()))
        for q in queues:
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass


def publish_all(event: str, data: Any) -> None:
    with _PRESENCE_LOCK:
        uids = list(_SUBSCRIBERS.keys())
    publish(uids, event, data)


# ---------------------------------------------------------------------------
# users, friends, conversations
# ---------------------------------------------------------------------------

def public_user(row: dict, viewer_id: int | None = None) -> dict:
    uid = int(row["id"])
    online = is_online(uid)
    status = row.get("status") or "online"
    if status == "invisible" and viewer_id != uid:
        online = False
    return {
        "id": uid,
        "username": row["username"],
        "display_name": row["display_name"],
        "bio": row.get("bio") or "",
        "avatar": row.get("avatar"),
        "accent": row.get("accent") or "#8b5cf6",
        "status": status,
        "online": online,
        "last_seen": row.get("last_seen"),
    }


def self_user(row: dict) -> dict:
    user = public_user(row, int(row["id"]))
    user["online"] = True
    user["theme"] = parse_json(row.get("theme"), {})
    user["created_at"] = row.get("created_at")
    return user


def get_user_row(conn: sqlite3.Connection, user_id: int) -> dict | None:
    return q1(conn, "SELECT * FROM users WHERE id = ?", (int(user_id),))


def canonical_pair(a: int, b: int) -> tuple[int, int]:
    a, b = int(a), int(b)
    return (a, b) if a < b else (b, a)


def blocked_between(conn: sqlite3.Connection, a: int, b: int) -> bool:
    return q1(
        conn,
        "SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) "
        "OR (blocker_id=? AND blocked_id=?)",
        (int(a), int(b), int(b), int(a)),
    ) is not None


def are_friends(conn: sqlite3.Connection, a: int, b: int) -> bool:
    pair = canonical_pair(a, b)
    return q1(
        conn,
        "SELECT 1 FROM friendships WHERE user_a=? AND user_b=?",
        pair,
    ) is not None


def relationship_status(conn: sqlite3.Connection, me: int, other: int) -> str:
    if blocked_between(conn, me, other):
        return "blocked"
    if are_friends(conn, me, other):
        return "friend"
    if q1(conn, "SELECT 1 FROM friend_requests WHERE from_id=? AND to_id=?", (me, other)):
        return "outgoing"
    if q1(conn, "SELECT 1 FROM friend_requests WHERE from_id=? AND to_id=?", (other, me)):
        return "incoming"
    return "none"


def friends_data(conn: sqlite3.Connection, user_id: int) -> dict:
    uid = int(user_id)
    friend_ids = [
        row["b"] if row["a"] == uid else row["a"]
        for row in qall(
            conn,
            "SELECT user_a AS a, user_b AS b FROM friendships WHERE user_a=? OR user_b=?",
            (uid, uid),
        )
    ]
    friends = []
    for fid in friend_ids:
        row = get_user_row(conn, fid)
        if row:
            friends.append(public_user(row, uid))
    friends.sort(key=lambda u: (not u["online"], u["display_name"].lower()))

    incoming = []
    for row in qall(
        conn,
        "SELECT r.id AS request_id, r.created_at AS request_created_at, u.* "
        "FROM friend_requests r JOIN users u ON u.id = r.from_id "
        "WHERE r.to_id=? ORDER BY r.id DESC",
        (uid,),
    ):
        req_id = row.pop("request_id")
        created = row.pop("request_created_at")
        incoming.append({"id": req_id, "created_at": created, "user": public_user(row, uid)})

    outgoing = []
    for row in qall(
        conn,
        "SELECT r.id AS request_id, r.created_at AS request_created_at, u.* "
        "FROM friend_requests r JOIN users u ON u.id = r.to_id "
        "WHERE r.from_id=? ORDER BY r.id DESC",
        (uid,),
    ):
        req_id = row.pop("request_id")
        created = row.pop("request_created_at")
        outgoing.append({"id": req_id, "created_at": created, "user": public_user(row, uid)})

    blocked = [
        row["blocked_id"]
        for row in qall(conn, "SELECT blocked_id FROM blocks WHERE blocker_id=?", (uid,))
    ]
    return {
        "friends": friends,
        "incoming": incoming,
        "outgoing": outgoing,
        "blocked_ids": blocked,
    }


# ---------------------------------------------------------------------------
# sessions
# ---------------------------------------------------------------------------

def create_session(conn: sqlite3.Connection, user_id: int) -> str:
    token = secrets.token_urlsafe(40)
    created = now_ms()
    conn.execute(
        "INSERT INTO sessions(token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token, int(user_id), created, created + SESSION_MAX_AGE * 1000),
    )
    return token


def session_user(conn: sqlite3.Connection, token: str | None) -> dict | None:
    if not token:
        return None
    row = q1(
        conn,
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token = ? AND s.expires_at > ?",
        (token, now_ms()),
    )
    return row


def cleanup_sessions(conn: sqlite3.Connection) -> None:
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_ms(),))


# ---------------------------------------------------------------------------
# attachments, messages, conversations
# ---------------------------------------------------------------------------

def attachment_payload(row: dict) -> dict:
    token = row["token"]
    name = row["name"]
    quoted = urllib.parse.quote(name, safe="")
    return {
        "id": int(row["id"]),
        "name": name,
        "mime": row["mime"],
        "size": int(row["size"]),
        "width": row.get("width"),
        "height": row.get("height"),
        "kind": row.get("kind") or "file",
        "url": f"/media/{token}/{quoted}",
        "thumb_url": f"/thumbs/{token}/{quoted}" if row.get("thumb") else None,
        "created_at": row.get("created_at"),
    }


def message_payload(conn: sqlite3.Connection, message_id: int) -> dict | None:
    msg = q1(conn, "SELECT * FROM messages WHERE id = ?", (int(message_id),))
    if not msg:
        return None
    author = get_user_row(conn, msg["author_id"])
    if not author:
        return None
    attachments: list[dict] = []
    if not msg["deleted"]:
        rows = qall(
            conn,
            "SELECT a.* FROM attachments a "
            "JOIN message_attachments ma ON ma.attachment_id = a.id "
            "WHERE ma.message_id = ? ORDER BY a.id",
            (msg["id"],),
        )
        attachments = [attachment_payload(r) for r in rows]

    reply = None
    if msg.get("reply_to"):
        reply_row = q1(
            conn,
            "SELECT m.id, m.body, m.deleted, m.kind, u.display_name, u.username "
            "FROM messages m JOIN users u ON u.id = m.author_id WHERE m.id = ?",
            (msg["reply_to"],),
        )
        if reply_row:
            reply = {
                "id": int(reply_row["id"]),
                "body": "" if reply_row["deleted"] else reply_row["body"],
                "deleted": bool(reply_row["deleted"]),
                "kind": reply_row["kind"],
                "author": reply_row["display_name"],
                "username": reply_row["username"],
            }

    body = "" if msg["deleted"] else msg["body"]
    return {
        "id": int(msg["id"]),
        "conversation_id": int(msg["conversation_id"]),
        "author": public_user(author, author["id"]),
        "body": body,
        "created_at": int(msg["created_at"]),
        "edited_at": msg.get("edited_at"),
        "deleted": bool(msg["deleted"]),
        "reply_to": reply,
        "kind": msg.get("kind") or "text",
        "call_id": msg.get("call_id"),
        "attachments": attachments,
    }


def conversation_member_ids(conn: sqlite3.Connection, conversation_id: int) -> list[int]:
    return [
        int(r["user_id"])
        for r in qall(
            conn,
            "SELECT user_id FROM conversation_members WHERE conversation_id = ?",
            (int(conversation_id),),
        )
    ]


def conversation_members(conn: sqlite3.Connection, conversation_id: int) -> list[dict]:
    result = []
    for row in qall(
        conn,
        "SELECT u.*, cm.last_read_id, cm.joined_at, cm.muted FROM conversation_members cm "
        "JOIN users u ON u.id = cm.user_id WHERE cm.conversation_id = ? "
        "ORDER BY cm.joined_at, u.id",
        (int(conversation_id),),
    ):
        last_read = row.pop("last_read_id")
        joined = row.pop("joined_at")
        muted = row.pop("muted")
        user = public_user(row, row["id"])
        user["last_read_id"] = last_read
        user["joined_at"] = joined
        user["muted"] = bool(muted)
        result.append(user)
    return result


def require_member(conn: sqlite3.Connection, conversation_id: int, user_id: int) -> dict | None:
    return q1(
        conn,
        "SELECT * FROM conversation_members WHERE conversation_id = ? AND user_id = ?",
        (int(conversation_id), int(user_id)),
    )


def conversation_summary(conn: sqlite3.Connection, conversation_id: int, viewer_id: int) -> dict | None:
    conv = q1(conn, "SELECT * FROM conversations WHERE id = ?", (int(conversation_id),))
    if not conv:
        return None
    membership = require_member(conn, conversation_id, viewer_id)
    if not membership:
        return None
    members = conversation_members(conn, conversation_id)
    peer = None
    if conv["type"] == "dm":
        peer = next((m for m in members if m["id"] != int(viewer_id)), None)
        name = peer["display_name"] if peer else "Личный чат"
        avatar = peer["avatar"] if peer else None
        online = peer["online"] if peer else False
    else:
        name = conv.get("name") or "Без названия"
        avatar = conv.get("icon")
        online = any(m["online"] for m in members if m["id"] != int(viewer_id))

    last = q1(
        conn,
        "SELECT m.*, u.display_name AS author_name FROM messages m "
        "JOIN users u ON u.id = m.author_id WHERE m.conversation_id = ? "
        "ORDER BY m.id DESC LIMIT 1",
        (int(conversation_id),),
    )
    last_payload = None
    if last:
        att_kind = None
        if not last["deleted"]:
            att_row = q1(
                conn,
                "SELECT a.kind FROM message_attachments ma "
                "JOIN attachments a ON a.id = ma.attachment_id "
                "WHERE ma.message_id = ? LIMIT 1",
                (last["id"],),
            )
            att_kind = att_row["kind"] if att_row else None
        body = "" if last["deleted"] else last["body"]
        if last["deleted"]:
            preview = "Сообщение удалено"
        elif body:
            preview = body.replace("\n", " ")[:90]
        elif att_kind == "image":
            preview = "Фотография"
        elif att_kind == "video":
            preview = "Видео"
        elif att_kind == "audio":
            preview = "Аудио"
        elif att_kind:
            preview = "Файл"
        elif last["kind"] == "call":
            preview = "Звонок"
        else:
            preview = ""
        last_payload = {
            "id": int(last["id"]),
            "body": body,
            "created_at": int(last["created_at"]),
            "author_id": int(last["author_id"]),
            "author_name": last["author_name"],
            "kind": last["kind"],
            "deleted": bool(last["deleted"]),
            "preview": preview,
        }

    unread = conn.execute(
        "SELECT COUNT(*) FROM messages WHERE conversation_id = ? AND id > ? "
        "AND author_id <> ? AND deleted = 0",
        (int(conversation_id), int(membership["last_read_id"]), int(viewer_id)),
    ).fetchone()[0]

    return {
        "id": int(conv["id"]),
        "type": conv["type"],
        "name": name,
        "avatar": avatar,
        "online": bool(online),
        "owner_id": conv.get("owner_id"),
        "created_at": int(conv["created_at"]),
        "peer": peer,
        "members": members,
        "member_count": len(members),
        "last_message": last_payload,
        "unread": int(unread),
        "last_read_id": int(membership["last_read_id"]),
        "muted": bool(membership["muted"]),
        "sort_time": int((last_payload or {}).get("created_at") or conv["created_at"]),
    }


def list_conversations(conn: sqlite3.Connection, viewer_id: int) -> list[dict]:
    rows = qall(
        conn,
        "SELECT c.id FROM conversations c JOIN conversation_members cm "
        "ON cm.conversation_id = c.id WHERE cm.user_id = ?",
        (int(viewer_id),),
    )
    items = []
    for row in rows:
        summary = conversation_summary(conn, int(row["id"]), viewer_id)
        if summary:
            items.append(summary)
    items.sort(key=lambda c: c["sort_time"], reverse=True)
    return items


def insert_message(
    conn: sqlite3.Connection,
    conversation_id: int,
    author_id: int,
    body: str = "",
    attachment_ids: Iterable[int] | None = None,
    kind: str = "text",
    reply_to: int | None = None,
    call_id: int | None = None,
) -> int:
    created = now_ms()
    cur = conn.execute(
        "INSERT INTO messages(conversation_id, author_id, body, created_at, reply_to, kind, call_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (int(conversation_id), int(author_id), body, created, reply_to, kind, call_id),
    )
    message_id = int(cur.lastrowid)
    for attachment_id in attachment_ids or []:
        conn.execute(
            "INSERT OR IGNORE INTO message_attachments(message_id, attachment_id) VALUES (?, ?)",
            (message_id, int(attachment_id)),
        )
    conn.execute(
        "UPDATE conversation_members SET last_read_id = ? "
        "WHERE conversation_id = ? AND user_id = ?",
        (message_id, int(conversation_id), int(author_id)),
    )
    return message_id


def broadcast_message(conn: sqlite3.Connection, message_id: int) -> dict | None:
    payload = message_payload(conn, message_id)
    if not payload:
        return None
    ids = conversation_member_ids(conn, payload["conversation_id"])
    publish(ids, "message_new", {"message": payload, "conversation_id": payload["conversation_id"]})
    return payload


def broadcast_system_message(
    conn: sqlite3.Connection, conversation_id: int, author_id: int, body: str
) -> int:
    message_id = insert_message(conn, conversation_id, author_id, body=body, kind="system")
    broadcast_message(conn, message_id)
    return message_id


def broadcast_conversation_new(
    conn: sqlite3.Connection, conversation_id: int, user_ids: Iterable[int]
) -> None:
    for uid in {int(u) for u in user_ids}:
        summary = conversation_summary(conn, conversation_id, uid)
        if summary:
            publish([uid], "conversation_new", {"conversation": summary})


def broadcast_conversation_updated(
    conn: sqlite3.Connection, conversation_id: int, user_ids: Iterable[int] | None = None
) -> None:
    ids = list(user_ids) if user_ids is not None else conversation_member_ids(conn, conversation_id)
    publish(ids, "conversation_updated", {"conversation_id": int(conversation_id)})


def call_payload(conn: sqlite3.Connection, call_id: int, viewer_id: int | None = None) -> dict | None:
    call = q1(conn, "SELECT * FROM calls WHERE id = ?", (int(call_id),))
    if not call:
        return None
    caller = get_user_row(conn, call["caller_id"])
    callee = get_user_row(conn, call["callee_id"])
    if not caller or not callee:
        return None
    data = {
        "id": int(call["id"]),
        "conversation_id": int(call["conversation_id"]),
        "caller": public_user(caller, viewer_id),
        "callee": public_user(callee, viewer_id),
        "kind": call["kind"],
        "state": call["state"],
        "created_at": int(call["created_at"]),
        "started_at": call.get("started_at"),
        "ended_at": call.get("ended_at"),
        "duration": int(call.get("duration") or 0),
    }
    if viewer_id is not None:
        data["peer"] = (
            data["callee"] if int(viewer_id) == int(call["caller_id"]) else data["caller"]
        )
        data["outgoing"] = int(viewer_id) == int(call["caller_id"])
    return data


def call_message_body(state: str, duration: int) -> str:
    if state == "ended":
        return f"Звонок · {duration_text(duration)}"
    if state == "declined":
        return "Звонок отклонён"
    if state == "missed":
        return "Пропущенный звонок"
    if state == "cancelled":
        return "Звонок отменён"
    return "Звонок"


def finish_call_message(conn: sqlite3.Connection, call: dict, state: str) -> int | None:
    if q1(conn, "SELECT 1 FROM messages WHERE call_id = ?", (int(call["id"]),)):
        return None
    body = call_message_body(state, int(call.get("duration") or 0))
    message_id = insert_message(
        conn,
        int(call["conversation_id"]),
        int(call["caller_id"]),
        body=body,
        kind="call",
        call_id=int(call["id"]),
    )
    broadcast_message(conn, message_id)
    return message_id


# ---------------------------------------------------------------------------
# rate limiting + config
# ---------------------------------------------------------------------------

_RATE_LOCK = threading.RLock()
_RATE_BUCKETS: dict[str, list[float]] = {}


def rate_limit(key: str, limit: int, window: float) -> bool:
    """True if allowed, False when the bucket is exhausted."""
    now = time.time()
    with _RATE_LOCK:
        bucket = [t for t in _RATE_BUCKETS.get(key, []) if now - t < window]
        if len(bucket) >= limit:
            _RATE_BUCKETS[key] = bucket
            return False
        bucket.append(now)
        _RATE_BUCKETS[key] = bucket
        return True


def lan_urls() -> list[str]:
    urls = [f"http://127.0.0.1:{PORT}"]
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.35)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        if ip and not ip.startswith("127."):
            urls.append(f"http://{ip}:{PORT}")
    except Exception:
        pass
    return urls


def build_config() -> dict:
    ice_servers = [
        {"urls": ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302"]}
    ]
    turn_url = os.environ.get("MOMY_TURN_URL")
    if turn_url:
        turn = {"urls": [u.strip() for u in turn_url.split(",") if u.strip()]}
        if os.environ.get("MOMY_TURN_USER"):
            turn["username"] = os.environ["MOMY_TURN_USER"]
        if os.environ.get("MOMY_TURN_PASS"):
            turn["credential"] = os.environ["MOMY_TURN_PASS"]
        ice_servers.append(turn)
    return {
        "app": APP_NAME,
        "version": VERSION,
        "iceServers": ice_servers,
        "urls": lan_urls(),
        "max_text": MAX_TEXT,
    }


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------

class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class MomyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"MomyChat/{VERSION}"
    sys_version = ""

    # -- plumbing ---------------------------------------------------------

    def log_message(self, fmt: str, *args: Any) -> None:
        if "/api/events" in (args[0] if args else ""):
            return
        log.debug("%s - %s", self.client_address[0], fmt % args)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Allow", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        self.path_only = urllib.parse.unquote(parsed.path)
        self.query = urllib.parse.parse_qs(parsed.query)
        self.user = None
        self._headers_sent = False
        self._extra_headers: list[tuple[str, str]] = []
        self._sse = False

        try:
            if method in ("POST", "PATCH", "PUT", "DELETE") and not self._origin_ok():
                raise ApiError(403, "Запрос с чужого источника отклонён")
            if self.path_only.startswith("/api/"):
                with db_cm() as conn:
                    cookie = SimpleCookie(self.headers.get("Cookie", ""))
                    token = cookie[SESSION_COOKIE].value if SESSION_COOKIE in cookie else None
                    self.user = session_user(conn, token)
                self._handle_api(method, self.path_only)
            elif method == "GET":
                self._handle_get(self.path_only)
            else:
                raise ApiError(405, "Метод не поддерживается")
        except ApiError as exc:
            if not self._headers_sent:
                self.send_json({"error": exc.message}, exc.status)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            log.exception("Unhandled error for %s %s", method, self.path_only)
            if not self._headers_sent:
                self.send_json({"error": "Внутренняя ошибка сервера"}, 500)

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("Host", "")
        return origin in (f"http://{host}", f"https://{host}")

    def _handle_api(self, method: str, path: str) -> None:
        for route_method, pattern, name, need_auth in API_ROUTES:
            if route_method != method:
                continue
            match = pattern.fullmatch(path)
            if not match:
                continue
            if need_auth and not self.user:
                raise ApiError(401, "Требуется вход")
            handler = getattr(self, name)
            handler(**match.groupdict())
            return
        raise ApiError(404, "Не найдено")

    # -- request/response helpers -----------------------------------------

    def json_body(self, max_bytes: int = 2_000_000) -> dict:
        length = parse_int(self.headers.get("Content-Length"), 0) or 0
        if length <= 0:
            return {}
        if length > max_bytes:
            raise ApiError(413, "Слишком большой запрос")
        raw = self.rfile.read(length)
        try:
            value = json.loads(raw.decode("utf-8"))
        except Exception:
            raise ApiError(400, "Некорректный JSON")
        if not isinstance(value, dict):
            raise ApiError(400, "Ожидался JSON-объект")
        return value

    def send_json(self, data: Any, status: int = 200) -> None:
        body = js(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in self._extra_headers:
            self.send_header(key, value)
        self.end_headers()
        self._headers_sent = True
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()

    def set_session_cookie(self, token: str | None) -> None:
        if token:
            cookie = (
                f"{SESSION_COOKIE}={token}; Path=/; Max-Age={SESSION_MAX_AGE}; "
                "HttpOnly; SameSite=Lax"
            )
        else:
            cookie = f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
        self._extra_headers.append(("Set-Cookie", cookie))

    def client_ip(self) -> str:
        return str(self.client_address[0])

    # -- auth -------------------------------------------------------------

    def api_register(self) -> None:
        if not rate_limit(f"register:{self.client_ip()}", 12, 600):
            raise ApiError(429, "Слишком много попыток. Подождите немного.")
        payload = self.json_body()
        username = str(payload.get("username", "")).strip().lower()
        display_name = clean_text(payload.get("display_name") or username, 40).strip()
        password = str(payload.get("password", ""))
        if not USERNAME_RE.fullmatch(username):
            raise ApiError(400, "Логин: 3–24 символа, только a-z, 0-9, точка и подчёркивание")
        if not (1 <= len(display_name) <= 40):
            raise ApiError(400, "Имя должно быть от 1 до 40 символов")
        if len(password) < 6:
            raise ApiError(400, "Пароль должен быть не короче 6 символов")
        password_hash, salt = hash_password(password)
        with db_cm() as conn:
            if q1(conn, "SELECT 1 FROM users WHERE username = ?", (username,)):
                raise ApiError(409, "Этот логин уже занят")
            cur = conn.execute(
                "INSERT INTO users(username, display_name, password_hash, salt, created_at, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (username, display_name, password_hash, salt, now_ms(), now_ms()),
            )
            user_id = int(cur.lastrowid)
            token = create_session(conn, user_id)
            row = get_user_row(conn, user_id)
        self.set_session_cookie(token)
        self.send_json({"user": self_user(row)}, 201)

    def api_login(self) -> None:
        if not rate_limit(f"login:{self.client_ip()}", 30, 600):
            raise ApiError(429, "Слишком много попыток. Подождите немного.")
        payload = self.json_body()
        username = str(payload.get("username", "")).strip().lower()
        password = str(payload.get("password", ""))
        with db_cm() as conn:
            row = q1(conn, "SELECT * FROM users WHERE username = ?", (username,))
            if not row or not verify_password(password, row["salt"], row["password_hash"]):
                raise ApiError(401, "Неверный логин или пароль")
            token = create_session(conn, int(row["id"]))
            conn.execute("UPDATE users SET last_seen = ? WHERE id = ?", (now_ms(), row["id"]))
            row = get_user_row(conn, int(row["id"]))
        self.set_session_cookie(token)
        self.send_json({"user": self_user(row)})

    def api_logout(self) -> None:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        token = cookie[SESSION_COOKIE].value if SESSION_COOKIE in cookie else None
        if token:
            with db_cm() as conn:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        self.set_session_cookie(None)
        self.send_json({"ok": True})

    def api_me(self) -> None:
        with db_cm() as conn:
            row = get_user_row(conn, int(self.user["id"]))
        if not row:
            raise ApiError(401, "Требуется вход")
        self.send_json({"user": self_user(row)})

    def api_bootstrap(self) -> None:
        uid = int(self.user["id"])
        with db_cm() as conn:
            row = get_user_row(conn, uid)
            data = friends_data(conn, uid)
            conversations = list_conversations(conn, uid)
        self.send_json(
            {
                "me": self_user(row),
                "friends": data["friends"],
                "incoming": data["incoming"],
                "outgoing": data["outgoing"],
                "blocked_ids": data["blocked_ids"],
                "conversations": conversations,
                "config": build_config(),
                "online_ids": online_ids(),
            }
        )

    # -- profile ----------------------------------------------------------

    def api_update_me(self) -> None:
        uid = int(self.user["id"])
        payload = self.json_body()
        fields: list[str] = []
        params: list[Any] = []
        status_changed = False
        if "display_name" in payload:
            name = clean_text(payload.get("display_name"), 40).strip()
            if not name:
                raise ApiError(400, "Имя не может быть пустым")
            fields.append("display_name = ?")
            params.append(name)
        if "bio" in payload:
            fields.append("bio = ?")
            params.append(clean_text(payload.get("bio"), 280).strip())
        if "accent" in payload:
            accent = str(payload.get("accent", "")).strip()
            if not ACCENT_RE.fullmatch(accent):
                raise ApiError(400, "Некорректный цвет")
            fields.append("accent = ?")
            params.append(accent.lower())
        if "status" in payload:
            status = str(payload.get("status", "")).strip()
            if status not in STATUSES:
                raise ApiError(400, "Некорректный статус")
            fields.append("status = ?")
            params.append(status)
            status_changed = True
        if "theme" in payload:
            theme = payload.get("theme")
            if not isinstance(theme, dict):
                raise ApiError(400, "Некорректная тема")
            theme_text = js(theme)[:4000]
            fields.append("theme = ?")
            params.append(theme_text)
        if not fields:
            raise ApiError(400, "Нет изменений")
        with db_cm() as conn:
            params.append(uid)
            conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", tuple(params))
            row = get_user_row(conn, uid)
        user = public_user(row, uid)
        publish_all("profile_updated", {"user": user})
        if status_changed:
            publish_all("presence", {"user": user})
        self.send_json({"user": self_user(row)})

    def api_change_password(self) -> None:
        payload = self.json_body()
        current = str(payload.get("current_password", ""))
        new = str(payload.get("new_password", ""))
        if len(new) < 6:
            raise ApiError(400, "Новый пароль должен быть не короче 6 символов")
        uid = int(self.user["id"])
        with db_cm() as conn:
            row = get_user_row(conn, uid)
            if not verify_password(current, row["salt"], row["password_hash"]):
                raise ApiError(403, "Текущий пароль неверен")
            digest, salt = hash_password(new)
            conn.execute(
                "UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
                (digest, salt, uid),
            )
        self.send_json({"ok": True})

    def api_upload_avatar(self) -> None:
        uid = int(self.user["id"])
        length = parse_int(self.headers.get("Content-Length"), 0) or 0
        if length <= 0:
            raise ApiError(400, "Пустой файл")
        if length > 25 * 1024 * 1024:
            raise ApiError(413, "Аватар не должен превышать 25 МБ")
        raw = self.rfile.read(length)
        if Image is None:
            raise ApiError(500, "Pillow не установлен")
        try:
            from io import BytesIO

            source = Image.open(BytesIO(raw))
            source.verify()
            source = Image.open(BytesIO(raw))
        except Exception:
            raise ApiError(400, "Не удалось прочитать изображение")
        token = secrets.token_hex(16)
        has_alpha = source.mode in ("RGBA", "LA") or (
            source.mode == "P" and "transparency" in source.info
        )
        square = ImageOps.fit(source.convert("RGBA" if has_alpha else "RGB"), (512, 512))
        suffix = ".png" if has_alpha else ".jpg"
        filename = token + suffix
        path = AVATAR_DIR / filename
        if has_alpha:
            square.save(path, "PNG", optimize=True)
        else:
            square.save(path, "JPEG", quality=90, optimize=True)
        with db_cm() as conn:
            old = q1(conn, "SELECT avatar FROM users WHERE id = ?", (uid,))
            conn.execute("UPDATE users SET avatar = ? WHERE id = ?", (f"/avatars/{filename}", uid))
            row = get_user_row(conn, uid)
        if old and (old.get("avatar") or "").startswith("/avatars/"):
            old_path = AVATAR_DIR / Path(old["avatar"]).name
            try:
                if old_path.exists():
                    old_path.unlink()
            except OSError:
                pass
        user = public_user(row, uid)
        publish_all("profile_updated", {"user": user})
        self.send_json({"user": self_user(row)})

    # -- users + friends --------------------------------------------------

    def api_search_users(self) -> None:
        query = (self.query.get("q", [""])[0] or "").strip()
        if len(query) < 2:
            self.send_json({"users": []})
            return
        uid = int(self.user["id"])
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        with db_cm() as conn:
            excluded = {
                int(r["blocked_id"])
                for r in qall(
                    conn,
                    "SELECT blocked_id FROM blocks WHERE blocker_id=? "
                    "UNION SELECT blocker_id FROM blocks WHERE blocked_id=?",
                    (uid, uid),
                )
            }
            rows = qall(
                conn,
                "SELECT * FROM users WHERE id <> ? AND (username LIKE ? ESCAPE '\\' "
                "OR display_name LIKE ? ESCAPE '\\') ORDER BY display_name COLLATE NOCASE LIMIT 40",
                (uid, like, like),
            )
            users = []
            for row in rows:
                if int(row["id"]) in excluded:
                    continue
                item = public_user(row, uid)
                item["relationship"] = relationship_status(conn, uid, int(row["id"]))
                users.append(item)
                if len(users) >= 20:
                    break
        self.send_json({"users": users})

    def api_user_profile(self, user_id: str) -> None:
        uid = int(self.user["id"])
        target_id = parse_int(user_id)
        if not target_id:
            raise ApiError(404, "Пользователь не найден")
        with db_cm() as conn:
            row = get_user_row(conn, target_id)
            if not row:
                raise ApiError(404, "Пользователь не найден")
            if target_id != uid and blocked_between(conn, uid, target_id):
                raise ApiError(403, "Профиль недоступен")
            relation = relationship_status(conn, uid, target_id)
        self.send_json(
            {
                "user": self_user(row) if target_id == uid else public_user(row, uid),
                "relationship": relation,
            }
        )

    def api_friends(self) -> None:
        with db_cm() as conn:
            data = friends_data(conn, int(self.user["id"]))
        self.send_json(data)

    def api_friend_request(self) -> None:
        uid = int(self.user["id"])
        payload = self.json_body()
        target_id = parse_int(payload.get("user_id"))
        username = str(payload.get("username", "")).strip().lower()
        if not rate_limit(f"friend:{uid}", 40, 600):
            raise ApiError(429, "Слишком много заявок. Подождите.")
        with db_cm() as conn:
            if target_id:
                target = get_user_row(conn, target_id)
            elif username:
                target = q1(conn, "SELECT * FROM users WHERE username = ?", (username,))
            else:
                target = None
            if not target:
                raise ApiError(404, "Пользователь не найден")
            target_id = int(target["id"])
            if target_id == uid:
                raise ApiError(400, "Нельзя добавить себя в друзья")
            if blocked_between(conn, uid, target_id):
                raise ApiError(403, "Пользователь недоступен")
            if are_friends(conn, uid, target_id):
                raise ApiError(409, "Вы уже друзья")
            existing = q1(
                conn,
                "SELECT * FROM friend_requests WHERE from_id=? AND to_id=?",
                (uid, target_id),
            )
            if existing:
                raise ApiError(409, "Заявка уже отправлена")
            incoming = q1(
                conn,
                "SELECT * FROM friend_requests WHERE from_id=? AND to_id=?",
                (target_id, uid),
            )
            if incoming:
                conn.execute("DELETE FROM friend_requests WHERE id = ?", (incoming["id"],))
                pair = canonical_pair(uid, target_id)
                conn.execute(
                    "INSERT OR IGNORE INTO friendships(user_a, user_b, created_at) VALUES (?, ?, ?)",
                    (pair[0], pair[1], now_ms()),
                )
                me_row = get_user_row(conn, uid)
                publish(
                    [target_id],
                    "friend_added",
                    {"friend": public_user(me_row, target_id), "accepted": True},
                )
                publish(
                    [uid],
                    "friend_added",
                    {"friend": public_user(target, uid), "accepted": True},
                )
                self.send_json(
                    {"status": "friends", "user": public_user(target, uid)}, 200
                )
                return
            created = now_ms()
            cur = conn.execute(
                "INSERT INTO friend_requests(from_id, to_id, created_at) VALUES (?, ?, ?)",
                (uid, target_id, created),
            )
            request_id = int(cur.lastrowid)
            me_row = get_user_row(conn, uid)
        publish(
            [target_id],
            "friend_request",
            {
                "request": {
                    "id": request_id,
                    "created_at": created,
                    "user": public_user(me_row, target_id),
                }
            },
        )
        self.send_json({"status": "pending", "request_id": request_id}, 201)

    def api_friend_accept(self) -> None:
        uid = int(self.user["id"])
        payload = self.json_body()
        request_id = parse_int(payload.get("request_id"))
        if not request_id:
            raise ApiError(400, "Некорректная заявка")
        with db_cm() as conn:
            req = q1(
                conn,
                "SELECT * FROM friend_requests WHERE id=? AND to_id=?",
                (request_id, uid),
            )
            if not req:
                raise ApiError(404, "Заявка не найдена")
            if blocked_between(conn, uid, int(req["from_id"])):
                raise ApiError(403, "Пользователь недоступен")
            conn.execute("DELETE FROM friend_requests WHERE id=?", (request_id,))
            pair = canonical_pair(uid, int(req["from_id"]))
            conn.execute(
                "INSERT OR IGNORE INTO friendships(user_a, user_b, created_at) VALUES (?, ?, ?)",
                (pair[0], pair[1], now_ms()),
            )
            other = get_user_row(conn, int(req["from_id"]))
            me_row = get_user_row(conn, uid)
        publish(
            [int(req["from_id"])],
            "friend_added",
            {"friend": public_user(me_row, int(req["from_id"])), "accepted": True},
        )
        publish([uid], "friend_added", {"friend": public_user(other, uid), "accepted": True})
        publish([uid], "friend_request_removed", {"request_id": request_id})
        self.send_json({"ok": True, "friend": public_user(other, uid)})

    def api_friend_decline(self) -> None:
        uid = int(self.user["id"])
        payload = self.json_body()
        request_id = parse_int(payload.get("request_id"))
        if not request_id:
            raise ApiError(400, "Некорректная заявка")
        with db_cm() as conn:
            req = q1(
                conn,
                "SELECT * FROM friend_requests WHERE id=? AND to_id=?",
                (request_id, uid),
            )
            if not req:
                raise ApiError(404, "Заявка не найдена")
            conn.execute("DELETE FROM friend_requests WHERE id=?", (request_id,))
            other_id = int(req["from_id"])
        publish([uid, other_id], "friend_request_removed", {"request_id": request_id})
        self.send_json({"ok": True})

    def api_friend_remove(self, user_id: str) -> None:
        uid = int(self.user["id"])
        other_id = parse_int(user_id)
        if not other_id:
            raise ApiError(400, "Некорректный пользователь")
        pair = canonical_pair(uid, other_id)
        with db_cm() as conn:
            conn.execute(
                "DELETE FROM friendships WHERE user_a=? AND user_b=?", (pair[0], pair[1])
            )
        publish([uid, other_id], "friend_removed", {"user_id": other_id if other_id != uid else uid})
        self.send_json({"ok": True})

    def api_block(self, user_id: str) -> None:
        uid = int(self.user["id"])
        other_id = parse_int(user_id)
        if not other_id or other_id == uid:
            raise ApiError(400, "Некорректный пользователь")
        pair = canonical_pair(uid, other_id)
        with db_cm() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO blocks(blocker_id, blocked_id, created_at) VALUES (?, ?, ?)",
                (uid, other_id, now_ms()),
            )
            conn.execute(
                "DELETE FROM friendships WHERE user_a=? AND user_b=?", (pair[0], pair[1])
            )
            conn.execute(
                "DELETE FROM friend_requests WHERE (from_id=? AND to_id=?) "
                "OR (from_id=? AND to_id=?)",
                (uid, other_id, other_id, uid),
            )
        publish([uid, other_id], "friend_removed", {"user_id": other_id})
        publish([other_id], "blocked", {"user_id": uid})
        self.send_json({"ok": True})

    def api_unblock(self, user_id: str) -> None:
        uid = int(self.user["id"])
        other_id = parse_int(user_id)
        if not other_id:
            raise ApiError(400, "Некорректный пользователь")
        with db_cm() as conn:
            conn.execute(
                "DELETE FROM blocks WHERE blocker_id=? AND blocked_id=?", (uid, other_id)
            )
        self.send_json({"ok": True})


    # -- conversations ----------------------------------------------------

    def api_conversations(self) -> None:
        with db_cm() as conn:
            items = list_conversations(conn, int(self.user["id"]))
        self.send_json({"conversations": items})

    def api_dm_create(self) -> None:
        uid = int(self.user["id"])
        payload = self.json_body()
        target_id = parse_int(payload.get("user_id"))
        if not target_id or target_id == uid:
            raise ApiError(400, "Некорректный пользователь")
        with db_cm() as conn:
            target = get_user_row(conn, target_id)
            if not target:
                raise ApiError(404, "Пользователь не найден")
            if blocked_between(conn, uid, target_id):
                raise ApiError(403, "Пользователь недоступен")
            if not are_friends(conn, uid, target_id):
                raise ApiError(403, "Сначала добавьте пользователя в друзья")
            pair = canonical_pair(uid, target_id)
            existing = q1(
                conn,
                "SELECT conversation_id FROM dm_pairs WHERE user_a=? AND user_b=?",
                pair,
            )
            if existing:
                summary = conversation_summary(conn, int(existing["conversation_id"]), uid)
                self.send_json({"conversation": summary, "created": False})
                return
            created = now_ms()
            cur = conn.execute(
                "INSERT INTO conversations(type, created_at, owner_id) VALUES ('dm', ?, ?)",
                (created, uid),
            )
            cid = int(cur.lastrowid)
            conn.execute(
                "INSERT INTO dm_pairs(user_a, user_b, conversation_id) VALUES (?, ?, ?)",
                (pair[0], pair[1], cid),
            )
            conn.execute(
                "INSERT INTO conversation_members(conversation_id, user_id, joined_at) VALUES (?, ?, ?)",
                (cid, uid, created),
            )
            conn.execute(
                "INSERT INTO conversation_members(conversation_id, user_id, joined_at) VALUES (?, ?, ?)",
                (cid, target_id, created),
            )
            summary = conversation_summary(conn, cid, uid)
            broadcast_conversation_new(conn, cid, [uid, target_id])
        self.send_json({"conversation": summary, "created": True}, 201)

    def api_group_create(self) -> None:
        uid = int(self.user["id"])
        payload = self.json_body()
        name = clean_text(payload.get("name"), 60).strip()
        if not name:
            raise ApiError(400, "Введите название группы")
        raw_ids = payload.get("member_ids") or []
        if not isinstance(raw_ids, list):
            raise ApiError(400, "Некорректный список участников")
        member_ids: list[int] = []
        for value in raw_ids:
            value_id = parse_int(value)
            if value_id and value_id != uid and value_id not in member_ids:
                member_ids.append(value_id)
        if not member_ids:
            raise ApiError(400, "Добавьте хотя бы одного участника")
        if len(member_ids) > 50:
            raise ApiError(400, "Слишком много участников")
        with db_cm() as conn:
            for mid in member_ids:
                if not get_user_row(conn, mid):
                    raise ApiError(404, "Участник не найден")
                if not are_friends(conn, uid, mid):
                    raise ApiError(403, "Добавлять можно только друзей")
            created = now_ms()
            cur = conn.execute(
                "INSERT INTO conversations(type, name, owner_id, created_at) VALUES ('group', ?, ?, ?)",
                (name, uid, created),
            )
            cid = int(cur.lastrowid)
            for mid in [uid, *member_ids]:
                conn.execute(
                    "INSERT INTO conversation_members(conversation_id, user_id, joined_at) "
                    "VALUES (?, ?, ?)",
                    (cid, mid, created),
                )
            me_row = get_user_row(conn, uid)
            summary = conversation_summary(conn, cid, uid)
            broadcast_conversation_new(conn, cid, [uid, *member_ids])
            broadcast_system_message(
                conn,
                cid,
                uid,
                f"{me_row['display_name']} создал(а) группу «{name}»",
            )
        self.send_json({"conversation": summary}, 201)

    def api_conversation_get(self, conversation_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        if not cid:
            raise ApiError(404, "Чат не найден")
        with db_cm() as conn:
            if not require_member(conn, cid, uid):
                raise ApiError(403, "Нет доступа")
            summary = conversation_summary(conn, cid, uid)
            reads = {
                int(m["id"]): int(m["last_read_id"])
                for m in conversation_members(conn, cid)
            }
        self.send_json({"conversation": summary, "reads": reads})

    def api_conversation_update(self, conversation_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        payload = self.json_body()
        name = clean_text(payload.get("name"), 60).strip()
        if not name:
            raise ApiError(400, "Введите название")
        with db_cm() as conn:
            conv = q1(conn, "SELECT * FROM conversations WHERE id=?", (cid,))
            if not conv:
                raise ApiError(404, "Чат не найден")
            if conv["type"] != "group":
                raise ApiError(400, "Это личный чат")
            if int(conv.get("owner_id") or 0) != uid:
                raise ApiError(403, "Только владелец может переименовать группу")
            conn.execute("UPDATE conversations SET name=? WHERE id=?", (name, cid))
            me_row = get_user_row(conn, uid)
            summary = conversation_summary(conn, cid, uid)
            member_ids = conversation_member_ids(conn, cid)
            broadcast_conversation_updated(conn, cid, member_ids)
            broadcast_system_message(
                conn,
                cid,
                uid,
                f"{me_row['display_name']} переименовал(а) группу в «{name}»",
            )
        self.send_json({"conversation": summary})

    def api_conversation_delete(self, conversation_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        with db_cm() as conn:
            conv = q1(conn, "SELECT * FROM conversations WHERE id=?", (cid,))
            if not conv:
                raise ApiError(404, "Чат не найден")
            if conv["type"] != "group":
                raise ApiError(400, "Личный чат нельзя удалить")
            if int(conv.get("owner_id") or 0) != uid:
                raise ApiError(403, "Только владелец может удалить группу")
            members = conversation_member_ids(conn, cid)
            conn.execute("DELETE FROM conversations WHERE id=?", (cid,))
        publish(members, "conversation_removed", {"conversation_id": cid})
        self.send_json({"ok": True})

    def api_members_add(self, conversation_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        payload = self.json_body()
        raw_ids = payload.get("user_ids") or []
        if not isinstance(raw_ids, list) or not raw_ids:
            raise ApiError(400, "Выберите участников")
        with db_cm() as conn:
            conv = q1(conn, "SELECT * FROM conversations WHERE id=?", (cid,))
            if not conv:
                raise ApiError(404, "Чат не найден")
            if conv["type"] != "group":
                raise ApiError(400, "Это личный чат")
            if int(conv.get("owner_id") or 0) != uid:
                raise ApiError(403, "Только владелец может добавлять участников")
            existing = set(conversation_member_ids(conn, cid))
            added: list[int] = []
            for value in raw_ids:
                mid = parse_int(value)
                if not mid or mid in existing or mid in added:
                    continue
                if not get_user_row(conn, mid):
                    continue
                if not are_friends(conn, uid, mid):
                    raise ApiError(403, "Добавлять можно только друзей")
                added.append(mid)
            if not added:
                raise ApiError(400, "Некого добавлять")
            if len(existing) + len(added) > 60:
                raise ApiError(400, "Слишком много участников")
            created = now_ms()
            for mid in added:
                conn.execute(
                    "INSERT INTO conversation_members(conversation_id, user_id, joined_at) "
                    "VALUES (?, ?, ?)",
                    (cid, mid, created),
                )
            me_row = get_user_row(conn, uid)
            names = ", ".join(
                get_user_row(conn, mid)["display_name"] for mid in added
            )
            summary = conversation_summary(conn, cid, uid)
            broadcast_conversation_new(conn, cid, added)
            broadcast_conversation_updated(conn, cid)
            broadcast_system_message(
                conn,
                cid,
                uid,
                f"{me_row['display_name']} добавил(а): {names}",
            )
        self.send_json({"conversation": summary, "added": added})

    def api_member_remove(self, conversation_id: str, user_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        target_id = parse_int(user_id)
        if not cid or not target_id:
            raise ApiError(404, "Не найдено")
        with db_cm() as conn:
            conv = q1(conn, "SELECT * FROM conversations WHERE id=?", (cid,))
            if not conv:
                raise ApiError(404, "Чат не найден")
            if conv["type"] != "group":
                raise ApiError(400, "Это личный чат")
            if not require_member(conn, cid, target_id):
                raise ApiError(404, "Участник не найден")
            is_owner = int(conv.get("owner_id") or 0) == uid
            if target_id != uid and not is_owner:
                raise ApiError(403, "Только владелец может исключать участников")
            members = conversation_member_ids(conn, cid)
            me_row = get_user_row(conn, uid)
            target_row = get_user_row(conn, target_id)
            conn.execute(
                "DELETE FROM conversation_members WHERE conversation_id=? AND user_id=?",
                (cid, target_id),
            )
            remaining = [m for m in members if m != target_id]
            if not remaining:
                conn.execute("DELETE FROM conversations WHERE id=?", (cid,))
                publish([target_id], "conversation_removed", {"conversation_id": cid})
                self.send_json({"ok": True, "deleted": True})
                return
            if is_owner and target_id == uid:
                new_owner = remaining[0]
                conn.execute(
                    "UPDATE conversations SET owner_id=? WHERE id=?", (new_owner, cid)
                )
            if target_id == uid:
                text = f"{target_row['display_name']} покинул(а) группу"
            else:
                text = f"{me_row['display_name']} исключил(а) {target_row['display_name']}"
            summary = conversation_summary(conn, cid, uid if uid in remaining else remaining[0])
            broadcast_conversation_updated(conn, cid, remaining)
            broadcast_system_message(conn, cid, uid if uid in remaining else remaining[0], text)
        publish([target_id], "conversation_removed", {"conversation_id": cid})
        self.send_json({"ok": True, "conversation": summary})

    # -- messages ---------------------------------------------------------

    def api_messages_get(self, conversation_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        if not cid:
            raise ApiError(404, "Чат не найден")
        limit = min(100, max(1, parse_int(self.query.get("limit", ["60"])[0], 60) or 60))
        before = parse_int(self.query.get("before", [""])[0])
        with db_cm() as conn:
            if not require_member(conn, cid, uid):
                raise ApiError(403, "Нет доступа")
            if before:
                rows = qall(
                    conn,
                    "SELECT id FROM messages WHERE conversation_id=? AND id < ? "
                    "ORDER BY id DESC LIMIT ?",
                    (cid, before, limit + 1),
                )
            else:
                rows = qall(
                    conn,
                    "SELECT id FROM messages WHERE conversation_id=? "
                    "ORDER BY id DESC LIMIT ?",
                    (cid, limit + 1),
                )
            has_more = len(rows) > limit
            rows = rows[:limit]
            ids = [int(r["id"]) for r in reversed(rows)]
            messages = [message_payload(conn, mid) for mid in ids]
            summary = conversation_summary(conn, cid, uid)
            reads = {int(m["id"]): int(m["last_read_id"]) for m in conversation_members(conn, cid)}
        self.send_json(
            {
                "messages": [m for m in messages if m],
                "has_more": has_more,
                "conversation": summary,
                "reads": reads,
            }
        )

    def api_message_send(self, conversation_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        if not cid:
            raise ApiError(404, "Чат не найден")
        payload = self.json_body()
        body = clean_text(payload.get("body"), MAX_TEXT).replace("\r\n", "\n").strip("\n")
        if body and not body.strip():
            body = ""
        raw_attachments = payload.get("attachment_ids") or []
        if not isinstance(raw_attachments, list):
            raise ApiError(400, "Некорректные вложения")
        attachment_ids: list[int] = []
        for value in raw_attachments:
            aid = parse_int(value)
            if aid and aid not in attachment_ids:
                attachment_ids.append(aid)
        if len(attachment_ids) > MAX_ATTACHMENTS:
            raise ApiError(400, "Слишком много вложений в одном сообщении")
        reply_to = parse_int(payload.get("reply_to"))
        with db_cm() as conn:
            if not require_member(conn, cid, uid):
                raise ApiError(403, "Нет доступа")
            conv = q1(conn, "SELECT * FROM conversations WHERE id=?", (cid,))
            if conv and conv["type"] == "dm":
                members = conversation_member_ids(conn, cid)
                other = next((m for m in members if m != uid), None)
                if other and blocked_between(conn, uid, other):
                    raise ApiError(403, "Переписка ограничена")
            if not body and not attachment_ids:
                raise ApiError(400, "Сообщение пустое")
            if attachment_ids:
                marks = ",".join("?" for _ in attachment_ids)
                rows = qall(
                    conn,
                    f"SELECT * FROM attachments WHERE id IN ({marks})",
                    attachment_ids,
                )
                found = {int(r["id"]): r for r in rows}
                for aid in attachment_ids:
                    row = found.get(aid)
                    if not row or int(row["owner_id"]) != uid:
                        raise ApiError(403, "Вложение недоступно")
                    if q1(
                        conn,
                        "SELECT 1 FROM message_attachments WHERE attachment_id=?",
                        (aid,),
                    ):
                        raise ApiError(409, "Вложение уже отправлено")
            if reply_to:
                reply = q1(
                    conn,
                    "SELECT id FROM messages WHERE id=? AND conversation_id=?",
                    (reply_to, cid),
                )
                if not reply:
                    reply_to = None
            message_id = insert_message(
                conn,
                cid,
                uid,
                body=body,
                attachment_ids=attachment_ids,
                reply_to=reply_to,
            )
            result = message_payload(conn, message_id)
            broadcast_message(conn, message_id)
        self.send_json({"message": result}, 201)

    def api_message_edit(self, message_id: str) -> None:
        uid = int(self.user["id"])
        mid = parse_int(message_id)
        payload = self.json_body()
        body = clean_text(payload.get("body"), MAX_TEXT).replace("\r\n", "\n").strip("\n")
        if not body.strip():
            raise ApiError(400, "Сообщение не может быть пустым")
        with db_cm() as conn:
            msg = q1(conn, "SELECT * FROM messages WHERE id=?", (mid,))
            if not msg:
                raise ApiError(404, "Сообщение не найдено")
            if int(msg["author_id"]) != uid:
                raise ApiError(403, "Можно редактировать только свои сообщения")
            if msg["deleted"]:
                raise ApiError(400, "Сообщение удалено")
            if msg["kind"] not in ("text",):
                raise ApiError(400, "Это сообщение нельзя редактировать")
            if not require_member(conn, int(msg["conversation_id"]), uid):
                raise ApiError(403, "Нет доступа")
            conn.execute(
                "UPDATE messages SET body=?, edited_at=? WHERE id=?",
                (body, now_ms(), mid),
            )
            result = message_payload(conn, mid)
            ids = conversation_member_ids(conn, int(msg["conversation_id"]))
        publish(ids, "message_updated", {"message": result})
        self.send_json({"message": result})

    def api_message_delete(self, message_id: str) -> None:
        uid = int(self.user["id"])
        mid = parse_int(message_id)
        with db_cm() as conn:
            msg = q1(conn, "SELECT * FROM messages WHERE id=?", (mid,))
            if not msg:
                raise ApiError(404, "Сообщение не найдено")
            cid = int(msg["conversation_id"])
            if not require_member(conn, cid, uid):
                raise ApiError(403, "Нет доступа")
            conv = q1(conn, "SELECT * FROM conversations WHERE id=?", (cid,))
            is_owner = bool(conv and conv["type"] == "group" and int(conv.get("owner_id") or 0) == uid)
            if int(msg["author_id"]) != uid and not is_owner:
                raise ApiError(403, "Недостаточно прав")
            attachments = qall(
                conn,
                "SELECT a.* FROM attachments a JOIN message_attachments ma "
                "ON ma.attachment_id=a.id WHERE ma.message_id=?",
                (mid,),
            )
            conn.execute("DELETE FROM message_attachments WHERE message_id=?", (mid,))
            for row in attachments:
                conn.execute("DELETE FROM attachments WHERE id=?", (row["id"],))
            conn.execute(
                "UPDATE messages SET deleted=1, body='', edited_at=? WHERE id=?",
                (now_ms(), mid),
            )
            result = message_payload(conn, mid)
            ids = conversation_member_ids(conn, cid)
        for row in attachments:
            for path in (
                UPLOAD_DIR / row["token"],
                UPLOAD_DIR / (row["token"] + ".thumb.webp"),
            ):
                try:
                    if path.exists():
                        path.unlink()
                except OSError:
                    pass
        publish(ids, "message_deleted", {"message": result})
        self.send_json({"message": result})

    def api_read(self, conversation_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        payload = self.json_body()
        message_id = parse_int(payload.get("message_id"), 0) or 0
        if not cid:
            raise ApiError(404, "Чат не найден")
        with db_cm() as conn:
            if not require_member(conn, cid, uid):
                raise ApiError(403, "Нет доступа")
            conn.execute(
                "UPDATE conversation_members SET last_read_id = MAX(last_read_id, ?) "
                "WHERE conversation_id=? AND user_id=?",
                (int(message_id), cid, uid),
            )
            ids = conversation_member_ids(conn, cid)
        publish(
            ids,
            "read",
            {"conversation_id": cid, "user_id": uid, "message_id": int(message_id)},
        )
        self.send_json({"ok": True})

    def api_typing(self, conversation_id: str) -> None:
        uid = int(self.user["id"])
        cid = parse_int(conversation_id)
        if not cid:
            raise ApiError(404, "Чат не найден")
        with db_cm() as conn:
            if not require_member(conn, cid, uid):
                raise ApiError(403, "Нет доступа")
            ids = [m for m in conversation_member_ids(conn, cid) if m != uid]
            row = get_user_row(conn, uid)
        publish(
            ids,
            "typing",
            {
                "conversation_id": cid,
                "user": {
                    "id": uid,
                    "display_name": row["display_name"],
                    "avatar": row.get("avatar"),
                },
            },
        )
        self.send_json({"ok": True})

    # -- uploads ----------------------------------------------------------

    def api_upload(self) -> None:
        uid = int(self.user["id"])
        name = clean_name(self.query.get("name", ["file"])[0])
        mime = (self.query.get("mime", ["application/octet-stream"])[0] or "").split(";")[0]
        mime = mime.strip().lower() or "application/octet-stream"
        length = parse_int(self.headers.get("Content-Length"))
        if not length or length <= 0:
            raise ApiError(411, "Не удалось определить размер файла")
        token = secrets.token_hex(16)
        final_path = UPLOAD_DIR / token
        temp_path = UPLOAD_DIR / (token + ".part")
        remaining = length
        try:
            with temp_path.open("wb") as out:
                while remaining > 0:
                    chunk = self.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ApiError(400, "Файл загружен не полностью")
                    out.write(chunk)
                    remaining -= len(chunk)
            if remaining:
                raise ApiError(400, "Файл загружен не полностью")
            temp_path.replace(final_path)
        except Exception:
            for path in (temp_path, final_path):
                try:
                    if path.exists():
                        path.unlink()
                except OSError:
                    pass
            raise

        width = height = None
        thumb = None
        kind = "file"
        if mime.startswith("image/") and Image is not None:
            try:
                source = Image.open(final_path)
                source.verify()
                source = Image.open(final_path)
                width, height = source.size
                mime = Image.MIME.get(source.format or "", mime)
                kind = "image"
                thumb_source = Image.open(final_path)
                thumb_source.thumbnail((720, 720), Image.LANCZOS)
                if thumb_source.mode in ("RGBA", "LA") or (
                    thumb_source.mode == "P" and "transparency" in thumb_source.info
                ):
                    thumb_source = thumb_source.convert("RGBA")
                else:
                    thumb_source = thumb_source.convert("RGB")
                thumb_source.save(
                    UPLOAD_DIR / (token + ".thumb.webp"),
                    "WEBP",
                    quality=82,
                    method=6,
                )
                thumb = token
            except Exception:
                kind = "file"
                mime = "application/octet-stream"
                thumb = None
        elif mime.startswith("video/"):
            kind = "video"
        elif mime.startswith("audio/"):
            kind = "audio"
        elif mime == "application/pdf":
            kind = "pdf"

        try:
            with db_cm() as conn:
                cur = conn.execute(
                    "INSERT INTO attachments(token, owner_id, name, mime, size, width, height, "
                    "thumb, kind, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (token, uid, name, mime, length, width, height, thumb, kind, now_ms()),
                )
                row = q1(conn, "SELECT * FROM attachments WHERE id=?", (cur.lastrowid,))
        except Exception:
            try:
                final_path.unlink()
                if thumb:
                    (UPLOAD_DIR / (token + ".thumb.webp")).unlink()
            except OSError:
                pass
            raise
        self.send_json({"attachment": attachment_payload(row)}, 201)


    # -- calls ------------------------------------------------------------

    def api_call_start(self) -> None:
        uid = int(self.user["id"])
        payload = self.json_body()
        cid = parse_int(payload.get("conversation_id"))
        kind = str(payload.get("kind", "audio"))
        if not cid:
            raise ApiError(400, "Не выбран чат")
        if kind not in ("audio", "video"):
            raise ApiError(400, "Некорректный тип звонка")
        with db_cm() as conn:
            conv = q1(conn, "SELECT * FROM conversations WHERE id=?", (cid,))
            if not conv or conv["type"] != "dm":
                raise ApiError(400, "Звонки доступны в личных чатах")
            if not require_member(conn, cid, uid):
                raise ApiError(403, "Нет доступа")
            members = conversation_member_ids(conn, cid)
            callee_id = next((m for m in members if m != uid), None)
            if not callee_id:
                raise ApiError(409, "В чате нет собеседника")
            if blocked_between(conn, uid, callee_id):
                raise ApiError(403, "Пользователь недоступен")
            if not is_online(callee_id):
                raise ApiError(409, "Пользователь не в сети")
            cleanup_calls(conn)
            busy = q1(
                conn,
                "SELECT 1 FROM calls WHERE state IN ('ringing','active') AND "
                "(caller_id IN (?,?) OR callee_id IN (?,?))",
                (uid, callee_id, uid, callee_id),
            )
            if busy:
                raise ApiError(409, "У одного из участников уже идёт звонок")
            cur = conn.execute(
                "INSERT INTO calls(conversation_id, caller_id, callee_id, kind, state, created_at) "
                "VALUES (?, ?, ?, ?, 'ringing', ?)",
                (cid, uid, callee_id, kind, now_ms()),
            )
            call_id = int(cur.lastrowid)
            incoming = call_payload(conn, call_id, callee_id)
            own = call_payload(conn, call_id, uid)
            conversation = conversation_summary(conn, cid, callee_id)
        publish(
            [callee_id],
            "call_incoming",
            {"call": incoming, "conversation": conversation},
        )
        publish([uid], "call_ringing", {"call": own})
        self.send_json({"call": own}, 201)

    def api_call_accept(self, call_id: str) -> None:
        uid = int(self.user["id"])
        call_id_int = parse_int(call_id)
        with db_cm() as conn:
            call = q1(conn, "SELECT * FROM calls WHERE id=?", (call_id_int,))
            if not call:
                raise ApiError(404, "Звонок не найден")
            if int(call["callee_id"]) != uid:
                raise ApiError(403, "Нет доступа")
            if call["state"] != "ringing":
                raise ApiError(409, "Звонок уже завершён")
            started = now_ms()
            conn.execute(
                "UPDATE calls SET state='active', started_at=? WHERE id=?", (started, call_id_int)
            )
            publish_call_state(conn, call_id_int, "accepted")
            data = call_payload(conn, call_id_int, uid)
        self.send_json({"call": data})

    def api_call_decline(self, call_id: str) -> None:
        uid = int(self.user["id"])
        call_id_int = parse_int(call_id)
        with db_cm() as conn:
            call = q1(conn, "SELECT * FROM calls WHERE id=?", (call_id_int,))
            if not call:
                raise ApiError(404, "Звонок не найден")
            if int(call["callee_id"]) != uid:
                raise ApiError(403, "Нет доступа")
            if call["state"] != "ringing":
                raise ApiError(409, "Звонок уже завершён")
            conn.execute(
                "UPDATE calls SET state='declined', ended_at=? WHERE id=?",
                (now_ms(), call_id_int),
            )
            publish_call_state(conn, call_id_int, "declined")
            finish_call_message(conn, call, "declined")
        self.send_json({"ok": True})

    def api_call_end(self, call_id: str) -> None:
        uid = int(self.user["id"])
        call_id_int = parse_int(call_id)
        with db_cm() as conn:
            call = q1(conn, "SELECT * FROM calls WHERE id=?", (call_id_int,))
            if not call:
                raise ApiError(404, "Звонок не найден")
            if uid not in (int(call["caller_id"]), int(call["callee_id"])):
                raise ApiError(403, "Нет доступа")
            if call["state"] not in ("ringing", "active"):
                self.send_json({"ok": True, "already": True})
                return
            ended = now_ms()
            if call["state"] == "active":
                started = int(call.get("started_at") or ended)
                duration = max(0, int((ended - started) / 1000))
                state = "ended"
            else:
                duration = 0
                state = "cancelled" if uid == int(call["caller_id"]) else "declined"
            conn.execute(
                "UPDATE calls SET state=?, ended_at=?, duration=? WHERE id=?",
                (state, ended, duration, call_id_int),
            )
            publish_call_state(conn, call_id_int, state)
            finish_call_message(conn, call, state)
        self.send_json({"ok": True})

    def api_call_signal(self, call_id: str) -> None:
        uid = int(self.user["id"])
        call_id_int = parse_int(call_id)
        payload = self.json_body(max_bytes=200_000)
        with db_cm() as conn:
            call = q1(conn, "SELECT * FROM calls WHERE id=?", (call_id_int,))
            if not call:
                raise ApiError(404, "Звонок не найден")
            if uid not in (int(call["caller_id"]), int(call["callee_id"])):
                raise ApiError(403, "Нет доступа")
            if call["state"] not in ("ringing", "active"):
                raise ApiError(409, "Звонок завершён")
            other = (
                int(call["callee_id"])
                if uid == int(call["caller_id"])
                else int(call["caller_id"])
            )
        publish(
            [other],
            "call_signal",
            {"call_id": call_id_int, "from": uid, "data": payload.get("data")},
        )
        self.send_json({"ok": True})

    # -- realtime stream ---------------------------------------------------

    def api_events(self) -> None:
        uid = int(self.user["id"])
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self._headers_sent = True
        self._sse = True
        self.close_connection = True
        q = subscribe(uid)
        first = mark_online(uid)
        try:
            self.wfile.write(b"retry: 2500\n\n")
            hello = {
                "user_id": uid,
                "online_ids": online_ids(),
                "time": now_ms(),
                "app": APP_NAME,
                "version": VERSION,
            }
            self.wfile.write(f"event: hello\ndata: {js(hello)}\n\n".encode("utf-8"))
            self.wfile.flush()
            if first:
                publish_presence(uid)
            while not _SHUTDOWN.is_set():
                try:
                    item = q.get(timeout=15)
                except queue.Empty:
                    item = ": heartbeat\n\n"
                try:
                    self.wfile.write(item.encode("utf-8"))
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    break
        finally:
            unsubscribe(uid, q)
            if mark_offline(uid):
                with db_cm() as conn:
                    conn.execute("UPDATE users SET last_seen=? WHERE id=?", (now_ms(), uid))
                publish_presence(uid)

    # -- maintenance -------------------------------------------------------

    def api_shutdown(self) -> None:
        if self.client_ip() not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            raise ApiError(403, "Остановить сервер можно только на этом компьютере")
        self.send_json({"ok": True})
        server = self.server

        def stopper() -> None:
            time.sleep(0.4)
            _SHUTDOWN.set()
            try:
                server.shutdown()
            except Exception:
                pass

        threading.Thread(target=stopper, daemon=True).start()


    # -- public config -----------------------------------------------------

    def api_config(self) -> None:
        self.send_json(build_config())

    def api_health(self) -> None:
        self.send_json({"ok": True, "app": APP_NAME, "version": VERSION, "time": now_ms()})

    # -- static files / media ---------------------------------------------

    def _handle_get(self, path: str) -> None:
        if path == "/app-icon.ico" or path == "/favicon.ico":
            self._send_file(ASSETS_DIR / "icon.ico", "image/x-icon", None, "public, max-age=86400")
            return
        if path == "/app-icon.png":
            self._send_file(ASSETS_DIR / "icon.png", "image/png", None, "public, max-age=86400")
            return
        media = re.fullmatch(r"/media/([a-f0-9]{32})/(.+)", path)
        if media:
            self._serve_attachment(media.group(1))
            return
        thumb = re.fullmatch(r"/thumbs/([a-f0-9]{32})/(.+)", path)
        if thumb:
            self._serve_thumb(thumb.group(1))
            return
        avatar = re.fullmatch(r"/avatars/([A-Za-z0-9_.-]+)", path)
        if avatar:
            self._serve_avatar(avatar.group(1))
            return
        if path.startswith("/api/"):
            raise ApiError(404, "Не найдено")
        self._serve_static(path)

    def _serve_static(self, path: str) -> None:
        rel = path.lstrip("/")
        if not rel:
            rel = "index.html"
        if rel.endswith("/"):
            rel += "index.html"
        root = WEB_DIR.resolve()
        candidate = (WEB_DIR / rel).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            raise ApiError(404, "Файл не найден")
        suffix = candidate.suffix.lower()
        mime = MIME_TYPES.get(suffix) or mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if suffix in (".html", ".htm"):
            cache = "no-cache"
        elif suffix in (".js", ".css", ".webmanifest"):
            cache = "no-cache"
        else:
            cache = "public, max-age=604800"
        body = candidate.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if suffix in (".html", ".htm"):
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob: data:; "
                "connect-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
                "font-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'self'; "
                "form-action 'self'; frame-ancestors 'none'",
            )
            self.send_header(
                "Permissions-Policy",
                "camera=(self), microphone=(self), display-capture=(self), geolocation=()",
            )
            self.send_header("X-Frame-Options", "DENY")
        for key, value in self._extra_headers:
            self.send_header(key, value)
        self.end_headers()
        self._headers_sent = True
        if self.command != "HEAD":
            self.wfile.write(body)
            self.wfile.flush()

    def _serve_attachment(self, token: str) -> None:
        with db_cm() as conn:
            row = q1(conn, "SELECT * FROM attachments WHERE token=?", (token,))
        if not row:
            raise ApiError(404, "Файл не найден")
        path = UPLOAD_DIR / token
        if not path.is_file():
            raise ApiError(404, "Файл не найден")
        kind = row.get("kind") or "file"
        mime = row.get("mime") or "application/octet-stream"
        if kind == "image" and not mime.startswith("image/"):
            mime = "application/octet-stream"
        if kind in ("video", "audio") and not mime.startswith(kind + "/"):
            mime = "application/octet-stream"
        if kind == "pdf":
            mime = "application/pdf"
        if kind == "file" or mime.startswith("text/"):
            mime = "application/octet-stream"
        download = bool(self.query.get("download", [""])[0])
        inline = kind in ("image", "video", "audio") and not download
        disposition = ("inline" if inline else "attachment", row["name"])
        self._send_file(path, mime, disposition, "public, max-age=31536000, immutable")

    def _serve_thumb(self, token: str) -> None:
        path = UPLOAD_DIR / (token + ".thumb.webp")
        if not path.is_file():
            raise ApiError(404, "Превью не найдено")
        self._send_file(path, "image/webp", None, "public, max-age=31536000, immutable")

    def _serve_avatar(self, filename: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", filename):
            raise ApiError(404, "Файл не найден")
        path = AVATAR_DIR / filename
        if not path.is_file():
            raise ApiError(404, "Файл не найден")
        suffix = path.suffix.lower()
        mime = {
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".webp": "image/webp",
        }.get(suffix, "application/octet-stream")
        self._send_file(path, mime, None, "public, max-age=604800")

    def _send_file(
        self,
        path: Path,
        mime: str,
        disposition: tuple[str, str] | None,
        cache: str,
    ) -> None:
        if not path.is_file():
            raise ApiError(404, "Файл не найден")
        size = path.stat().st_size
        start = 0
        end = size - 1
        status = 200
        range_header = (self.headers.get("Range") or "").strip()
        if range_header:
            match = re.fullmatch(r"bytes=(\d*)-(\d*)", range_header)
            if match and (match.group(1) or match.group(2)):
                if match.group(1):
                    start = int(match.group(1))
                    end = int(match.group(2)) if match.group(2) else size - 1
                else:
                    suffix = int(match.group(2))
                    start = max(0, size - suffix)
                    end = size - 1
                if start >= size or start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    self._headers_sent = True
                    return
                status = 206

        length = end - start + 1
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        if disposition:
            mode, name = disposition
            safe = clean_name(name)
            ascii_name = safe.encode("ascii", "ignore").decode("ascii") or "file"
            ascii_name = ascii_name.replace('"', "")
            quoted = urllib.parse.quote(safe, safe="")
            self.send_header(
                "Content-Disposition",
                f'{mode}; filename="{ascii_name}"; filename*=UTF-8\'\'{quoted}',
            )
        for key, value in self._extra_headers:
            self.send_header(key, value)
        self.end_headers()
        self._headers_sent = True
        if self.command == "HEAD":
            return
        with path.open("rb") as handle:
            handle.seek(start)
            remaining = length
            while remaining > 0:
                chunk = handle.read(min(256 * 1024, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)
        self.wfile.flush()


MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
    ".map": "application/json",
}


API_ROUTES = [
    ("GET", re.compile(r"/api/health"), "api_health", False),
    ("GET", re.compile(r"/api/config"), "api_config", False),
    ("POST", re.compile(r"/api/register"), "api_register", False),
    ("POST", re.compile(r"/api/login"), "api_login", False),
    ("POST", re.compile(r"/api/logout"), "api_logout", False),
    ("GET", re.compile(r"/api/me"), "api_me", True),
    ("PATCH", re.compile(r"/api/me"), "api_update_me", True),
    ("POST", re.compile(r"/api/me/password"), "api_change_password", True),
    ("POST", re.compile(r"/api/me/avatar"), "api_upload_avatar", True),
    ("GET", re.compile(r"/api/bootstrap"), "api_bootstrap", True),
    ("GET", re.compile(r"/api/users/search"), "api_search_users", True),
    ("GET", re.compile(r"/api/users/(?P<user_id>\d+)"), "api_user_profile", True),
    ("GET", re.compile(r"/api/friends"), "api_friends", True),
    ("POST", re.compile(r"/api/friends/request"), "api_friend_request", True),
    ("POST", re.compile(r"/api/friends/accept"), "api_friend_accept", True),
    ("POST", re.compile(r"/api/friends/decline"), "api_friend_decline", True),
    ("DELETE", re.compile(r"/api/friends/(?P<user_id>\d+)"), "api_friend_remove", True),
    ("POST", re.compile(r"/api/users/(?P<user_id>\d+)/block"), "api_block", True),
    ("DELETE", re.compile(r"/api/users/(?P<user_id>\d+)/block"), "api_unblock", True),
    ("GET", re.compile(r"/api/conversations"), "api_conversations", True),
    ("POST", re.compile(r"/api/conversations/dm"), "api_dm_create", True),
    ("POST", re.compile(r"/api/conversations/group"), "api_group_create", True),
    ("GET", re.compile(r"/api/conversations/(?P<conversation_id>\d+)"), "api_conversation_get", True),
    ("PATCH", re.compile(r"/api/conversations/(?P<conversation_id>\d+)"), "api_conversation_update", True),
    ("DELETE", re.compile(r"/api/conversations/(?P<conversation_id>\d+)"), "api_conversation_delete", True),
    ("POST", re.compile(r"/api/conversations/(?P<conversation_id>\d+)/members"), "api_members_add", True),
    ("DELETE", re.compile(r"/api/conversations/(?P<conversation_id>\d+)/members/(?P<user_id>\d+)"), "api_member_remove", True),
    ("GET", re.compile(r"/api/conversations/(?P<conversation_id>\d+)/messages"), "api_messages_get", True),
    ("POST", re.compile(r"/api/conversations/(?P<conversation_id>\d+)/messages"), "api_message_send", True),
    ("PATCH", re.compile(r"/api/messages/(?P<message_id>\d+)"), "api_message_edit", True),
    ("DELETE", re.compile(r"/api/messages/(?P<message_id>\d+)"), "api_message_delete", True),
    ("POST", re.compile(r"/api/conversations/(?P<conversation_id>\d+)/read"), "api_read", True),
    ("POST", re.compile(r"/api/conversations/(?P<conversation_id>\d+)/typing"), "api_typing", True),
    ("POST", re.compile(r"/api/upload"), "api_upload", True),
    ("GET", re.compile(r"/api/events"), "api_events", True),
    ("POST", re.compile(r"/api/calls/start"), "api_call_start", True),
    ("POST", re.compile(r"/api/calls/(?P<call_id>\d+)/accept"), "api_call_accept", True),
    ("POST", re.compile(r"/api/calls/(?P<call_id>\d+)/decline"), "api_call_decline", True),
    ("POST", re.compile(r"/api/calls/(?P<call_id>\d+)/end"), "api_call_end", True),
    ("POST", re.compile(r"/api/calls/(?P<call_id>\d+)/signal"), "api_call_signal", True),
    ("POST", re.compile(r"/api/admin/shutdown"), "api_shutdown", True),
]


# ---------------------------------------------------------------------------
# realtime helpers + background jobs
# ---------------------------------------------------------------------------

def publish_presence(user_id: int) -> None:
    with db_cm() as conn:
        row = get_user_row(conn, int(user_id))
    if not row:
        return
    user = public_user(row, int(user_id))
    with _PRESENCE_LOCK:
        others = [uid for uid in _SUBSCRIBERS if uid != int(user_id)]
    publish(others, "presence", {"user": user})


def publish_call_state(conn: sqlite3.Connection, call_id: int, action: str) -> None:
    call = q1(conn, "SELECT * FROM calls WHERE id=?", (int(call_id),))
    if not call:
        return
    for uid in (int(call["caller_id"]), int(call["callee_id"])):
        data = call_payload(conn, int(call_id), uid)
        if data:
            publish([uid], "call_state", {"call": data, "action": action})


def cleanup_calls(conn: sqlite3.Connection, force: bool = False) -> None:
    now = now_ms()
    for call in qall(conn, "SELECT * FROM calls WHERE state IN ('ringing','active')"):
        state = None
        duration = 0
        if call["state"] == "ringing" and (force or now - int(call["created_at"]) > 50_000):
            state = "missed"
        elif call["state"] == "active":
            started = int(call.get("started_at") or call["created_at"])
            if force or now - started > 6 * 60 * 60 * 1000:
                state = "ended"
                duration = max(0, int((now - started) / 1000))
        if not state:
            continue
        conn.execute(
            "UPDATE calls SET state=?, ended_at=?, duration=? WHERE id=?",
            (state, now, duration, int(call["id"])),
        )
        publish_call_state(conn, int(call["id"]), state)
        finish_call_message(conn, call, state)


_HOUSEKEEPING_TICK = 0


def housekeeping_loop() -> None:
    global _HOUSEKEEPING_TICK
    while not _SHUTDOWN.wait(5):
        try:
            with db_cm() as conn:
                cleanup_calls(conn)
                _HOUSEKEEPING_TICK += 1
                if _HOUSEKEEPING_TICK % 720 == 0:
                    cleanup_sessions(conn)
        except Exception:
            log.exception("housekeeping failed")


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def setup_logging(console: bool = True) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    level = logging.DEBUG if os.environ.get("MOMY_DEBUG") else logging.INFO
    root = logging.getLogger()
    root.setLevel(level)
    if root.handlers:
        return
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    try:
        file_handler = logging.FileHandler(LOG_PATH, encoding="utf-8")
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)
    except OSError:
        pass
    if console:
        stream = logging.StreamHandler()
        stream.setFormatter(formatter)
        root.addHandler(stream)


def open_app(url: str) -> None:
    import subprocess
    import webbrowser

    candidates = [
        Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", "")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", "")) / "Google/Chrome/Application/chrome.exe",
        Path(os.environ.get("ProgramFiles(x86)", "")) / "Google/Chrome/Application/chrome.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Google/Chrome/Application/chrome.exe",
    ]
    for browser in candidates:
        try:
            if browser.is_file():
                subprocess.Popen(
                    [str(browser), f"--app={url}", "--window-size=1440,900", "--disable-features=Translate"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return
        except OSError:
            continue
    webbrowser.open(url)


def main() -> None:
    global HOST, PORT, DATA_DIR, UPLOAD_DIR, AVATAR_DIR, DB_PATH, LOG_PATH
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(description="Momy Chat server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--open", action="store_true", help="open the desktop window")
    parser.add_argument("--data", default=str(DATA_DIR), help="data directory")
    args = parser.parse_args()
    HOST = args.host
    PORT = args.port
    if args.data:
        DATA_DIR = Path(args.data).resolve()
        UPLOAD_DIR = DATA_DIR / "uploads"
        AVATAR_DIR = DATA_DIR / "avatars"
        DB_PATH = DATA_DIR / "momy.db"
        LOG_PATH = DATA_DIR / "server.log"
    setup_logging(console=True)
    init_db()
    log.info("%s %s starting on %s:%s", APP_NAME, VERSION, HOST, PORT)

    try:
        httpd = ThreadingHTTPServer((HOST, PORT), MomyHandler)
    except OSError as exc:
        log.error("cannot bind %s:%s: %s", HOST, PORT, exc)
        print(f"Не удалось запустить сервер на порту {PORT}: {exc}")
        raise SystemExit(1)
    httpd.daemon_threads = True
    httpd.allow_reuse_address = True
    threading.Thread(target=housekeeping_loop, daemon=True).start()

    print(f"{APP_NAME} {VERSION}")
    for url in lan_urls():
        print(f"  {url}")
    print("Ctrl+C — остановить сервер")
    if args.open:
        threading.Timer(0.8, lambda: open_app(f"http://127.0.0.1:{PORT}")).start()

    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nОстановка...")
    finally:
        _SHUTDOWN.set()
        httpd.server_close()
        log.info("server stopped")


if __name__ == "__main__":
    main()
