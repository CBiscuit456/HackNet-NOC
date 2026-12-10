# HackNet NOC - A lightweight, headless network monitoring dashboard for homelabs.
# Copyright (C) 2026 CB456-Dev
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import sqlite3
import os
import uuid
import hashlib
import secrets
import requests
import base64
import time
import json
import re
import jwt
import urllib.parse
import logging
import difflib
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, Depends, Header, Request, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List, Tuple
from dotenv import load_dotenv
from proxmoxer import ProxmoxAPI
import urllib3

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

load_dotenv()
DB_NAME = os.getenv('DB_NAME', 'data/metrics.db')
KEY_FILE = os.path.join(os.path.dirname(DB_NAME) or ".", ".secret.key")

LOGIN_ATTEMPTS: Dict[str, List[float]] = defaultdict(list)
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 60

PLUGIN_META: Dict[str, Dict[str, Any]] = {
    "proxmox": {"label": "Proxmox VE", "fields": ["ip", "token_id", "token_secret"], "primary": "ip", "legacy_prefix": "px_"},
    "esxi": {"label": "VMware ESXi / vCenter", "fields": ["ip", "user", "password"], "primary": "ip", "legacy_prefix": "esxi_"},
    "truenas": {"label": "TrueNAS Storage", "fields": ["ip", "token"], "primary": "ip", "legacy_prefix": "truenas_"},
    "synology": {"label": "Synology DSM", "fields": ["ip", "user", "password"], "primary": "ip", "legacy_prefix": "syn_"},
    "qnap": {"label": "QNAP QTS", "fields": ["ip", "user", "password"], "primary": "ip", "legacy_prefix": "qnap_"},
    "portainer": {"label": "Portainer (Docker)", "fields": ["url", "token"], "primary": "url", "legacy_prefix": "dkr_"},
    "pterodactyl": {"label": "Pterodactyl Panel", "fields": ["url", "token"], "primary": "url", "legacy_prefix": "pt_"},
    "pihole": {"label": "Pi-Hole DNS", "fields": ["ip", "app_password"], "primary": "ip", "legacy_prefix": "pihole_"},
    "jellyfin": {"label": "Jellyfin Media", "fields": ["url", "token"], "primary": "url", "legacy_prefix": "app_jellyfin"},
    "plex": {"label": "Plex Media", "fields": ["url", "token"], "primary": "url", "legacy_prefix": "app_plex"},
}

DEFAULT_REPORT_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "timezone": os.getenv("TZ", "UTC"),
    "times": ["08:00", "20:00"],
    "sections": {
        "wan": True,
        "compute": True,
        "storage": True,
        "vms_lxc": True,
        "apps_web": True,
        "games": True,
        "history_24h": True,
    },
}

os.makedirs("static", exist_ok=True)
os.makedirs(os.path.dirname(DB_NAME) or ".", exist_ok=True)


# ==========================================
# DATABASE & KEY FILE HELPERS
# ==========================================
def get_db_conn(row_factory: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(DB_NAME, timeout=15)
    conn.execute('PRAGMA busy_timeout=15000;')
    conn.execute('PRAGMA synchronous=NORMAL;')
    if row_factory:
        conn.row_factory = sqlite3.Row
    return conn


def _write_key_file(key: str) -> bool:
    try:
        os.makedirs(os.path.dirname(KEY_FILE) or ".", exist_ok=True)
        with open(KEY_FILE, "w", encoding="utf-8") as f:
            f.write(key.strip())
        try:
            os.chmod(KEY_FILE, 0o600)
        except OSError:
            pass
        with open(KEY_FILE, "r", encoding="utf-8") as f:
            return f.read().strip() == key.strip()
    except Exception as e:
        logging.error(f"Failed to write encryption key file '{KEY_FILE}': {e}")
        return False


def _read_key_file() -> Optional[str]:
    try:
        if os.path.exists(KEY_FILE):
            with open(KEY_FILE, "r", encoding="utf-8") as f:
                val = f.read().strip()
                if val:
                    return val
    except Exception as e:
        logging.error(f"Failed to read encryption key file '{KEY_FILE}': {e}")
    return None


def _migrate_encryption_key(conn: sqlite3.Connection) -> None:
    """Non-destructively migrate sys_encryption_key from SQLite into data/.secret.key."""
    if os.getenv("HACKNET_SECRET_KEY"):
        return

    row = conn.execute("SELECT value FROM sys_settings WHERE key='sys_encryption_key'").fetchone()
    db_key = row[0] if row and row[0] else None
    file_key = _read_key_file()

    if db_key and not file_key:
        if _write_key_file(db_key):
            conn.execute("DELETE FROM sys_settings WHERE key='sys_encryption_key'")
            conn.commit()
            logging.info("Migrated encryption key securely from database to key file.")
        else:
            logging.warning("Could not write key file; retaining encryption key in database for compatibility.")
    elif db_key and file_key and db_key == file_key:
        conn.execute("DELETE FROM sys_settings WHERE key='sys_encryption_key'")
        conn.commit()


def _migrate_legacy_integrations(conn: sqlite3.Connection) -> None:
    """Non-destructively migrate legacy single-instance plugin_* keys into the multi-instance integrations table."""
    existing_count = conn.execute("SELECT COUNT(*) FROM integrations").fetchone()[0]
    if existing_count == 0:
        rows = conn.execute("SELECT key, value FROM sys_settings WHERE key LIKE 'plugin_%'").fetchall()
        legacy_map = {r[0]: r[1] for r in rows if r[1]}
        migrated = 0

        for ptype, meta in PLUGIN_META.items():
            primary_val = legacy_map.get(f"plugin_{ptype}_{meta['primary']}", "").strip()
            if not primary_val:
                continue
            cfg_dict = {}
            for field in meta["fields"]:
                cfg_dict[field] = legacy_map.get(f"plugin_{ptype}_{field}", "")
            inst_id = f"legacy_{ptype}"
            conn.execute(
                "INSERT OR IGNORE INTO integrations (id, plugin_type, label, config_json, is_legacy) VALUES (?, ?, ?, ?, 1)",
                (inst_id, ptype, meta["label"], json.dumps(cfg_dict)),
            )
            migrated += 1

        if migrated > 0:
            conn.commit()
            logging.info(f"Migrated {migrated} legacy integration(s) into multi-instance store.")

    # Ensure existing targets from legacy instances carry their integration_id
    legacy_rows = conn.execute("SELECT id, plugin_type FROM integrations WHERE is_legacy = 1").fetchall()
    for inst_id, ptype in legacy_rows:
        prefix = PLUGIN_META.get(ptype, {}).get("legacy_prefix")
        if prefix:
            conn.execute(
                "UPDATE monitored_targets SET integration_id = ? WHERE (integration_id IS NULL OR integration_id = '') AND uid LIKE ?",
                (inst_id, f"{prefix}%"),
            )
    conn.commit()


def init_db() -> None:
    conn = sqlite3.connect(DB_NAME, timeout=15)
    try:
        cursor = conn.cursor()
        cursor.execute('PRAGMA auto_vacuum=INCREMENTAL;')
        cursor.execute('PRAGMA journal_mode=WAL;')
        cursor.execute('PRAGMA synchronous=NORMAL;')
        cursor.execute('PRAGMA busy_timeout=15000;')

        cursor.execute('''CREATE TABLE IF NOT EXISTS monitored_targets (
            uid TEXT PRIMARY KEY,
            name TEXT,
            entity_type TEXT,
            target_address TEXT,
            port INTEGER,
            is_enabled INTEGER DEFAULT 1,
            down_since REAL DEFAULT 0.0,
            cooldown_interval INTEGER DEFAULT 3600,
            cpu_threshold REAL DEFAULT 90.0,
            mem_threshold REAL DEFAULT 90.0,
            location TEXT DEFAULT 'Local',
            uuid TEXT DEFAULT '',
            parent_uid TEXT DEFAULT '',
            stack_group TEXT DEFAULT '',
            integration_id TEXT DEFAULT ''
        )''')

        cursor.execute('''CREATE TABLE IF NOT EXISTS integrations (
            id TEXT PRIMARY KEY,
            plugin_type TEXT NOT NULL,
            label TEXT NOT NULL,
            config_json TEXT NOT NULL,
            is_legacy INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )''')

        cursor.execute('''CREATE TABLE IF NOT EXISTS ignored_targets (uid TEXT PRIMARY KEY)''')
        cursor.execute('''CREATE TABLE IF NOT EXISTS sys_settings (key TEXT PRIMARY KEY, value TEXT)''')

        cursor.execute('''CREATE TABLE IF NOT EXISTS metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            uid TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            entity_name TEXT,
            entity_type TEXT,
            status TEXT,
            cpu_usage REAL,
            mem_used REAL,
            mem_total REAL,
            disk_used REAL,
            disk_total REAL,
            net_in REAL,
            net_out REAL,
            ping_ms REAL,
            packet_loss REAL DEFAULT 0.0,
            jitter_ms REAL DEFAULT 0.0
        )''')

        cursor.execute('''CREATE TABLE IF NOT EXISTS latest_metrics (
            uid TEXT PRIMARY KEY,
            entity_name TEXT,
            entity_type TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            status TEXT,
            cpu_usage REAL,
            mem_used REAL,
            mem_total REAL,
            disk_used REAL,
            disk_total REAL,
            net_in REAL,
            net_out REAL,
            ping_ms REAL,
            packet_loss REAL DEFAULT 0.0,
            jitter_ms REAL DEFAULT 0.0
        )''')

        cursor.execute('''CREATE TABLE IF NOT EXISTS alert_state (
            uid TEXT PRIMARY KEY,
            is_alerting INTEGER,
            first_alert_time REAL,
            last_alert_time REAL,
            count INTEGER
        )''')
        cursor.execute('''CREATE TABLE IF NOT EXISTS event_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            entity_name TEXT,
            event_type TEXT,
            message TEXT
        )''')
        cursor.execute('''CREATE TABLE IF NOT EXISTS notification_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message TEXT,
            added_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )''')
        cursor.execute('''CREATE TABLE IF NOT EXISTS pihole_stats (
            id INTEGER PRIMARY KEY,
            status TEXT,
            domains_blocked INTEGER,
            queries_today INTEGER,
            ads_blocked INTEGER,
            ads_percentage REAL
        )''')

        cursor.execute('INSERT OR IGNORE INTO sys_settings (key, value) VALUES ("global_mute", "0")')
        cursor.execute('INSERT OR IGNORE INTO sys_settings (key, value) VALUES ("force_poll", "0")')
        cursor.execute('INSERT OR IGNORE INTO sys_settings (key, value) VALUES ("trigger_report", "0")')
        cursor.execute('INSERT OR IGNORE INTO sys_settings (key, value) VALUES ("is_setup_complete", "0")')
        cursor.execute('INSERT OR IGNORE INTO sys_settings (key, value) VALUES ("primary_host_uid", "")')
        cursor.execute('INSERT OR IGNORE INTO sys_settings (key, value) VALUES ("report_config", ?)', (json.dumps(DEFAULT_REPORT_CONFIG),))

        # Non-destructive column migrations
        cursor.execute("PRAGMA table_info(monitored_targets)")
        target_cols = [info[1] for info in cursor.fetchall()]
        if 'integration_id' not in target_cols:
            cursor.execute("ALTER TABLE monitored_targets ADD COLUMN integration_id TEXT DEFAULT ''")

        cursor.execute("PRAGMA table_info(metrics)")
        if 'packet_loss' not in [info[1] for info in cursor.fetchall()]:
            cursor.execute("ALTER TABLE metrics ADD COLUMN packet_loss REAL DEFAULT 0.0")
            cursor.execute("ALTER TABLE metrics ADD COLUMN jitter_ms REAL DEFAULT 0.0")

        cursor.execute("PRAGMA table_info(latest_metrics)")
        if 'packet_loss' not in [info[1] for info in cursor.fetchall()]:
            cursor.execute("ALTER TABLE latest_metrics ADD COLUMN packet_loss REAL DEFAULT 0.0")
            cursor.execute("ALTER TABLE latest_metrics ADD COLUMN jitter_ms REAL DEFAULT 0.0")

        # Backfill blank stack_group names on pre-existing child targets
        cursor.execute('''
            UPDATE monitored_targets
            SET stack_group = (SELECT p.name FROM monitored_targets p WHERE p.uid = monitored_targets.parent_uid)
            WHERE parent_uid IS NOT NULL AND parent_uid != ''
              AND (stack_group IS NULL OR stack_group = '')
              AND EXISTS (SELECT 1 FROM monitored_targets p WHERE p.uid = monitored_targets.parent_uid)
        ''')

        # Performance indexes
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_metrics_timestamp ON metrics(timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_metrics_uid_timestamp ON metrics(uid, timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_event_logs_timestamp ON event_logs(timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_targets_integration ON monitored_targets(integration_id)")

        conn.commit()
        _migrate_encryption_key(conn)
        _migrate_legacy_integrations(conn)
    except Exception as e:
        logging.error(f"Database initialization failed: {e}")
    finally:
        conn.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="HackNet NOC API", version="3.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)


# ==========================================
# HELPER FUNCTIONS
# ==========================================
def ensure_url(url: str, default_port: int = 80) -> str:
    """Ensures URLs strictly use http:// or https:// and rejects unsafe schemes."""
    if not url:
        return ""
    url = url.strip().rstrip('/')
    if "://" in url:
        scheme = url.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")
        return url
    if ":" not in url:
        return f"http://{url}:{default_port}"
    return f"http://{url}"


def _is_secret_key(key: str) -> bool:
    k = key.lower()
    return any(x in k for x in ['secret', 'password', 'token', 'webhook']) and 'token_id' not in k


def _parse_report_config(raw_val: Optional[str]) -> Dict[str, Any]:
    cfg = {
        "enabled": DEFAULT_REPORT_CONFIG["enabled"],
        "timezone": DEFAULT_REPORT_CONFIG["timezone"],
        "times": list(DEFAULT_REPORT_CONFIG["times"]),
        "sections": dict(DEFAULT_REPORT_CONFIG["sections"]),
    }
    if not raw_val:
        return cfg
    try:
        loaded = json.loads(raw_val)
        if isinstance(loaded, dict):
            if isinstance(loaded.get("enabled"), bool):
                cfg["enabled"] = loaded["enabled"]
            if isinstance(loaded.get("timezone"), str) and loaded["timezone"].strip():
                cfg["timezone"] = loaded["timezone"].strip()
            if isinstance(loaded.get("times"), list):
                valid_times = [t for t in loaded["times"] if isinstance(t, str) and re.match(r'^([01]\d|2[0-3]):[0-5]\d$', t)]
                cfg["times"] = sorted(set(valid_times))
            if isinstance(loaded.get("sections"), dict):
                for sec_k in cfg["sections"]:
                    if isinstance(loaded["sections"].get(sec_k), bool):
                        cfg["sections"][sec_k] = loaded["sections"][sec_k]
    except Exception as e:
        logging.warning(f"Invalid report_config JSON, falling back to defaults: {e}")
    return cfg


def _validate_report_config(raw_cfg: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(raw_cfg, dict):
        raise HTTPException(status_code=400, detail="Invalid report configuration format.")

    enabled = bool(raw_cfg.get("enabled", True))
    tz_name = str(raw_cfg.get("timezone") or "UTC").strip()
    try:
        ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, Exception):
        if tz_name not in ("UTC", "Etc/UTC"):
            raise HTTPException(status_code=400, detail=f"Invalid timezone: '{tz_name}'. Use an IANA timezone like 'Africa/Johannesburg' or 'UTC'.")

    raw_times = raw_cfg.get("times", [])
    if not isinstance(raw_times, list):
        raise HTTPException(status_code=400, detail="Report times must be a list of HH:MM strings.")
    clean_times = []
    for t in raw_times:
        t_str = str(t).strip()
        if not re.match(r'^([01]\d|2[0-3]):[0-5]\d$', t_str):
            raise HTTPException(status_code=400, detail=f"Invalid time '{t_str}'. Use 24-hour HH:MM format (e.g. 08:00).")
        if t_str not in clean_times:
            clean_times.append(t_str)
    clean_times.sort()

    raw_sections = raw_cfg.get("sections", {})
    clean_sections = dict(DEFAULT_REPORT_CONFIG["sections"])
    if isinstance(raw_sections, dict):
        for sec_k in clean_sections:
            if sec_k in raw_sections:
                clean_sections[sec_k] = bool(raw_sections[sec_k])

    return {"enabled": enabled, "timezone": tz_name, "times": clean_times, "sections": clean_sections}


# ==========================================
# SECURITY LAYER (JWT & FERNET ENCRYPTION)
# ==========================================
def get_sys_setting(key: str) -> Optional[str]:
    conn = get_db_conn()
    try:
        row = conn.execute("SELECT value FROM sys_settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else None
    except Exception as e:
        logging.error(f"Failed to fetch sys setting '{key}': {e}")
        return None
    finally:
        conn.close()


def get_encryption_key() -> str:
    env_key = os.getenv("HACKNET_SECRET_KEY")
    if env_key:
        return env_key.strip()
    file_key = _read_key_file()
    if file_key:
        return file_key
    db_key = get_sys_setting('sys_encryption_key')
    if db_key:
        return db_key
    raise Exception("System Encryption Key missing.")


def get_fernet_cipher() -> Fernet:
    return Fernet(get_encryption_key().encode())


def encrypt_secret(plain_text: str) -> str:
    if not plain_text or plain_text == "********":
        return plain_text
    return get_fernet_cipher().encrypt(plain_text.encode()).decode()


def decrypt_secret(cipher_text: str) -> str:
    if not cipher_text:
        return ""
    try:
        return get_fernet_cipher().decrypt(cipher_text.encode()).decode()
    except Exception as e:
        logging.warning(f"Decryption fallback triggered: {e}")
        return cipher_text


def _mask_config_dict(cfg: Dict[str, Any]) -> Dict[str, str]:
    masked = {}
    for k, v in cfg.items():
        val = str(v or "")
        masked[k] = "********" if (_is_secret_key(k) and val) else val
    return masked


def _decrypt_config_dict(cfg: Dict[str, Any]) -> Dict[str, str]:
    out = {}
    for k, v in cfg.items():
        val = str(v or "")
        out[k] = decrypt_secret(val) if (_is_secret_key(k) and val) else val
    return out


def _encrypt_config_dict(plugin_type: str, incoming: Dict[str, Any], existing_encrypted: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    meta = PLUGIN_META.get(plugin_type)
    if not meta:
        raise HTTPException(status_code=400, detail=f"Unknown integration type: '{plugin_type}'.")
    existing = existing_encrypted or {}
    saved: Dict[str, str] = {}
    for field in meta["fields"]:
        raw = incoming.get(field)
        if raw is None:
            saved[field] = str(existing.get(field, ""))
            continue
        val_str = str(raw).strip()
        if val_str == "********":
            saved[field] = str(existing.get(field, ""))
        elif val_str == "":
            saved[field] = ""
        else:
            saved[field] = encrypt_secret(val_str) if _is_secret_key(field) else val_str
    return saved


def _hydrate_test_data(plugin_type: str, provided: Dict[str, str], instance_id: Optional[str]) -> Dict[str, str]:
    """Hydrate any '********' secret fields server-side from integrations (or legacy sys_settings)."""
    existing_dec: Dict[str, str] = {}
    conn = get_db_conn(row_factory=True)
    try:
        if instance_id:
            row = conn.execute("SELECT config_json FROM integrations WHERE id=?", (instance_id,)).fetchone()
            if row:
                existing_dec = _decrypt_config_dict(json.loads(row["config_json"]))
        else:
            row = conn.execute("SELECT config_json FROM integrations WHERE plugin_type=? ORDER BY is_legacy DESC, created_at ASC LIMIT 1", (plugin_type,)).fetchone()
            if row:
                existing_dec = _decrypt_config_dict(json.loads(row["config_json"]))
    except Exception as e:
        logging.error(f"Failed to hydrate instance secrets: {e}")
    finally:
        conn.close()

    hydrated: Dict[str, str] = {}
    for k, v in provided.items():
        hydrated[k] = existing_dec.get(k, "") if v == "********" else v
    return hydrated


def verify_admin(authorization: str = Header(None)) -> None:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid JWT token.")

    token = authorization.split(" ")[1]
    jwt_secret = get_sys_setting('jwt_secret')
    if not jwt_secret:
        raise HTTPException(status_code=401, detail="System not initialized.")

    try:
        jwt.decode(token, jwt_secret, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token. Access Denied.")


# ==========================================
# SCHEMAS
# ==========================================
class InitPayload(BaseModel):
    password: str = Field(..., min_length=8)


class LoginPayload(BaseModel):
    password: str


class IntegrationCreate(BaseModel):
    plugin_type: str
    label: Optional[str] = ""
    data: Dict[str, Any]


class IntegrationUpdate(BaseModel):
    label: Optional[str] = ""
    data: Dict[str, Any]


class NotificationsUpdate(BaseModel):
    telegram_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    discord_webhook_url: Optional[str] = None


class SetupPayload(BaseModel):
    wan_target: str
    wan_name: str
    hud_priorities: List[str]
    plugins: Optional[Dict[str, Any]] = {}
    instances: Optional[List[Dict[str, Any]]] = None
    notifications: Dict[str, Any] = {}
    discovered_targets: Optional[List[Dict[str, Any]]] = []
    primary_host_uid: Optional[str] = ""
    report_timezone: Optional[str] = ""


class TestPayload(BaseModel):
    plugin: str
    data: Dict[str, str]
    instance_id: Optional[str] = None


class DiscoverPayload(BaseModel):
    plugins: Optional[Dict[str, Any]] = None
    instances: Optional[List[Dict[str, Any]]] = None


class TargetCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=50)
    entity_type: str = Field(..., pattern="^(network|app|http)$")
    target_address: Optional[str] = ""
    port: Optional[int] = 0
    cooldown_interval: Optional[int] = 3600
    location: Optional[str] = "Local"
    parent_uid: Optional[str] = ""
    stack_group: Optional[str] = ""


class TargetUpdate(BaseModel):
    uid: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    target_address: Optional[str] = ""
    port: Optional[int] = 0
    cooldown_interval: Optional[int] = 3600
    cpu_threshold: Optional[float] = 90.0
    mem_threshold: Optional[float] = 90.0
    location: Optional[str] = "Local"
    parent_uid: Optional[str] = ""
    stack_group: Optional[str] = ""


class TargetAction(BaseModel):
    uid: str = Field(..., min_length=1)


class SysSettingsUpdate(BaseModel):
    global_mute: Optional[int] = Field(None, ge=0, le=1)
    hud_priorities: Optional[List[str]] = None
    primary_host_uid: Optional[str] = None
    report_config: Optional[Dict[str, Any]] = None


# ==========================================
# INTEGRATION CONNECTION & DISCOVERY LOGIC
# ==========================================
def _uid_tag(inst_id: str, is_legacy: bool) -> str:
    if is_legacy:
        return ""
    clean = re.sub(r'[^a-zA-Z0-9]', '', inst_id or '')
    return (clean[-6:] if len(clean) >= 6 else clean or "inst") + "_"


def _test_pihole_connection(ip: str, pwd: str) -> Dict[str, str]:
    url = ensure_url(ip, 80)
    if not url:
        return {"status": "error", "detail": "Pi-Hole IP/Hostname is required."}

    res_v6 = requests.get(f"{url}/api/stats/summary", timeout=6, verify=False)
    if res_v6.status_code == 200:
        return {"status": "success", "message": "Pi-Hole v6 Connected."}

    if res_v6.status_code == 401:
        if not pwd:
            return {"status": "error", "detail": "Pi-Hole v6 requires an App Password."}
        sid = None
        try:
            auth_res = requests.post(f"{url}/api/auth", json={"password": pwd}, timeout=6, verify=False)
            if auth_res.status_code == 200:
                session_info = auth_res.json().get("session", {})
                if session_info.get("valid"):
                    sid = session_info.get("sid")
                    headers = {"X-FTL-SID": sid} if sid else {}
                    summary_res = requests.get(f"{url}/api/stats/summary", headers=headers, timeout=6, verify=False)
                    if summary_res.status_code == 200:
                        return {"status": "success", "message": "Pi-Hole v6 Authenticated."}
                    return {"status": "error", "detail": f"Pi-Hole v6 Summary HTTP {summary_res.status_code}"}
                return {"status": "error", "detail": "Pi-Hole v6: Invalid App Password."}
            elif auth_res.status_code == 401:
                return {"status": "error", "detail": "Pi-Hole v6: Invalid App Password."}
            return {"status": "error", "detail": f"Pi-Hole v6 Auth HTTP {auth_res.status_code}"}
        finally:
            if sid:
                try:
                    requests.delete(f"{url}/api/auth", headers={"X-FTL-SID": sid}, timeout=3, verify=False)
                except Exception:
                    pass

    if res_v6.status_code != 404:
        return {"status": "error", "detail": f"Pi-Hole HTTP {res_v6.status_code}"}

    v5_url = f"{url}/admin/api.php?summaryRaw"
    if pwd:
        v5_url += f"&auth={urllib.parse.quote(pwd)}"
    res_v5 = requests.get(v5_url, timeout=6, verify=False)
    if res_v5.status_code == 200:
        try:
            body = res_v5.json()
            if isinstance(body, dict) and ("dns_queries_today" in body or "status" in body):
                return {"status": "success", "message": "Pi-Hole v5 Connected."}
            return {"status": "error", "detail": "Pi-Hole v5: Invalid or missing API Token."}
        except Exception:
            return {"status": "error", "detail": "Pi-Hole v5 returned non-JSON response."}
    return {"status": "error", "detail": f"Pi-Hole HTTP {res_v5.status_code}"}


def _perform_discovery(instances: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    discovered: List[Dict[str, Any]] = []
    errors: List[str] = []

    for inst in instances:
        inst_id = inst.get("id", "")
        ptype = inst.get("plugin_type", "")
        label = (inst.get("label") or PLUGIN_META.get(ptype, {}).get("label", ptype)).strip()
        is_legacy = bool(inst.get("is_legacy", False))
        tag = _uid_tag(inst_id, is_legacy)
        data = inst.get("data") or {}

        # 1. Proxmox VE (all cluster nodes + datastores + VMs + LXCs)
        if ptype == "proxmox" and data.get("ip") and data.get("token_id") and data.get("token_secret"):
            try:
                if '!' not in data['token_id']:
                    raise ValueError("Invalid Token ID format. Expected user@pam!tokenname")
                px_user, px_tok = data['token_id'].split('!', 1)
                p = ProxmoxAPI(data['ip'], user=px_user, token_name=px_tok, token_value=data['token_secret'], verify_ssl=False, timeout=6)
                for node_obj in p.nodes.get() or []:
                    my_node = node_obj.get('node')
                    if not my_node:
                        continue
                    my_node_uid = f"px_{tag}host_{my_node}"
                    discovered.append({"uid": my_node_uid, "name": my_node, "type": "host", "layer": 1, "integration_id": inst_id})

                    try:
                        for st in p.nodes(my_node).storage.get() or []:
                            st_name = st.get('storage')
                            if not st_name:
                                continue
                            discovered.append({
                                "uid": f"px_{tag}ds_{my_node}_{st_name}",
                                "name": f"DS-{st_name}",
                                "type": "storage",
                                "layer": 2,
                                "parent_uid": my_node_uid,
                                "stack_group": my_node,
                                "integration_id": inst_id,
                            })
                    except Exception as e:
                        errors.append(f"{label} ({my_node}) storage scan failed: {str(e)}")

                    try:
                        for vm in p.nodes(my_node).qemu.get() or []:
                            discovered.append({
                                "uid": f"px_{tag}vm_{vm.get('vmid')}",
                                "name": vm.get('name') or f"VM-{vm.get('vmid')}",
                                "type": "vm",
                                "layer": 2,
                                "parent_uid": my_node_uid,
                                "stack_group": my_node,
                                "integration_id": inst_id,
                            })
                    except Exception as e:
                        errors.append(f"{label} ({my_node}) QEMU scan failed: {str(e)}")

                    try:
                        for lxc in p.nodes(my_node).lxc.get() or []:
                            discovered.append({
                                "uid": f"px_{tag}lxc_{lxc.get('vmid')}",
                                "name": lxc.get('name') or f"LXC-{lxc.get('vmid')}",
                                "type": "lxc",
                                "layer": 2,
                                "parent_uid": my_node_uid,
                                "stack_group": my_node,
                                "integration_id": inst_id,
                            })
                    except Exception as e:
                        errors.append(f"{label} ({my_node}) LXC scan failed: {str(e)}")
            except Exception as e:
                errors.append(f"{label} Discovery Failed: {str(e)}")

        # 2. ESXi / vCenter
        elif ptype == "esxi" and data.get("ip") and data.get("user") and data.get("password"):
            session_token = None
            try:
                base_url = ensure_url(data['ip'], 443).replace("http://", "https://")
                b64_auth = base64.b64encode(f"{data['user']}:{data['password']}".encode()).decode()
                res_auth = requests.post(f"{base_url}/rest/com/vmware/cis/session", headers={"Authorization": f"Basic {b64_auth}"}, timeout=6, verify=False)
                if res_auth.status_code == 200:
                    session_token = res_auth.json().get('value')
                    headers = {"vmware-api-session-id": session_token}
                    h_uid = f"esxi_{tag}host"
                    h_name = "ESXi Host" if is_legacy else label
                    discovered.append({"uid": h_uid, "name": h_name, "type": "host", "layer": 1, "integration_id": inst_id})

                    res_vms = requests.get(f"{base_url}/rest/vcenter/vm", headers=headers, timeout=6, verify=False)
                    if res_vms.status_code == 200:
                        for vm in res_vms.json().get('value', []):
                            discovered.append({
                                "uid": f"esxi_{tag}vm_{vm.get('vm')}",
                                "name": vm.get('name') or f"VM-{vm.get('vm')}",
                                "type": "vm",
                                "layer": 2,
                                "parent_uid": h_uid,
                                "stack_group": h_name,
                                "integration_id": inst_id,
                            })
                    else:
                        errors.append(f"{label} VM scan returned HTTP {res_vms.status_code}")
                else:
                    errors.append(f"{label} Auth Failed (HTTP {res_auth.status_code})")
            except Exception as e:
                errors.append(f"{label} Discovery Failed: {str(e)}")
            finally:
                if session_token:
                    try:
                        requests.delete(f"{base_url}/rest/com/vmware/cis/session", headers={"vmware-api-session-id": session_token}, timeout=3, verify=False)
                    except Exception:
                        pass

        # 3. TrueNAS (REST v2.0)
        elif ptype == "truenas" and data.get("ip") and data.get("token"):
            try:
                safe_url = ensure_url(data['ip'], 80)
                headers = {"Authorization": f"Bearer {data['token']}", "Accept": "application/json"}
                base_url = f"{safe_url}/api/v2.0"
                res_info = requests.get(f"{base_url}/system/info", headers=headers, timeout=6, verify=False)
                if res_info.status_code == 200:
                    hostname = res_info.json().get('hostname') or label
                    h_uid = f"truenas_{tag}host"
                    discovered.append({"uid": h_uid, "name": hostname, "type": "host", "layer": 1, "integration_id": inst_id})

                    res_pools = requests.get(f"{base_url}/pool", headers=headers, timeout=6, verify=False)
                    if res_pools.status_code == 200:
                        for pool in res_pools.json():
                            p_name = pool.get('name', 'Unknown_Pool')
                            discovered.append({
                                "uid": f"truenas_{tag}pool_{p_name}",
                                "name": f"Pool-{p_name}",
                                "type": "storage",
                                "layer": 2,
                                "parent_uid": h_uid,
                                "stack_group": hostname,
                                "integration_id": inst_id,
                            })
                    else:
                        errors.append(f"{label} pool scan returned HTTP {res_pools.status_code}")
                else:
                    errors.append(f"{label} API returned HTTP {res_info.status_code}")
            except Exception as e:
                errors.append(f"{label} Discovery Failed: {str(e)}")

        # 4. Portainer (Docker)
        elif ptype == "portainer" and data.get("url") and data.get("token"):
            try:
                url = ensure_url(data['url'], 9000)
                headers = {"X-API-Key": data['token']}
                res_eps = requests.get(f"{url}/api/endpoints", headers=headers, timeout=6, verify=False)
                if res_eps.status_code != 200:
                    errors.append(f"{label} Endpoints returned HTTP {res_eps.status_code}")
                else:
                    eps = res_eps.json()
                    if isinstance(eps, list):
                        for ep in eps:
                            ep_id = ep.get('Id')
                            if ep_id is None:
                                continue
                            res_conts = requests.get(f"{url}/api/endpoints/{ep_id}/docker/containers/json?all=1", headers=headers, timeout=6, verify=False)
                            if res_conts.status_code != 200:
                                errors.append(f"{label} endpoint {ep_id} returned HTTP {res_conts.status_code}")
                                continue
                            conts = res_conts.json()
                            if not isinstance(conts, list):
                                continue
                            for c in conts:
                                names = c.get('Names') or ['unknown']
                                discovered.append({
                                    "uid": f"dkr_{tag}{ep_id}_{c.get('Id', '')[:8]}",
                                    "name": names[0].lstrip('/'),
                                    "type": "app",
                                    "layer": 3,
                                    "sub_type": "docker",
                                    "integration_id": inst_id,
                                })
            except Exception as e:
                errors.append(f"{label} Discovery Failed: {str(e)}")

        # 5. Pterodactyl
        elif ptype == "pterodactyl" and data.get("url") and data.get("token"):
            try:
                url = ensure_url(data['url'])
                res = requests.get(f"{url}/api/client", headers={"Authorization": f"Bearer {data['token']}", "Accept": "application/json"}, timeout=6, verify=False)
                if res.status_code == 200:
                    for server in res.json().get('data', []):
                        s_uuid = server['attributes']['uuid']
                        s_name = server['attributes']['name']
                        discovered.append({"uid": f"pt_{tag}{s_uuid}", "name": s_name, "type": "game", "layer": 3, "sub_type": "pterodactyl", "integration_id": inst_id})
                else:
                    errors.append(f"{label} API returned HTTP {res.status_code}")
            except Exception as e:
                errors.append(f"{label} Discovery Failed: {str(e)}")

        # 6. Synology & QNAP
        elif ptype == "synology" and data.get("ip") and data.get("user"):
            try:
                base_url = ensure_url(data['ip'], 5000)
                clean_ip = urllib.parse.urlparse(base_url).hostname or data['ip']
                name = "Synology DSM" if is_legacy else label
                discovered.append({"uid": f"syn_{tag}{clean_ip}", "name": name, "type": "storage", "layer": 1, "integration_id": inst_id})
            except Exception as e:
                errors.append(f"{label} invalid URL: {str(e)}")

        elif ptype == "qnap" and data.get("ip") and data.get("user"):
            try:
                base_url = ensure_url(data['ip'], 8080)
                clean_ip = urllib.parse.urlparse(base_url).hostname or data['ip']
                name = "QNAP QTS" if is_legacy else label
                discovered.append({"uid": f"qnap_{tag}{clean_ip}", "name": name, "type": "storage", "layer": 1, "integration_id": inst_id})
            except Exception as e:
                errors.append(f"{label} invalid URL: {str(e)}")

        # 7. Media & DNS
        elif ptype == "jellyfin" and data.get("url") and data.get("token"):
            j_uid = "app_jellyfin" if is_legacy else f"app_jellyfin_{tag.rstrip('_')}"
            name = "Jellyfin Media Server" if is_legacy else label
            discovered.append({"uid": j_uid, "name": name, "type": "app", "layer": 4, "sub_type": "api", "integration_id": inst_id})

        elif ptype == "plex" and data.get("url") and data.get("token"):
            p_uid = "app_plex" if is_legacy else f"app_plex_{tag.rstrip('_')}"
            name = "Plex Media Server" if is_legacy else label
            discovered.append({"uid": p_uid, "name": name, "type": "app", "layer": 4, "sub_type": "api", "integration_id": inst_id})

        elif ptype == "pihole" and data.get("ip"):
            try:
                clean_ip = urllib.parse.urlparse(ensure_url(data['ip'], 80)).hostname or data['ip']
                name = "Pi-Hole DNS" if is_legacy else label
                discovered.append({"uid": f"pihole_{tag}{clean_ip}", "name": name, "type": "app", "layer": 4, "sub_type": "api", "integration_id": inst_id})
            except Exception as e:
                errors.append(f"{label} invalid URL: {str(e)}")

    # Fuzzy RCA Matching for Layer 3 & 4 services
    stacks: List[Dict[str, Any]] = []
    for item in discovered:
        if item['layer'] > 2:
            best_match = None
            best_ratio = 0.0
            for potential_parent in discovered:
                if potential_parent['layer'] < item['layer']:
                    ratio = difflib.SequenceMatcher(None, item['name'].lower(), potential_parent['name'].lower()).ratio()
                    if item['name'].lower() in potential_parent['name'].lower() or potential_parent['name'].lower() in item['name'].lower():
                        ratio += 0.3
                    if ratio > 0.75 and ratio > best_ratio:
                        best_ratio = ratio
                        best_match = potential_parent
            if best_match:
                stacks.append({"parent": best_match, "child": item, "confidence": best_ratio})

    return discovered, stacks, errors


# ==========================================
# SETUP & AUTHENTICATION ENDPOINTS
# ==========================================
@app.get("/api/setup/status")
def get_setup_status():
    conn = get_db_conn()
    try:
        has_admin = conn.execute("SELECT value FROM sys_settings WHERE key='admin_hash'").fetchone() is not None
        is_complete = conn.execute("SELECT value FROM sys_settings WHERE key='is_setup_complete'").fetchone()
        return {
            "admin_exists": has_admin,
            "is_setup_complete": bool(int(is_complete[0])) if is_complete else False,
        }
    except Exception as e:
        logging.error(f"Failed to fetch setup status: {e}")
        raise HTTPException(status_code=500, detail="Database access error.")
    finally:
        conn.close()


@app.post("/api/setup/init")
def initialize_admin(payload: InitPayload):
    conn = get_db_conn()
    try:
        if conn.execute("SELECT value FROM sys_settings WHERE key='admin_hash'").fetchone():
            raise HTTPException(status_code=400, detail="Admin account already exists.")

        salt = os.urandom(32)
        pwd_hash = hashlib.pbkdf2_hmac('sha256', payload.password.encode('utf-8'), salt, 100000)
        sys_encryption_key = os.getenv("HACKNET_SECRET_KEY") or Fernet.generate_key().decode()
        jwt_secret = secrets.token_hex(32)

        conn.execute("INSERT INTO sys_settings (key, value) VALUES ('admin_salt', ?)", (salt.hex(),))
        conn.execute("INSERT INTO sys_settings (key, value) VALUES ('admin_hash', ?)", (pwd_hash.hex(),))
        conn.execute("INSERT INTO sys_settings (key, value) VALUES ('jwt_secret', ?)", (jwt_secret,))

        if not os.getenv("HACKNET_SECRET_KEY"):
            if not _write_key_file(sys_encryption_key):
                conn.execute("INSERT INTO sys_settings (key, value) VALUES ('sys_encryption_key', ?)", (sys_encryption_key,))

        conn.commit()
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Admin initialization failed: {e}")
        raise HTTPException(status_code=500, detail="Internal server error during initialization.")
    finally:
        conn.close()

    token = jwt.encode({"sub": "admin", "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, jwt_secret, algorithm="HS256")
    return {"status": "success", "message": "Admin credentials secured.", "token": token}


@app.post("/api/admin/login")
def login(payload: LoginPayload, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    recent = [ts for ts in LOGIN_ATTEMPTS[client_ip] if now - ts < LOGIN_WINDOW_SECONDS]
    LOGIN_ATTEMPTS[client_ip] = recent

    if len(recent) >= LOGIN_MAX_ATTEMPTS:
        raise HTTPException(status_code=429, detail="Too many failed login attempts. Please wait 60 seconds.")

    conn = get_db_conn()
    try:
        pwd_hash = conn.execute("SELECT value FROM sys_settings WHERE key='admin_hash'").fetchone()
        pwd_salt = conn.execute("SELECT value FROM sys_settings WHERE key='admin_salt'").fetchone()
        jwt_secret = conn.execute("SELECT value FROM sys_settings WHERE key='jwt_secret'").fetchone()
    except Exception as e:
        logging.error(f"Login database error: {e}")
        raise HTTPException(status_code=500, detail="Database access error during login.")
    finally:
        conn.close()

    if not pwd_hash or not pwd_salt or not jwt_secret:
        raise HTTPException(status_code=401, detail="System not initialized.")

    attempt_key = hashlib.pbkdf2_hmac('sha256', payload.password.encode('utf-8'), bytes.fromhex(pwd_salt[0]), 100000)
    if not secrets.compare_digest(attempt_key.hex(), pwd_hash[0]):
        LOGIN_ATTEMPTS[client_ip].append(now)
        raise HTTPException(status_code=401, detail="Invalid Security Key.")

    LOGIN_ATTEMPTS.pop(client_ip, None)
    token = jwt.encode({"sub": "admin", "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, jwt_secret[0], algorithm="HS256")
    return {"status": "success", "token": token}


@app.post("/api/setup/test-connection", dependencies=[Depends(verify_admin)])
def test_connection(payload: TestPayload):
    try:
        plugin = payload.plugin
        data = _hydrate_test_data(plugin, payload.data, payload.instance_id)

        if plugin == "proxmox":
            if '!' not in data.get('token_id', ''):
                return {"status": "error", "detail": "Invalid Token ID format. Expected user@pam!tokenname"}
            px_user, px_tok = data['token_id'].split('!', 1)
            p = ProxmoxAPI(data['ip'], user=px_user, token_name=px_tok, token_value=data['token_secret'], verify_ssl=False, timeout=6)
            if p.nodes.get():
                return {"status": "success", "message": "Proxmox Authenticated."}

        elif plugin == "portainer":
            url = ensure_url(data['url'], 9000)
            res = requests.get(f"{url}/api/system/info", headers={"X-API-Key": data['token']}, timeout=6, verify=False)
            if res.status_code == 200:
                return {"status": "success", "message": "Portainer API Authenticated."}
            return {"status": "error", "detail": f"HTTP {res.status_code} Unauthorized"}

        elif plugin == "jellyfin":
            url = ensure_url(data['url'], 8096)
            res = requests.get(f"{url}/System/Info", headers={"Authorization": f"MediaBrowser Token=\"{data['token']}\""}, timeout=6, verify=False)
            if res.status_code == 200:
                return {"status": "success", "message": "Jellyfin API Authenticated."}
            return {"status": "error", "detail": f"HTTP {res.status_code} Unauthorized"}

        elif plugin == "pterodactyl":
            url = ensure_url(data['url'])
            res = requests.get(f"{url}/api/client", headers={"Authorization": f"Bearer {data['token']}", "Accept": "application/json"}, timeout=6, verify=False)
            if res.status_code == 200:
                return {"status": "success", "message": "Pterodactyl Authenticated."}
            return {"status": "error", "detail": f"HTTP {res.status_code} Unauthorized"}

        elif plugin == "pihole":
            return _test_pihole_connection(data.get('ip', ''), data.get('app_password', ''))

        elif plugin == "truenas":
            url = ensure_url(data['ip'], 80)
            res = requests.get(f"{url}/api/v2.0/system/info", headers={"Authorization": f"Bearer {data['token']}"}, timeout=6, verify=False)
            if res.status_code == 200:
                return {"status": "success", "message": "TrueNAS Connected."}
            return {"status": "error", "detail": f"HTTP {res.status_code}"}

        elif plugin == "esxi":
            base_url = ensure_url(data['ip'], 443).replace("http://", "https://")
            b64_auth = base64.b64encode(f"{data['user']}:{data['password']}".encode()).decode()
            session_token = None
            try:
                res_auth = requests.post(f"{base_url}/rest/com/vmware/cis/session", headers={"Authorization": f"Basic {b64_auth}"}, timeout=6, verify=False)
                res_auth.raise_for_status()
                session_token = res_auth.json().get('value')
                res_host = requests.get(f"{base_url}/rest/vcenter/host", headers={"vmware-api-session-id": session_token}, timeout=6, verify=False)
                if res_host.status_code == 200:
                    return {"status": "success", "message": "ESXi Authenticated."}
                return {"status": "error", "detail": f"HTTP {res_host.status_code}"}
            finally:
                if session_token:
                    try:
                        requests.delete(f"{base_url}/rest/com/vmware/cis/session", headers={"vmware-api-session-id": session_token}, timeout=3, verify=False)
                    except Exception:
                        pass

        elif plugin == "synology":
            base_url = ensure_url(data['ip'], 5000)
            url = f"{base_url}/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=login&account={urllib.parse.quote(data['user'])}&passwd={urllib.parse.quote(data['password'])}"
            sid = None
            try:
                res = requests.get(url, timeout=6, verify=False)
                body = res.json() if res.status_code == 200 else {}
                if res.status_code == 200 and body.get('success'):
                    sid = body.get('data', {}).get('sid')
                    return {"status": "success", "message": "Synology DSM Authenticated."}
                return {"status": "error", "detail": "Invalid Credentials or Host Unreachable"}
            finally:
                if sid:
                    try:
                        requests.get(f"{base_url}/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=logout&_sid={sid}", timeout=3, verify=False)
                    except Exception:
                        pass

        elif plugin == "qnap":
            base_url = ensure_url(data['ip'], 8080)
            encoded_user = urllib.parse.quote(data['user'])
            b64_pwd = base64.b64encode(data['password'].encode()).decode()
            success = False
            for test_path in ["authLogin.cgi", "filemanager/wfm2Login.cgi"]:
                for pwd_payload in [urllib.parse.quote(data['password']), urllib.parse.quote(b64_pwd)]:
                    try:
                        res = requests.get(f"{base_url}/cgi-bin/{test_path}?user={encoded_user}&pwd={pwd_payload}", timeout=6, verify=False)
                        if res.status_code == 200 and ('status="1"' in res.text or ('authPassed' in res.text and '<![CDATA[1]]' in res.text)):
                            success = True
                            break
                    except Exception:
                        pass
                if success:
                    break
            if success:
                return {"status": "success", "message": "QNAP QTS Authenticated."}
            return {"status": "error", "detail": "Invalid Credentials or Host Unreachable"}

        elif plugin == "plex":
            url = ensure_url(data['url'], 32400)
            res = requests.get(f"{url}/status/sessions?X-Plex-Token={data['token']}", headers={"Accept": "application/json"}, timeout=6, verify=False)
            if res.status_code == 200:
                return {"status": "success", "message": "Plex Authenticated."}
            return {"status": "error", "detail": f"HTTP {res.status_code}"}

    except Exception as e:
        logging.error(f"Plugin connection test failed: {e}")
        return {"status": "error", "detail": f"Connection Failed: {str(e)}"}

    return {"status": "error", "detail": "Unknown plugin or validation failed."}


@app.post("/api/setup/discover", dependencies=[Depends(verify_admin)])
def run_infrastructure_discovery(payload: DiscoverPayload):
    instances: List[Dict[str, Any]] = []
    if payload.instances is not None:
        for idx, inst in enumerate(payload.instances):
            ptype = inst.get("plugin_type", "")
            if ptype not in PLUGIN_META:
                continue
            instances.append({
                "id": inst.get("id") or f"inst_{uuid.uuid4().hex[:8]}",
                "plugin_type": ptype,
                "label": inst.get("label") or PLUGIN_META[ptype]["label"],
                "is_legacy": bool(inst.get("is_legacy", False)),
                "data": inst.get("data") or {},
            })
    elif payload.plugins:
        for ptype, pdata in payload.plugins.items():
            if ptype in PLUGIN_META:
                instances.append({
                    "id": f"legacy_{ptype}",
                    "plugin_type": ptype,
                    "label": PLUGIN_META[ptype]["label"],
                    "is_legacy": True,
                    "data": pdata or {},
                })

    discovered, stacks, errors = _perform_discovery(instances)
    return {"status": "success", "discovered": discovered, "proposed_stacks": stacks, "errors": errors}


@app.post("/api/setup/finalize", dependencies=[Depends(verify_admin)])
def finalize_setup(payload: SetupPayload):
    conn = get_db_conn()
    try:
        wan_uid = "mnl_wan_primary"
        wan_exists = conn.execute("SELECT 1 FROM monitored_targets WHERE uid=?", (wan_uid,)).fetchone()
        if wan_exists:
            conn.execute("UPDATE monitored_targets SET name=?, target_address=? WHERE uid=?", (payload.wan_name or "WAN Gateway", payload.wan_target, wan_uid))
        else:
            conn.execute(
                "INSERT INTO monitored_targets (uid, name, entity_type, target_address, is_enabled, cooldown_interval, location) VALUES (?, ?, 'network', ?, 1, 600, 'WAN')",
                (wan_uid, payload.wan_name or "WAN Gateway", payload.wan_target),
            )

        clean_priorities = [p for p in payload.hud_priorities if isinstance(p, str) and p.strip()]
        conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('hud_priorities', ?)", (",".join(clean_priorities[:2]),))

        if payload.primary_host_uid:
            conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('primary_host_uid', ?)", (payload.primary_host_uid.strip(),))

        if payload.report_timezone and payload.report_timezone.strip():
            rc_row = conn.execute("SELECT value FROM sys_settings WHERE key='report_config'").fetchone()
            rc = _parse_report_config(rc_row[0] if rc_row else None)
            rc["timezone"] = payload.report_timezone.strip()
            rc = _validate_report_config(rc)
            conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('report_config', ?)", (json.dumps(rc),))

        # Multi-instance setup payload
        if payload.instances is not None:
            for inst in payload.instances:
                ptype = inst.get("plugin_type", "")
                if ptype not in PLUGIN_META:
                    continue
                inst_id = (inst.get("id") or f"inst_{uuid.uuid4().hex[:8]}").strip()
                label = (inst.get("label") or PLUGIN_META[ptype]["label"]).strip()
                is_legacy = 1 if inst.get("is_legacy") else 0
                enc_cfg = _encrypt_config_dict(ptype, inst.get("data") or {})
                conn.execute(
                    "INSERT OR REPLACE INTO integrations (id, plugin_type, label, config_json, is_legacy) VALUES (?, ?, ?, ?, ?)",
                    (inst_id, ptype, label, json.dumps(enc_cfg), is_legacy),
                )
        elif payload.plugins:
            # Backward-compatible flat plugins map
            grouped: Dict[str, Dict[str, Any]] = defaultdict(dict)
            for k, v in payload.plugins.items():
                for ptype in PLUGIN_META:
                    prefix = f"{ptype}_"
                    if k.startswith(prefix):
                        grouped[ptype][k[len(prefix):]] = v
                        break
            for ptype, pdata in grouped.items():
                inst_id = f"legacy_{ptype}"
                row = conn.execute("SELECT config_json FROM integrations WHERE id=?", (inst_id,)).fetchone()
                existing_enc = json.loads(row[0]) if row else {}
                enc_cfg = _encrypt_config_dict(ptype, pdata, existing_enc)
                primary_field = PLUGIN_META[ptype]["primary"]
                if enc_cfg.get(primary_field):
                    conn.execute(
                        "INSERT OR REPLACE INTO integrations (id, plugin_type, label, config_json, is_legacy) VALUES (?, ?, ?, ?, 1)",
                        (inst_id, ptype, PLUGIN_META[ptype]["label"], json.dumps(enc_cfg)),
                    )

        # Notifications
        for k, v in (payload.notifications or {}).items():
            db_key = f"notify_{k}"
            if v is None:
                continue
            val_str = str(v).strip()
            if val_str == "********":
                continue
            if val_str == "":
                conn.execute("DELETE FROM sys_settings WHERE key=?", (db_key,))
            else:
                final_val = encrypt_secret(val_str) if _is_secret_key(k) else val_str
                conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES (?, ?)", (db_key, final_val))

        # Discovered targets
        for target in payload.discovered_targets or []:
            t_uid = target['uid']
            conn.execute("DELETE FROM ignored_targets WHERE uid=?", (t_uid,))
            conn.execute(
                '''INSERT OR IGNORE INTO monitored_targets
                   (uid, name, entity_type, is_enabled, location, parent_uid, stack_group, integration_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                (
                    t_uid,
                    target['name'],
                    target['type'],
                    target.get('is_enabled', 1),
                    target.get('location', 'Local'),
                    target.get('parent_uid', ''),
                    target.get('stack_group', ''),
                    target.get('integration_id', ''),
                ),
            )

        conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('is_setup_complete', '1')")
        conn.commit()
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Failed to finalize setup: {e}")
        raise HTTPException(status_code=500, detail="Database error during finalization.")
    finally:
        conn.close()
    return {"status": "success"}


# ==========================================
# PUBLIC & DASHBOARD ENDPOINTS
# ==========================================
@app.get("/api/live")
def live_data(authorization: str = Header(None)):
    try:
        is_admin = False
        if authorization:
            verify_admin(authorization)
            is_admin = True

        conn = get_db_conn(row_factory=True)
        try:
            cursor = conn.cursor()

            is_setup = cursor.execute('SELECT value FROM sys_settings WHERE key="is_setup_complete"').fetchone()
            if not is_setup or is_setup['value'] == '0':
                return {"status": "success", "is_setup_complete": False}

            cursor.execute('''
                SELECT t.uid, t.name AS entity_name, t.entity_type, t.is_enabled, t.down_since, t.target_address, t.port,
                       t.cooldown_interval, t.cpu_threshold, t.mem_threshold, t.location, t.parent_uid, t.stack_group, t.integration_id,
                       m.status, m.cpu_usage, m.mem_used, m.mem_total, m.disk_used, m.disk_total, m.ping_ms, m.packet_loss, m.jitter_ms, m.net_in, m.net_out
                FROM monitored_targets t
                LEFT JOIN latest_metrics m ON m.uid = t.uid
                ORDER BY CASE t.entity_type WHEN 'network' THEN 1 WHEN 'host' THEN 2 WHEN 'storage' THEN 3 WHEN 'lxc' THEN 4 WHEN 'vm' THEN 5 WHEN 'app' THEN 6 WHEN 'http' THEN 7 WHEN 'game' THEN 8 ELSE 9 END, LOWER(t.name) ASC
            ''')
            targets = []
            for r in cursor.fetchall():
                item = dict(r)
                if not is_admin:
                    item["target_address"] = ""
                    item["port"] = 0
                targets.append(item)

            safe_keys = ['global_mute', 'hud_priorities', 'is_setup_complete', 'host_uptime', 'host_uptimes', 'primary_host_uid']
            placeholders = ','.join(['?'] * len(safe_keys))
            cursor.execute(f'SELECT key, value FROM sys_settings WHERE key IN ({placeholders})', safe_keys)
            settings = {r['key']: r['value'] for r in cursor.fetchall()}

            active_plugins = sorted({r['plugin_type'] for r in cursor.execute('SELECT DISTINCT plugin_type FROM integrations').fetchall()})

            pihole = {}
            try:
                r = cursor.execute('SELECT * FROM pihole_stats LIMIT 1').fetchone()
                if r:
                    pihole = dict(r)
            except Exception as e:
                logging.warning(f"Could not load pihole stats for live feed: {e}")

            sparklines: Dict[str, Dict[str, List[float]]] = {}
            try:
                cursor.execute('''SELECT uid, ping_ms, cpu_usage FROM metrics WHERE timestamp >= datetime('now', '-10 minutes') ORDER BY timestamp ASC''')
                for r in cursor.fetchall():
                    key = r['uid']
                    if key not in sparklines:
                        sparklines[key] = {'ping': [], 'cpu': []}
                    sparklines[key]['ping'].append(r['ping_ms'] or 0)
                    sparklines[key]['cpu'].append(r['cpu_usage'] or 0)
                for k in sparklines:
                    sparklines[k]['ping'] = sparklines[k]['ping'][-60:]
                    sparklines[k]['cpu'] = sparklines[k]['cpu'][-60:]
            except Exception as e:
                logging.warning(f"Could not load sparkline data: {e}")

            wan_history = sparklines.get("mnl_wan_primary", {}).get('ping', [])
        finally:
            conn.close()

        return {
            "status": "success",
            "is_setup_complete": True,
            "server_time": time.time(),
            "data": targets,
            "settings": settings,
            "active_plugins": active_plugins,
            "pihole": pihole,
            "wan_history": wan_history,
            "sparklines": sparklines,
        }
    except HTTPException as e:
        return JSONResponse(status_code=e.status_code, content={"status": "error", "detail": e.detail})
    except Exception as e:
        logging.error(f"Live data fetch error: {e}")
        return JSONResponse(status_code=500, content={"status": "error", "message": "Internal Server Error"})


# ==========================================
# SECURE ADMIN MULTI-INSTANCE & CONFIG ENDPOINTS
# ==========================================
@app.get("/api/admin/integrations", dependencies=[Depends(verify_admin)])
def list_integrations():
    conn = get_db_conn(row_factory=True)
    try:
        inst_rows = conn.execute("SELECT id, plugin_type, label, config_json, is_legacy FROM integrations ORDER BY created_at ASC, label ASC").fetchall()
        instances = []
        for r in inst_rows:
            try:
                raw_cfg = json.loads(r["config_json"])
            except Exception:
                raw_cfg = {}
            instances.append({
                "id": r["id"],
                "plugin_type": r["plugin_type"],
                "label": r["label"],
                "is_legacy": bool(r["is_legacy"]),
                "data": _mask_config_dict(raw_cfg),
            })

        settings = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM sys_settings WHERE key LIKE 'notify_%' OR key IN ('report_config', 'primary_host_uid')").fetchall()}
        notifications = {
            "telegram_token": "********" if settings.get("notify_telegram_token") else "",
            "telegram_chat_id": settings.get("notify_telegram_chat_id", ""),
            "discord_webhook_url": "********" if settings.get("notify_discord_webhook_url") else "",
        }
        return {
            "status": "success",
            "instances": instances,
            "notifications": notifications,
            "report_config": _parse_report_config(settings.get("report_config")),
            "primary_host_uid": settings.get("primary_host_uid", ""),
        }
    except Exception as e:
        logging.error(f"Failed to list integrations: {e}")
        raise HTTPException(status_code=500, detail="Database error loading integrations.")
    finally:
        conn.close()


@app.post("/api/admin/integrations", dependencies=[Depends(verify_admin)])
def create_integration(payload: IntegrationCreate):
    if payload.plugin_type not in PLUGIN_META:
        raise HTTPException(status_code=400, detail=f"Unsupported integration type: '{payload.plugin_type}'.")

    primary_field = PLUGIN_META[payload.plugin_type]["primary"]
    if not str((payload.data or {}).get(primary_field, "")).strip():
        raise HTTPException(status_code=400, detail=f"Field '{primary_field}' is required.")

    inst_id = f"inst_{uuid.uuid4().hex[:8]}"
    label = (payload.label or PLUGIN_META[payload.plugin_type]["label"]).strip()
    enc_cfg = _encrypt_config_dict(payload.plugin_type, payload.data)

    conn = get_db_conn()
    try:
        conn.execute(
            "INSERT INTO integrations (id, plugin_type, label, config_json, is_legacy) VALUES (?, ?, ?, ?, 0)",
            (inst_id, payload.plugin_type, label, json.dumps(enc_cfg)),
        )
        conn.commit()
    except Exception as e:
        logging.error(f"Failed to create integration: {e}")
        raise HTTPException(status_code=500, detail="Database error creating integration.")
    finally:
        conn.close()
    return {"status": "success", "id": inst_id}


@app.put("/api/admin/integrations/{inst_id}", dependencies=[Depends(verify_admin)])
def update_integration(inst_id: str, payload: IntegrationUpdate):
    conn = get_db_conn(row_factory=True)
    try:
        row = conn.execute("SELECT plugin_type, label, config_json FROM integrations WHERE id=?", (inst_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Integration not found.")

        ptype = row["plugin_type"]
        existing_enc = json.loads(row["config_json"])
        enc_cfg = _encrypt_config_dict(ptype, payload.data, existing_enc)
        primary_field = PLUGIN_META[ptype]["primary"]
        if not enc_cfg.get(primary_field):
            raise HTTPException(status_code=400, detail=f"Field '{primary_field}' is required.")

        new_label = (payload.label or row["label"]).strip()
        conn.execute("UPDATE integrations SET label=?, config_json=? WHERE id=?", (new_label, json.dumps(enc_cfg), inst_id))
        conn.commit()
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Failed to update integration {inst_id}: {e}")
        raise HTTPException(status_code=500, detail="Database error updating integration.")
    finally:
        conn.close()
    return {"status": "success"}


@app.delete("/api/admin/integrations/{inst_id}", dependencies=[Depends(verify_admin)])
def delete_integration(inst_id: str, delete_targets: bool = Query(True)):
    conn = get_db_conn(row_factory=True)
    try:
        row = conn.execute("SELECT plugin_type, is_legacy FROM integrations WHERE id=?", (inst_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Integration not found.")

        conn.execute("DELETE FROM integrations WHERE id=?", (inst_id,))
        if row["is_legacy"]:
            conn.execute("DELETE FROM sys_settings WHERE key LIKE ?", (f"plugin_{row['plugin_type']}_%",))

        if delete_targets:
            t_uids = [r["uid"] for r in conn.execute("SELECT uid FROM monitored_targets WHERE integration_id=?", (inst_id,)).fetchall()]
            for t_uid in t_uids:
                conn.execute("DELETE FROM monitored_targets WHERE uid=?", (t_uid,))
                conn.execute("DELETE FROM metrics WHERE uid=?", (t_uid,))
                conn.execute("DELETE FROM latest_metrics WHERE uid=?", (t_uid,))
                conn.execute("DELETE FROM alert_state WHERE uid=? OR uid LIKE ?", (t_uid, f"{t_uid}_%"))
                conn.execute("UPDATE sys_settings SET value='' WHERE key='primary_host_uid' AND value=?", (t_uid,))

        conn.commit()
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Failed to delete integration {inst_id}: {e}")
        raise HTTPException(status_code=500, detail="Database error deleting integration.")
    finally:
        conn.close()
    return {"status": "success"}


@app.post("/api/admin/notifications", dependencies=[Depends(verify_admin)])
def save_notifications(payload: NotificationsUpdate):
    conn = get_db_conn()
    try:
        fields = {
            "notify_telegram_token": (payload.telegram_token, True),
            "notify_telegram_chat_id": (payload.telegram_chat_id, False),
            "notify_discord_webhook_url": (payload.discord_webhook_url, True),
        }
        for db_key, (raw_val, is_sec) in fields.items():
            if raw_val is None:
                continue
            val_str = str(raw_val).strip()
            if val_str == "********":
                continue
            if val_str == "":
                conn.execute("DELETE FROM sys_settings WHERE key=?", (db_key,))
            else:
                conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES (?, ?)", (db_key, encrypt_secret(val_str) if is_sec else val_str))
        conn.commit()
    except Exception as e:
        logging.error(f"Failed to save notifications: {e}")
        raise HTTPException(status_code=500, detail="Database error saving notifications.")
    finally:
        conn.close()
    return {"status": "success"}


@app.get("/api/admin/config", dependencies=[Depends(verify_admin)])
def get_integrations_compat():
    """Backward-compatible config endpoint delegating to list_integrations."""
    res = list_integrations()
    safe_data: Dict[str, str] = {}
    for inst in res["instances"]:
        if inst["is_legacy"]:
            for k, v in inst["data"].items():
                safe_data[f"plugin_{inst['plugin_type']}_{k}"] = v
    safe_data["notify_telegram_token"] = res["notifications"]["telegram_token"]
    safe_data["notify_telegram_chat_id"] = res["notifications"]["telegram_chat_id"]
    safe_data["notify_discord_webhook_url"] = res["notifications"]["discord_webhook_url"]
    return {**res, "data": safe_data}


@app.get("/api/admin/events", dependencies=[Depends(verify_admin)])
def get_audit_logs():
    conn = get_db_conn(row_factory=True)
    try:
        logs = [dict(r) for r in conn.execute('SELECT id, timestamp, entity_name, event_type, message FROM event_logs ORDER BY timestamp DESC, id DESC LIMIT 50').fetchall()]
    except Exception as e:
        logging.error(f"Failed to fetch audit logs: {e}")
        logs = []
    finally:
        conn.close()
    return {"status": "success", "data": logs}


@app.post("/api/admin/targets", dependencies=[Depends(verify_admin)])
def add_admin_target(payload: TargetCreate):
    addr = (payload.target_address or "").strip()
    if payload.entity_type == "http" and addr:
        try:
            ensure_url(addr)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    new_uid = f"mnl_{uuid.uuid4().hex[:12]}"
    conn = get_db_conn()
    try:
        stack_group = (payload.stack_group or "").strip()
        parent_uid = (payload.parent_uid or "").strip()
        if parent_uid and not stack_group:
            p_row = conn.execute("SELECT name FROM monitored_targets WHERE uid=?", (parent_uid,)).fetchone()
            if p_row:
                stack_group = p_row[0]

        conn.execute(
            '''INSERT INTO monitored_targets
               (uid, name, entity_type, target_address, port, is_enabled, down_since, cooldown_interval, location, parent_uid, stack_group, integration_id)
               VALUES (?, ?, ?, ?, ?, 1, 0.0, ?, ?, ?, ?, '')''',
            (new_uid, payload.name.strip(), payload.entity_type, addr, payload.port or 0, payload.cooldown_interval or 3600, (payload.location or "Local").strip(), parent_uid, stack_group),
        )
        conn.commit()
    except Exception as e:
        logging.error(f"Failed to add target: {e}")
        raise HTTPException(status_code=500, detail="Database error adding target.")
    finally:
        conn.close()
    return {"status": "success", "uid": new_uid}


@app.put("/api/admin/targets", dependencies=[Depends(verify_admin)])
def edit_admin_target(payload: TargetUpdate):
    conn = get_db_conn()
    try:
        stack_group = (payload.stack_group or "").strip()
        parent_uid = (payload.parent_uid or "").strip()
        if parent_uid and not stack_group:
            p_row = conn.execute("SELECT name FROM monitored_targets WHERE uid=?", (parent_uid,)).fetchone()
            if p_row:
                stack_group = p_row[0]
        elif not parent_uid:
            stack_group = ""

        conn.execute(
            '''UPDATE monitored_targets
               SET name=?, target_address=?, port=?, cooldown_interval=?, cpu_threshold=?, mem_threshold=?, location=?, parent_uid=?, stack_group=?
               WHERE uid=?''',
            (
                payload.name.strip(),
                (payload.target_address or "").strip(),
                payload.port or 0,
                payload.cooldown_interval or 3600,
                payload.cpu_threshold if payload.cpu_threshold is not None else 90.0,
                payload.mem_threshold if payload.mem_threshold is not None else 90.0,
                (payload.location or "Local").strip(),
                parent_uid,
                stack_group,
                payload.uid,
            ),
        )
        conn.execute('UPDATE latest_metrics SET entity_name=? WHERE uid=?', (payload.name.strip(), payload.uid))
        conn.commit()
    except Exception as e:
        logging.error(f"Failed to edit target: {e}")
        raise HTTPException(status_code=500, detail="Database error editing target.")
    finally:
        conn.close()
    return {"status": "success"}


@app.delete("/api/admin/targets", dependencies=[Depends(verify_admin)])
def delete_admin_target(payload: TargetAction):
    conn = get_db_conn()
    try:
        conn.execute('DELETE FROM monitored_targets WHERE uid = ?', (payload.uid,))
        conn.execute('DELETE FROM metrics WHERE uid = ?', (payload.uid,))
        conn.execute('DELETE FROM latest_metrics WHERE uid = ?', (payload.uid,))
        conn.execute('DELETE FROM alert_state WHERE uid = ? OR uid LIKE ?', (payload.uid, f"{payload.uid}_%"))
        if not payload.uid.startswith("mnl_"):
            conn.execute('INSERT OR IGNORE INTO ignored_targets (uid) VALUES (?)', (payload.uid,))
        conn.execute("UPDATE sys_settings SET value='' WHERE key='primary_host_uid' AND value=?", (payload.uid,))
        conn.commit()
    except Exception as e:
        logging.error(f"Failed to delete target: {e}")
        raise HTTPException(status_code=500, detail="Database error deleting target.")
    finally:
        conn.close()
    return {"status": "success"}


@app.post("/api/admin/toggle", dependencies=[Depends(verify_admin)])
def toggle_target(payload: TargetAction):
    conn = get_db_conn()
    try:
        row = conn.execute('SELECT is_enabled FROM monitored_targets WHERE uid = ?', (payload.uid,)).fetchone()
        if row:
            new_state = 0 if row[0] == 1 else 1
            conn.execute('UPDATE monitored_targets SET is_enabled = ?, down_since = 0.0 WHERE uid = ?', (new_state, payload.uid))
            if new_state == 0:
                conn.execute('DELETE FROM alert_state WHERE uid = ? OR uid LIKE ?', (payload.uid, f"{payload.uid}_%"))
            conn.commit()
            return {"status": "success", "new_state": new_state}
    except Exception as e:
        logging.error(f"Failed to toggle target state: {e}")
        raise HTTPException(status_code=500, detail="Database error toggling target.")
    finally:
        conn.close()
    raise HTTPException(status_code=404, detail="Target not found")


@app.post("/api/admin/force-poll", dependencies=[Depends(verify_admin)])
def force_poll():
    conn = get_db_conn()
    try:
        conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('force_poll', '1')")
        conn.commit()
    except Exception as e:
        logging.error(f"Failed to set force_poll: {e}")
        raise HTTPException(status_code=500, detail="Database error asserting poll flag.")
    finally:
        conn.close()
    return {"status": "success"}


@app.post("/api/admin/trigger-report", dependencies=[Depends(verify_admin)])
def trigger_report():
    conn = get_db_conn()
    try:
        conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('trigger_report', '1')")
        conn.commit()
    except Exception as e:
        logging.error(f"Failed to trigger report: {e}")
        raise HTTPException(status_code=500, detail="Database error triggering report.")
    finally:
        conn.close()
    return {"status": "success"}


@app.post("/api/admin/sys-settings", dependencies=[Depends(verify_admin)])
def update_sys_settings(payload: SysSettingsUpdate):
    conn = get_db_conn()
    try:
        if payload.global_mute is not None:
            conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('global_mute', ?)", (str(payload.global_mute),))
        if payload.hud_priorities is not None:
            clean_priorities = [p.strip() for p in payload.hud_priorities if isinstance(p, str) and p.strip()]
            conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('hud_priorities', ?)", (",".join(clean_priorities[:2]),))
        if payload.primary_host_uid is not None:
            conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('primary_host_uid', ?)", (payload.primary_host_uid.strip(),))
        if payload.report_config is not None:
            validated_cfg = _validate_report_config(payload.report_config)
            conn.execute("INSERT OR REPLACE INTO sys_settings (key, value) VALUES ('report_config', ?)", (json.dumps(validated_cfg),))
        conn.commit()
    except HTTPException:
        raise
    except Exception as e:
        logging.error(f"Failed to update sys settings: {e}")
        raise HTTPException(status_code=500, detail="Database error updating settings.")
    finally:
        conn.close()
    return {"status": "success"}


@app.post("/api/admin/scan-devices", dependencies=[Depends(verify_admin)])
def admin_scan_devices():
    conn = get_db_conn(row_factory=True)
    try:
        inst_rows = conn.execute("SELECT id, plugin_type, label, config_json, is_legacy FROM integrations").fetchall()
        instances = []
        for r in inst_rows:
            try:
                dec_cfg = _decrypt_config_dict(json.loads(r["config_json"]))
            except Exception:
                dec_cfg = {}
            instances.append({
                "id": r["id"],
                "plugin_type": r["plugin_type"],
                "label": r["label"],
                "is_legacy": bool(r["is_legacy"]),
                "data": dec_cfg,
            })

        discovered, proposed_stacks, errors = _perform_discovery(instances)

        existing_uids = {r['uid'] for r in conn.execute("SELECT uid FROM monitored_targets").fetchall()}
        ignored_uids = {r['uid'] for r in conn.execute("SELECT uid FROM ignored_targets").fetchall()}
        new_targets = [d for d in discovered if d['uid'] not in existing_uids and d['uid'] not in ignored_uids]

        added_count = 0
        for t in new_targets:
            parent_uid = t.get('parent_uid', '')
            stack_group = t.get('stack_group', '')
            if not parent_uid:
                for stack in proposed_stacks:
                    if stack['child']['uid'] == t['uid']:
                        parent_uid = stack['parent']['uid']
                        stack_group = stack['parent']['name']
                        break

            conn.execute(
                '''INSERT INTO monitored_targets
                   (uid, name, entity_type, is_enabled, location, parent_uid, stack_group, integration_id)
                   VALUES (?, ?, ?, 1, 'Local', ?, ?, ?)''',
                (t['uid'], t['name'], t['type'], parent_uid, stack_group, t.get('integration_id', '')),
            )
            added_count += 1

        conn.commit()
    except Exception as e:
        logging.error(f"Admin scan devices failed: {e}")
        raise HTTPException(status_code=500, detail="Database/Scan execution failed.")
    finally:
        conn.close()

    return {"status": "success", "added_count": added_count, "errors": errors}


# ==========================================
# WEB UI ROUTES
# ==========================================
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
def serve_dashboard():
    return FileResponse("static/index.html")


@app.get("/setup")
def serve_setup():
    return FileResponse("static/setup.html")


@app.get("/admin")
def serve_admin():
    return FileResponse("static/admin.html")

    


    
    

    

    
    
      

    


    

    




    