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

import time
import sqlite3
import subprocess
import socket
import requests
import os
import json
import datetime
import urllib3
import re
import base64
import urllib.parse
import xml.etree.ElementTree as ET
import logging
import threading
from zoneinfo import ZoneInfo
from concurrent.futures import ThreadPoolExecutor, as_completed
from proxmoxer import ProxmoxAPI
from cryptography.fernet import Fernet
from dotenv import load_dotenv

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

load_dotenv()
DB_NAME = os.getenv('DB_NAME', 'data/metrics.db')
KEY_FILE = os.path.join(os.path.dirname(DB_NAME) or ".", ".secret.key")

# In-memory state & per-instance session caches (keyed by integration_id)
ALERT_STATE = {}
ALERT_STATE_LOADED = False
PLUGIN_ERROR_STATE = {}
PTERO_LIMITS_CACHE = {}
SENT_REPORTS = set()

STATE_LOCK = threading.Lock()
PIHOLE_SESSIONS = {}
ESXI_SESSIONS = {}
SYNOLOGY_SESSIONS = {}
QNAP_SESSIONS = {}

GAME_ESCALATION_TIME = 86400
GAME_ESCALATION_COOLDOWN = 86400
POLL_INTERVAL = 10

DEFAULT_REPORT_CONFIG = {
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


# ==========================================
# HELPER FUNCTIONS & SECURITY
# ==========================================
def get_db_conn(row_factory=False):
    conn = sqlite3.connect(DB_NAME, timeout=15)
    conn.execute('PRAGMA busy_timeout=15000;')
    conn.execute('PRAGMA synchronous=NORMAL;')
    if row_factory:
        conn.row_factory = sqlite3.Row
    return conn


def ensure_url(url: str, default_port: int = 80) -> str:
    """Ensures URLs strictly use http:// or https:// and rejects unsafe schemes."""
    if not url:
        return ""
    url = url.strip().rstrip('/')
    if "://" in url:
        scheme = url.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            return ""
        return url
    if ":" not in url:
        return f"http://{url}:{default_port}"
    return f"http://{url}"


def parse_nas_input(user_input: str, default_port: int) -> str:
    return ensure_url(user_input, default_port)


def _is_secret_key(key: str) -> bool:
    k = key.lower()
    return any(x in k for x in ['secret', 'password', 'token', 'webhook']) and 'token_id' not in k


def _uid_tag(inst_id: str, is_legacy: bool) -> str:
    if is_legacy:
        return ""
    clean = re.sub(r'[^a-zA-Z0-9]', '', inst_id or '')
    return (clean[-6:] if len(clean) >= 6 else clean or "inst") + "_"


def get_encryption_key(settings: dict) -> str:
    env_key = os.getenv("HACKNET_SECRET_KEY")
    if env_key:
        return env_key.strip()
    try:
        if os.path.exists(KEY_FILE):
            with open(KEY_FILE, "r", encoding="utf-8") as f:
                val = f.read().strip()
                if val:
                    return val
    except Exception as e:
        logging.error(f"Failed to read key file: {e}")
    return (settings.get('sys_encryption_key') or '').strip()


def decrypt_secret(cipher_text: str, key: str) -> str:
    if not cipher_text or cipher_text == "********":
        return ""
    if not key:
        return cipher_text
    try:
        return Fernet(key.encode()).decrypt(cipher_text.encode()).decode()
    except Exception as e:
        logging.debug(f"Decryption fallback used: {e}")
        return cipher_text


def decrypt_config_dict(cfg: dict, enc_key: str) -> dict:
    out = {}
    for k, v in (cfg or {}).items():
        val = str(v or "")
        out[k] = decrypt_secret(val, enc_key) if (_is_secret_key(k) and val) else val
    return out


def format_time_delta(seconds):
    days, seconds = divmod(max(0, int(seconds)), 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0:
        parts.append(f"{minutes}m")
    return " ".join(parts) if parts else "0m"


def get_report_config(settings: dict) -> dict:
    cfg = {
        "enabled": DEFAULT_REPORT_CONFIG["enabled"],
        "timezone": DEFAULT_REPORT_CONFIG["timezone"],
        "times": list(DEFAULT_REPORT_CONFIG["times"]),
        "sections": dict(DEFAULT_REPORT_CONFIG["sections"]),
    }
    raw = settings.get("report_config")
    if not raw:
        return cfg
    try:
        loaded = json.loads(raw)
        if isinstance(loaded, dict):
            if isinstance(loaded.get("enabled"), bool):
                cfg["enabled"] = loaded["enabled"]
            if isinstance(loaded.get("timezone"), str) and loaded["timezone"].strip():
                cfg["timezone"] = loaded["timezone"].strip()
            if isinstance(loaded.get("times"), list):
                cfg["times"] = [t for t in loaded["times"] if isinstance(t, str) and re.match(r'^([01]\d|2[0-3]):[0-5]\d$', t)]
            if isinstance(loaded.get("sections"), dict):
                for k in cfg["sections"]:
                    if isinstance(loaded["sections"].get(k), bool):
                        cfg["sections"][k] = loaded["sections"][k]
    except Exception as e:
        logging.warning(f"Failed to parse report_config: {e}")
    return cfg


def get_tz_now(tz_name: str) -> datetime.datetime:
    try:
        return datetime.datetime.now(ZoneInfo(tz_name))
    except Exception:
        return datetime.datetime.now(datetime.timezone.utc)


def load_alert_state():
    global ALERT_STATE_LOADED
    if ALERT_STATE_LOADED:
        return
    try:
        conn = get_db_conn()
        try:
            rows = conn.execute("SELECT uid, is_alerting, first_alert_time, last_alert_time, count FROM alert_state").fetchall()
            for r in rows:
                ALERT_STATE[r[0]] = {
                    'is_alerting': bool(r[1]),
                    'first_alert_time': r[2] or 0.0,
                    'last_alert_time': r[3] or 0.0,
                    'count': r[4] or 0,
                }
            ALERT_STATE_LOADED = True
        finally:
            conn.close()
    except sqlite3.OperationalError:
        pass
    except Exception as e:
        logging.error(f"Failed to load persisted alert_state: {e}")


def log_event(entity_name, event_type, message, db_conn=None):
    try:
        if db_conn:
            db_conn.execute('INSERT INTO event_logs (entity_name, event_type, message) VALUES (?, ?, ?)', (entity_name, event_type, message))
        else:
            conn = get_db_conn()
            try:
                conn.execute('INSERT INTO event_logs (entity_name, event_type, message) VALUES (?, ?, ?)', (entity_name, event_type, message))
                conn.commit()
            finally:
                conn.close()
    except Exception as e:
        logging.error(f"Failed to log event for {entity_name}: {e}")


def send_notification_sync(message, settings):
    enc_key = get_encryption_key(settings)
    tg_token = decrypt_secret(settings.get('notify_telegram_token'), enc_key)
    tg_chat = settings.get('notify_telegram_chat_id')
    discord_url = decrypt_secret(settings.get('notify_discord_webhook_url'), enc_key)

    if not tg_token and not discord_url:
        return True

    success = False
    permanent_failure = False

    if tg_token and tg_chat:
        try:
            tg_msg = message if len(message) <= 4000 else message[:3980] + "\n<i>...(truncated)</i>"
            r = requests.post(
                f"https://api.telegram.org/bot{tg_token}/sendMessage",
                json={"chat_id": tg_chat, "text": tg_msg, "parse_mode": "HTML"},
                timeout=6,
            )
            if r.status_code == 200:
                success = True
            elif 400 <= r.status_code < 500 and r.status_code != 429:
                permanent_failure = True
        except Exception as e:
            logging.warning(f"Telegram dispatch failed: {e}")

    if discord_url:
        try:
            discord_msg = (
                message.replace('<b>', '**').replace('</b>', '**')
                .replace('<i>', '*').replace('</i>', '*')
                .replace('<br>', '\n')
            )
            if len(discord_msg) > 1980:
                discord_msg = discord_msg[:1950] + "\n*(truncated)*"
            r = requests.post(discord_url, json={"content": discord_msg}, timeout=6)
            if r.status_code in [200, 204]:
                success = True
            elif 400 <= r.status_code < 500 and r.status_code != 429:
                permanent_failure = True
        except Exception as e:
            logging.warning(f"Discord dispatch failed: {e}")

    return success or permanent_failure


def flush_notification_queue(settings):
    try:
        conn = get_db_conn(row_factory=True)
        try:
            rows = conn.execute("SELECT id, message FROM notification_queue ORDER BY id ASC LIMIT 10").fetchall()
            for r in rows:
                if send_notification_sync(r['message'], settings):
                    conn.execute("DELETE FROM notification_queue WHERE id=?", (r['id'],))
                else:
                    break
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        logging.error(f"Failed to flush notification queue: {e}")


def get_settings():
    try:
        conn = get_db_conn(row_factory=True)
        try:
            rows = conn.execute("SELECT key, value FROM sys_settings").fetchall()
            return {r['key']: r['value'] for r in rows}
        finally:
            conn.close()
    except sqlite3.OperationalError:
        return {}
    except Exception as e:
        logging.error(f"Failed to load settings: {e}")
        return {}


def _build_24h_history_section(conn, tz_name: str, wan_name: str) -> str:
    """Compiles a concise 24-hour incident summary (what went down, duration, suspected fault)."""
    try:
        events = conn.execute(
            "SELECT timestamp, entity_name, event_type, message FROM event_logs WHERE timestamp >= datetime('now', '-24 hours') ORDER BY timestamp ASC, id ASC"
        ).fetchall()
    except Exception as e:
        logging.warning(f"Could not read 24h event history: {e}")
        return ""

    if not events:
        return "\n\n📋 <b>Last 24h Incident History:</b>\n✅ No outages or critical alerts recorded."

    try:
        tz_obj = ZoneInfo(tz_name)
    except Exception:
        tz_obj = datetime.timezone.utc

    def _fmt_ts(ts_str: str) -> str:
        try:
            dt = datetime.datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
            return dt.astimezone(tz_obj).strftime("%H:%M")
        except Exception:
            return ts_str[-8:-3] if len(ts_str) >= 8 else ts_str

    def _classify_fault(entity: str, msg: str) -> str:
        m = msg.lower()
        if entity == wan_name or "wan" in entity.lower():
            return "ISP / WAN Loss"
        if "cascading impact" in m:
            return "Host Failure (Cascading)"
        if "isolated fault" in m:
            return "Isolated App/Service Crash"
        if "integration" in entity.lower() or "failed to reach" in m:
            return "API / Integration Unreachable"
        if "cpu" in m or "ram" in m or "storage" in m:
            return "Resource Threshold Spike"
        return "Node Unreachable / Shutdown"

    open_incidents = {}
    incidents = []

    for ev in events:
        entity = ev['entity_name']
        etype = ev['event_type']
        msg = ev['message'] or ''
        t_str = _fmt_ts(ev['timestamp'])

        if etype == 'CRITICAL':
            inc = {'entity': entity, 'start': t_str, 'end': None, 'duration': 'Ongoing', 'fault': _classify_fault(entity, msg)}
            open_incidents[entity] = inc
            incidents.append(inc)
        elif etype == 'RESOLVED':
            dur_match = re.search(r'\((?:Total downtime|Duration):\s*([^)]+)\)', msg)
            dur_text = dur_match.group(1) if dur_match else 'Recovered'
            if entity in open_incidents:
                open_incidents[entity]['end'] = t_str
                open_incidents[entity]['duration'] = dur_text
                del open_incidents[entity]
            else:
                incidents.append({'entity': entity, 'start': 'Prior', 'end': t_str, 'duration': dur_text, 'fault': 'Recovered from earlier outage'})

    if not incidents:
        return "\n\n📋 <b>Last 24h Incident History:</b>\n✅ No outages or critical alerts recorded."

    lines = ["\n\n📋 <b>Last 24h Incident History:</b>"]
    max_show = 12
    for inc in incidents[-max_show:]:
        span = f"{inc['start']}→{inc['end']}" if inc['end'] else f"{inc['start']}→NOW"
        icon = "🟢" if inc['end'] else "🔴"
        lines.append(f"{icon} <b>{inc['entity']}</b> ({span} | {inc['duration']})\n└ <i>Fault: {inc['fault']}</i>")

    if len(incidents) > max_show:
        lines.append(f"<i>+ {len(incidents) - max_show} earlier incident(s) in Audit Logs</i>")

    return "\n".join(lines)


def generate_full_report(title="📊 <b>HackNet Status Report</b>"):
    settings = get_settings()
    if not settings.get('notify_telegram_token') and not settings.get('notify_discord_webhook_url'):
        return

    report_cfg = get_report_config(settings)
    sections = report_cfg["sections"]
    tz_name = report_cfg["timezone"]

    try:
        conn = get_db_conn(row_factory=True)
        try:
            rows = conn.execute(
                """SELECT m.uid, m.entity_name, m.entity_type, m.status, m.ping_ms, m.cpu_usage, m.mem_used, m.mem_total,
                          t.is_enabled, t.location
                   FROM latest_metrics m
                   LEFT JOIN monitored_targets t ON m.uid = t.uid"""
            ).fetchall()

            wan_down, net_down, vm_down, lxc_down, app_down, game_down, storage_down, http_down = [], [], [], [], [], [], [], []
            vms_tot, lxc_tot, app_tot, game_tot, storage_tot, http_tot = 0, 0, 0, 0, 0, 0
            host_lines = []
            net_wan = "OFFLINE"
            wan_name = "WAN Gateway"

            for r in rows:
                uid, n, t, loc = r['uid'], r['entity_name'], r['entity_type'], (r['location'] or '')
                if r['is_enabled'] == 0 or r['status'] == 'paused':
                    continue
                is_up = (r['status'] == 'running')
                is_wan = (uid == 'mnl_wan_primary' or loc.upper() == 'WAN')

                if is_wan:
                    wan_name = n
                    if is_up:
                        net_wan = f"{(r['ping_ms'] or 0):.0f}ms"
                    else:
                        wan_down.append(n)
                elif t == 'network':
                    if not is_up:
                        net_down.append(n)
                elif t == 'host':
                    if is_up:
                        mem_pct = ((r['mem_used'] or 0) / max(r['mem_total'] or 1.0, 1.0)) * 100
                        host_lines.append(f"🟢 {n}: {(r['cpu_usage'] or 0):.1f}% CPU | {mem_pct:.1f}% RAM")
                    else:
                        host_lines.append(f"🔴 CRITICAL OFFLINE ({n})")
                elif t == 'storage':
                    storage_tot += 1
                    if not is_up:
                        storage_down.append(n)
                elif t == 'vm':
                    vms_tot += 1
                    if not is_up:
                        vm_down.append(n)
                elif t == 'lxc':
                    lxc_tot += 1
                    if not is_up:
                        lxc_down.append(n)
                elif t == 'app':
                    app_tot += 1
                    if not is_up:
                        app_down.append(n)
                elif t == 'http':
                    http_tot += 1
                    if not is_up:
                        http_down.append(n)
                elif t == 'game':
                    game_tot += 1
                    if not is_up:
                        game_down.append(n)

            history_block = _build_24h_history_section(conn, tz_name, wan_name) if sections.get("history_24h", True) else ""
        finally:
            conn.close()
    except Exception as e:
        logging.error(f"Failed to fetch data for report: {e}")
        return

    def fmt(tot, down):
        if tot == 0:
            return "⚪ N/A"
        return f"🟢 {tot - len(down)}/{tot} ONLINE" if not down else f"🔴 {tot - len(down)}/{tot} ONLINE\n└ <i>Down: {', '.join(down)}</i>"

    msg_parts = [title, ""]
    if sections.get("wan", True):
        wan_status_txt = f"🟢 ONLINE (Avg: {net_wan})" if not wan_down else f"🔴 OFFLINE ({', '.join(wan_down)})"
        msg_parts.append(f"🌐 <b>Network (WAN):</b> {wan_status_txt}")
        if net_down:
            msg_parts.append(f"└ <i>LAN Targets Down: {', '.join(net_down)}</i>")

    if sections.get("compute", True):
        if not host_lines:
            msg_parts.append("🖥️ <b>Compute Core:</b> UNCONFIGURED")
        elif len(host_lines) == 1:
            msg_parts.append(f"🖥️ <b>Compute Core:</b> {host_lines[0]}")
        else:
            msg_parts.append("🖥️ <b>Compute Core:</b>\n" + "\n".join(host_lines))

    matrix_lines = []
    if sections.get("storage", True):
        matrix_lines.append(f"💾 Storage Arrays: {fmt(storage_tot, storage_down)}")
    if sections.get("vms_lxc", True):
        matrix_lines.append(f"📦 Virtual Machines: {fmt(vms_tot, vm_down)}")
        matrix_lines.append(f"📦 LXC Containers: {fmt(lxc_tot, lxc_down)}")
    if sections.get("apps_web", True):
        matrix_lines.append(f"🔌 Services & Apps: {fmt(app_tot, app_down)}")
        matrix_lines.append(f"🌍 Web Endpoints: {fmt(http_tot, http_down)}")
    if sections.get("games", True):
        matrix_lines.append(f"🎮 Game Servers: {fmt(game_tot, game_down)}")

    if matrix_lines:
        msg_parts.append("\n<b>Infrastructure Matrix:</b>")
        msg_parts.extend(matrix_lines)

    msg = "\n".join(msg_parts) + history_block

    if not send_notification_sync(msg, settings):
        try:
            conn = get_db_conn()
            try:
                conn.execute('INSERT INTO notification_queue (message) VALUES (?)', (msg,))
                conn.commit()
            finally:
                conn.close()
        except Exception as e:
            logging.error(f"Failed to queue report notification: {e}")


def process_alert(uid, entity_name, metric, condition_met, trigger_count,
                  alert_body, recover_body, log_trigger, log_recover,
                  down_since, is_game, global_mute, cooldown_interval,
                  silent_resolve, settings, alert_updates, notification_queue, event_logs):
    key = f"{uid}_{metric}"
    if key not in ALERT_STATE:
        ALERT_STATE[key] = {'count': 0, 'is_alerting': False, 'first_alert_time': 0.0, 'last_alert_time': 0.0}
    state = ALERT_STATE[key]
    state_changed = False
    now = time.time()

    if condition_met:
        if state['count'] < trigger_count:
            state['count'] += 1
            state_changed = True

        if state['count'] >= trigger_count:
            if not state['is_alerting']:
                if not global_mute:
                    notification_queue.append(alert_body)
                event_logs.append((entity_name, 'CRITICAL', log_trigger))
                state['is_alerting'] = True
                state['first_alert_time'] = down_since if down_since > 0 else now
                state['last_alert_time'] = now
                state_changed = True
            else:
                time_active = now - state['first_alert_time']
                cooldown = GAME_ESCALATION_COOLDOWN if (is_game and time_active >= GAME_ESCALATION_TIME) else cooldown_interval
                if (now - state['last_alert_time']) > cooldown:
                    duration_str = format_time_delta(time_active)
                    duration_text = f"Down for {duration_str}" if metric == 'offline' else f"Condition active for {duration_str}"
                    if not global_mute:
                        escalation_body = alert_body.replace("🚨", "⚠️").replace("SYSTEM OUTAGE", "ESCALATION: STILL OFFLINE")
                        notification_queue.append(f"{escalation_body}\n\n<i>Note: {duration_text}</i>")
                    state['last_alert_time'] = now
                    state_changed = True
    else:
        if state['is_alerting']:
            duration_str = format_time_delta(now - state['first_alert_time'])
            duration_text = f"Total downtime: {duration_str}" if metric == 'offline' else f"Duration: {duration_str}"

            if not silent_resolve:
                if not global_mute:
                    notification_queue.append(f"{recover_body}\n\n<i>{duration_text}</i>")
                event_logs.append((entity_name, 'RESOLVED', f"{log_recover} ({duration_text})"))

            state['is_alerting'] = False
            state['first_alert_time'] = 0.0
            state['count'] = 0
            state_changed = True
        elif state['count'] > 0:
            state['count'] = 0
            state_changed = True

    if state_changed:
        alert_updates.append((key, int(state['is_alerting']), state['first_alert_time'], state['last_alert_time'], state['count']))


# ==========================================
# MULTI-INSTANCE PLUGIN ARCHITECTURE
# ==========================================
class PluginContext:
    def __init__(self, settings, cfg, ignored_uids, executor, enc_key):
        self.settings = settings
        self.cfg = cfg
        self.ignored_uids = ignored_uids
        self.executor = executor
        self.enc_key = enc_key
        self.lock = threading.Lock()
        self.seen_uids = set()
        self.metrics_batch = []
        self.new_entities = []
        self.sys_updates = []
        self.host_uptimes = {}
        self.pihole_samples = []
        self.futures = []

    def mark_seen(self, uid):
        with self.lock:
            self.seen_uids.add(uid)

    def add_metric(self, row):
        with self.lock:
            self.metrics_batch.append(row)

    def add_entity(self, row):
        with self.lock:
            self.new_entities.append(row)

    def add_host_uptime(self, h_uid: str, uptime_sec: int):
        with self.lock:
            self.host_uptimes[h_uid] = int(uptime_sec or 0)

    def add_pihole_sample(self, sample: dict):
        with self.lock:
            self.pihole_samples.append(sample)

    def add_future(self, fut):
        with self.lock:
            self.futures.append(fut)


class BasePlugin:
    def __init__(self, ctx: PluginContext, inst: dict = None):
        self.ctx = ctx
        self.inst = inst or {}
        self.inst_id = self.inst.get("id", "")
        self.label = self.inst.get("label", "")
        self.is_legacy = bool(self.inst.get("is_legacy", False))
        self.tag = _uid_tag(self.inst_id, self.is_legacy)
        self.data = self.inst.get("data") or {}

    def run(self):
        pass

    def set_plugin_error(self, err_msg: str = None):
        err_key = self.inst_id or self.__class__.__name__
        err_label = f"{self.label} Integration" if self.label else self.__class__.__name__
        with STATE_LOCK:
            if err_msg:
                if not PLUGIN_ERROR_STATE.get(err_key):
                    log_event(err_label, "CRITICAL", err_msg)
                    PLUGIN_ERROR_STATE[err_key] = True
            else:
                if PLUGIN_ERROR_STATE.get(err_key):
                    log_event(err_label, "RESOLVED", "Connection restored.")
                    PLUGIN_ERROR_STATE[err_key] = False

    def mark_offline(self, fallback_prefix: str):
        for uid, data in self.ctx.cfg.items():
            if data['enabled'] == 0:
                continue
            belongs = (data.get('integration_id') == self.inst_id) or (
                self.is_legacy and not data.get('integration_id') and uid.startswith(fallback_prefix)
            )
            if belongs:
                self.ctx.add_metric((uid, data['name'], data['type'], 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))


class PortainerPlugin(BasePlugin):
    def run(self):
        url, token = self.data.get('url', ''), self.data.get('token', '')
        if not (url and token):
            return
        safe_url = ensure_url(url, 9000)
        if not safe_url:
            return
        try:
            headers = {"X-API-Key": token}
            res_eps = requests.get(f"{safe_url}/api/endpoints", headers=headers, timeout=6, verify=False)
            res_eps.raise_for_status()
            eps = res_eps.json()
            if not isinstance(eps, list):
                raise ValueError("Invalid Portainer endpoints payload")

            for ep in eps:
                ep_id = ep['Id']
                res_conts = requests.get(f"{safe_url}/api/endpoints/{ep_id}/docker/containers/json?all=1", headers=headers, timeout=6, verify=False)
                res_conts.raise_for_status()
                for c in res_conts.json():
                    c_id = c['Id'][:8]
                    c_name = c['Names'][0].lstrip('/')
                    uid = f"dkr_{self.tag}{ep_id}_{c_id}"
                    if uid in self.ctx.ignored_uids:
                        continue

                    self.ctx.mark_seen(uid)
                    if uid not in self.ctx.cfg:
                        self.ctx.add_entity((uid, c_name, 'app', safe_url, 0, c['Id'], 'Local', '', '', self.inst_id))

                    if self.ctx.cfg.get(uid, {}).get('enabled', 1) != 0:
                        status = 'running' if c['State'] == 'running' else 'stopped'
                        self.ctx.add_metric((uid, c_name, 'app', status, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                    else:
                        self.ctx.add_metric((uid, c_name, 'app', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))

            self.set_plugin_error(None)
        except Exception as e:
            self.mark_offline("dkr_")
            self.set_plugin_error(f"Failed to reach Portainer API: {str(e)}")


class JellyfinPlugin(BasePlugin):
    def run(self):
        url, token = self.data.get('url', ''), self.data.get('token', '')
        if not (url and token):
            return
        safe_url = ensure_url(url, 8096)
        if not safe_url:
            return

        uid = "app_jellyfin" if self.is_legacy else f"app_jellyfin_{self.tag.rstrip('_')}"
        if uid in self.ctx.ignored_uids:
            return
        name = "Jellyfin Media Server" if self.is_legacy else (self.label or "Jellyfin Media Server")
        self.ctx.mark_seen(uid)

        if uid not in self.ctx.cfg:
            self.ctx.add_entity((uid, name, 'app', safe_url, 0, '', 'Local', '', '', self.inst_id))

        if self.ctx.cfg.get(uid, {}).get('enabled', 1) != 0:
            try:
                res = requests.get(f"{safe_url}/System/Info", headers={"Authorization": f"MediaBrowser Token=\"{token}\""}, timeout=5, verify=False)
                res.raise_for_status()
                self.ctx.add_metric((uid, name, 'app', 'running', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                self.set_plugin_error(None)
            except Exception as e:
                self.ctx.add_metric((uid, name, 'app', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                self.set_plugin_error(f"Failed to reach Jellyfin API: {str(e)}")
        else:
            self.ctx.add_metric((uid, name, 'app', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))


class PiholePlugin(BasePlugin):
    def _auth_v6(self, safe_url: str, pwd: str):
        res = requests.post(f"{safe_url}/api/auth", json={"password": pwd}, timeout=5, verify=False)
        if res.status_code == 404:
            return None, True
        res.raise_for_status()
        sess = res.json().get("session", {})
        if sess.get("valid"):
            return sess.get("sid") or '', False
        raise ValueError("Pi-Hole v6 rejected App Password")

    def run(self):
        ip, pwd = self.data.get('ip', ''), self.data.get('app_password', '')
        if not ip:
            return
        safe_url = ensure_url(ip, 80)
        if not safe_url:
            return

        clean_ip = urllib.parse.urlparse(safe_url).hostname or ip
        uid = f"pihole_{self.tag}{clean_ip}"
        if uid in self.ctx.ignored_uids:
            return
        name = "Pi-Hole DNS" if self.is_legacy else (self.label or "Pi-Hole DNS")
        self.ctx.mark_seen(uid)

        if uid not in self.ctx.cfg:
            self.ctx.add_entity((uid, name, 'app', safe_url, 0, '', 'Local', '', '', self.inst_id))

        if self.ctx.cfg.get(uid, {}).get('enabled', 1) == 0:
            self.ctx.add_metric((uid, name, 'app', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
            return

        try:
            with STATE_LOCK:
                sess = PIHOLE_SESSIONS.get(self.inst_id)
                if not sess or sess['url'] != safe_url or sess['pwd'] != pwd:
                    sess = {'url': safe_url, 'pwd': pwd, 'sid': '', 'is_v5': False}
                    PIHOLE_SESSIONS[self.inst_id] = sess
                cached_sid = sess['sid']
                is_v5 = sess['is_v5']

            d = None
            status_val = 'unknown'

            if not is_v5:
                headers = {"X-FTL-SID": cached_sid} if cached_sid else {}
                res = requests.get(f"{safe_url}/api/stats/summary", headers=headers, timeout=5, verify=False)

                if res.status_code == 401:
                    if not pwd:
                        raise ValueError("Pi-Hole v6 requires an App Password")
                    cached_sid, is_v5 = self._auth_v6(safe_url, pwd)
                    with STATE_LOCK:
                        PIHOLE_SESSIONS[self.inst_id]['sid'] = cached_sid or ''
                        PIHOLE_SESSIONS[self.inst_id]['is_v5'] = is_v5
                    if not is_v5:
                        headers = {"X-FTL-SID": cached_sid} if cached_sid else {}
                        res = requests.get(f"{safe_url}/api/stats/summary", headers=headers, timeout=5, verify=False)

                if not is_v5:
                    if res.status_code == 404:
                        is_v5 = True
                        with STATE_LOCK:
                            PIHOLE_SESSIONS[self.inst_id]['is_v5'] = True
                    else:
                        res.raise_for_status()
                        d = res.json()
                        try:
                            blk_res = requests.get(f"{safe_url}/api/dns/blocking", headers=headers, timeout=5, verify=False)
                            if blk_res.status_code == 200:
                                status_val = str(blk_res.json().get('blocking', 'enabled')).lower()
                            else:
                                status_val = 'enabled'
                        except Exception:
                            status_val = 'enabled'

            if is_v5:
                v5_url = f"{safe_url}/admin/api.php?summaryRaw"
                if pwd:
                    v5_url += f"&auth={urllib.parse.quote(pwd)}"
                res_v5 = requests.get(v5_url, timeout=5, verify=False)
                res_v5.raise_for_status()
                d = res_v5.json()
                if not isinstance(d, dict) or not d:
                    raise ValueError("Pi-Hole v5 returned empty response (check API token)")
                status_val = str(d.get('status', 'unknown')).lower()

            domains_blocked = d.get('domains_being_blocked')
            if domains_blocked is None and isinstance(d.get('gravity'), dict):
                domains_blocked = d['gravity'].get('domains_being_blocked', 0)

            queries = d.get('dns_queries_today')
            if queries is None and isinstance(d.get('queries'), dict):
                queries = d['queries'].get('total', 0)

            ads_blocked = d.get('ads_blocked_today')
            if ads_blocked is None and isinstance(d.get('queries'), dict):
                ads_blocked = d['queries'].get('blocked', 0)

            self.ctx.add_pihole_sample({
                'status': status_val,
                'domains': int(domains_blocked or 0),
                'queries': int(queries or 0),
                'blocked': int(ads_blocked or 0),
            })

            self.ctx.add_metric((uid, name, 'app', 'running', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
            self.set_plugin_error(None)
        except Exception as e:
            self.ctx.add_metric((uid, name, 'app', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
            self.set_plugin_error(f"Failed to reach Pi-Hole API: {str(e)}")


class PlexPlugin(BasePlugin):
    def run(self):
        url, token = self.data.get('url', ''), self.data.get('token', '')
        if not (url and token):
            return
        safe_url = ensure_url(url, 32400)
        if not safe_url:
            return

        uid = "app_plex" if self.is_legacy else f"app_plex_{self.tag.rstrip('_')}"
        if uid in self.ctx.ignored_uids:
            return
        name = "Plex Media Server" if self.is_legacy else (self.label or "Plex Media Server")
        self.ctx.mark_seen(uid)

        if uid not in self.ctx.cfg:
            self.ctx.add_entity((uid, name, 'app', safe_url, 0, '', 'Local', '', '', self.inst_id))

        if self.ctx.cfg.get(uid, {}).get('enabled', 1) != 0:
            try:
                res = requests.get(f"{safe_url}/status/sessions?X-Plex-Token={token}", headers={"Accept": "application/json"}, timeout=5, verify=False)
                res.raise_for_status()
                self.ctx.add_metric((uid, name, 'app', 'running', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                self.set_plugin_error(None)
            except Exception as e:
                self.ctx.add_metric((uid, name, 'app', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                self.set_plugin_error(f"Failed to reach Plex API: {str(e)}")
        else:
            self.ctx.add_metric((uid, name, 'app', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))


class TrueNASPlugin(BasePlugin):
    def run(self):
        ip, token = self.data.get('ip', ''), self.data.get('token', '')
        if not (ip and token):
            return
        safe_url = ensure_url(ip, 80)
        if not safe_url:
            return

        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        base_url = f"{safe_url}/api/v2.0"

        try:
            res_info = requests.get(f"{base_url}/system/info", headers=headers, timeout=6, verify=False)
            res_info.raise_for_status()
            hostname = res_info.json().get('hostname') or self.label or 'TrueNAS'

            h_uid = f"truenas_{self.tag}host"
            if h_uid not in self.ctx.ignored_uids:
                self.ctx.mark_seen(h_uid)
                if h_uid not in self.ctx.cfg:
                    self.ctx.add_entity((h_uid, hostname, 'host', ip, 0, '', 'Local', '', '', self.inst_id))
                if self.ctx.cfg.get(h_uid, {}).get('enabled', 1) != 0:
                    self.ctx.add_metric((h_uid, hostname, 'host', 'running', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                else:
                    self.ctx.add_metric((h_uid, hostname, 'host', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))

            pool_usage = {}
            try:
                res_ds = requests.get(f"{base_url}/pool/dataset", headers=headers, timeout=6, verify=False)
                if res_ds.status_code == 200:
                    for ds in res_ds.json():
                        ds_name = ds.get('name', '')
                        if ds_name and '/' not in ds_name:
                            used_b = (ds.get('used') or {}).get('parsed') or 0
                            avail_b = (ds.get('available') or {}).get('parsed') or 0
                            pool_usage[ds_name] = (used_b / 1073741824.0, max(used_b + avail_b, 1) / 1073741824.0)
            except Exception as e:
                logging.debug(f"TrueNAS dataset usage fetch warning: {e}")

            res_pools = requests.get(f"{base_url}/pool", headers=headers, timeout=6, verify=False)
            if res_pools.status_code == 200:
                for pool in res_pools.json():
                    p_name = pool.get('name', 'Unknown_Pool')
                    p_uid = f"truenas_{self.tag}pool_{p_name}"
                    if p_uid in self.ctx.ignored_uids:
                        continue
                    self.ctx.mark_seen(p_uid)

                    if p_uid not in self.ctx.cfg:
                        self.ctx.add_entity((p_uid, f"Pool-{p_name}", 'storage', '', 0, '', 'Local', h_uid, hostname, self.inst_id))

                    if self.ctx.cfg.get(p_uid, {}).get('enabled', 1) != 0:
                        status = 'running' if pool.get('status') == 'ONLINE' else 'stopped'
                        used_gb, total_gb = pool_usage.get(p_name, (0.0, 0.0))
                        self.ctx.add_metric((p_uid, f"Pool-{p_name}", 'storage', status, 0.0, 0.0, 0.0, used_gb, total_gb, 0.0, 0.0, 0.0, 0.0, 0.0))
                    else:
                        self.ctx.add_metric((p_uid, f"Pool-{p_name}", 'storage', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))

            self.set_plugin_error(None)
        except Exception as e:
            self.mark_offline("truenas_")
            self.set_plugin_error(f"Failed to reach TrueNAS API: {str(e)}")


class ESXiPlugin(BasePlugin):
    def _auth(self, base_url: str, user: str, pwd: str) -> str:
        b64_auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        res = requests.post(f"{base_url}/com/vmware/cis/session", headers={"Authorization": f"Basic {b64_auth}"}, timeout=6, verify=False)
        res.raise_for_status()
        return res.json().get('value')

    def run(self):
        ip, user, pwd = self.data.get('ip', ''), self.data.get('user', ''), self.data.get('password', '')
        if not (ip and user and pwd):
            return
        safe_url = ensure_url(ip, 443)
        if not safe_url:
            return
        base_url = f"{safe_url.replace('http://', 'https://')}/rest"

        try:
            with STATE_LOCK:
                sess = ESXI_SESSIONS.get(self.inst_id)
                if not sess or sess['url'] != base_url or sess['user'] != user or sess['pwd'] != pwd:
                    sess = {'url': base_url, 'user': user, 'pwd': pwd, 'token': ''}
                    ESXI_SESSIONS[self.inst_id] = sess
                session_token = sess['token']

            if not session_token:
                session_token = self._auth(base_url, user, pwd)
                with STATE_LOCK:
                    ESXI_SESSIONS[self.inst_id]['token'] = session_token

            headers = {"vmware-api-session-id": session_token}
            res_vms = requests.get(f"{base_url}/vcenter/vm", headers=headers, timeout=6, verify=False)
            if res_vms.status_code == 401:
                session_token = self._auth(base_url, user, pwd)
                with STATE_LOCK:
                    ESXI_SESSIONS[self.inst_id]['token'] = session_token
                res_vms = requests.get(f"{base_url}/vcenter/vm", headers={"vmware-api-session-id": session_token}, timeout=6, verify=False)
            res_vms.raise_for_status()

            h_uid = f"esxi_{self.tag}host"
            h_name = "ESXi Host" if self.is_legacy else (self.label or "ESXi Host")
            if h_uid not in self.ctx.ignored_uids:
                self.ctx.mark_seen(h_uid)
                if h_uid not in self.ctx.cfg:
                    self.ctx.add_entity((h_uid, h_name, 'host', ip, 0, '', 'Local', '', '', self.inst_id))
                if self.ctx.cfg.get(h_uid, {}).get('enabled', 1) != 0:
                    self.ctx.add_metric((h_uid, h_name, 'host', 'running', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                else:
                    self.ctx.add_metric((h_uid, h_name, 'host', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))

            for vm in res_vms.json().get('value', []):
                vm_id, vm_name = vm.get('vm'), vm.get('name') or f"VM-{vm.get('vm')}"
                v_uid = f"esxi_{self.tag}vm_{vm_id}"
                if v_uid in self.ctx.ignored_uids:
                    continue
                self.ctx.mark_seen(v_uid)

                if v_uid not in self.ctx.cfg:
                    self.ctx.add_entity((v_uid, vm_name, 'vm', '', 0, '', 'Local', h_uid, h_name, self.inst_id))

                if self.ctx.cfg.get(v_uid, {}).get('enabled', 1) != 0:
                    status = 'running' if vm.get('power_state') == 'POWERED_ON' else 'stopped'
                    v_mt = (vm.get('memory_size_MiB') or 1024) / 1024.0
                    self.ctx.add_metric((v_uid, vm_name, 'vm', status, 0.0, 0.0, v_mt, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                else:
                    self.ctx.add_metric((v_uid, vm_name, 'vm', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))

            self.set_plugin_error(None)
        except Exception as e:
            self.mark_offline("esxi_")
            self.set_plugin_error(f"Failed to reach vSphere REST API: {str(e)}")


class ProxmoxPlugin(BasePlugin):
    def run(self):
        px_ip, px_id, px_secret = self.data.get('ip', ''), self.data.get('token_id', ''), self.data.get('token_secret', '')
        if not (px_ip and px_id and px_secret):
            return

        try:
            if '!' not in px_id:
                raise ValueError("Invalid Token ID. Expected user@pam!token")
            user, token_name = px_id.split('!', 1)

            proxmox = ProxmoxAPI(px_ip, user=user, token_name=token_name, token_value=px_secret, verify_ssl=False, timeout=6)
            nodes = proxmox.nodes.get() or []

            for node_obj in nodes:
                my_node = node_obj.get('node')
                if not my_node:
                    continue
                h_uid = f"px_{self.tag}host_{my_node}"
                node_online = (node_obj.get('status') == 'online')

                if h_uid not in self.ctx.ignored_uids:
                    self.ctx.mark_seen(h_uid)
                    if h_uid not in self.ctx.cfg:
                        self.ctx.add_entity((h_uid, my_node, 'host', px_ip, 0, '', 'Local', '', '', self.inst_id))

                    if self.ctx.cfg.get(h_uid, {}).get('enabled', 1) == 0:
                        self.ctx.add_metric((h_uid, my_node, 'host', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                    elif not node_online:
                        self.ctx.add_metric((h_uid, my_node, 'host', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                    else:
                        host_status = proxmox.nodes(my_node).status.get()
                        host_cpu = (host_status.get('cpu') or 0.0) * 100
                        host_mu = (host_status.get('memory', {}).get('used') or 0.0) / (1024 ** 3)
                        host_mt = (host_status.get('memory', {}).get('total') or 0.0) / (1024 ** 3)
                        host_du = (host_status.get('rootfs', {}).get('used') or 0.0) / (1024 ** 3)
                        host_dt = (host_status.get('rootfs', {}).get('total') or 1.0) / (1024 ** 3)

                        rx_mbps, tx_mbps = 0.0, 0.0
                        try:
                            rrd_data = proxmox.nodes(my_node).rrddata.get(timeframe='hour')
                            if rrd_data:
                                for point in reversed(rrd_data):
                                    if point.get('netin') is not None and point.get('netout') is not None:
                                        rx_mbps = (point['netin'] * 8) / 1_000_000
                                        tx_mbps = (point['netout'] * 8) / 1_000_000
                                        break
                        except Exception as e:
                            logging.debug(f"Proxmox RRD fetch warning on {my_node}: {e}")

                        self.ctx.add_host_uptime(h_uid, host_status.get('uptime', 0))
                        self.ctx.add_metric((h_uid, my_node, 'host', 'running', host_cpu, host_mu, host_mt, host_du, host_dt, rx_mbps, tx_mbps, 0.0, 0.0, 0.0))

                if not node_online:
                    continue

                try:
                    for storage in proxmox.nodes(my_node).storage.get() or []:
                        s_uid = f"px_{self.tag}ds_{my_node}_{storage.get('storage')}"
                        if s_uid in self.ctx.ignored_uids:
                            continue
                        s_name = f"DS-{storage.get('storage')}"
                        self.ctx.mark_seen(s_uid)
                        if s_uid not in self.ctx.cfg:
                            self.ctx.add_entity((s_uid, s_name, 'storage', '', 0, '', 'Local', h_uid, my_node, self.inst_id))
                        if self.ctx.cfg.get(s_uid, {}).get('enabled', 1) != 0:
                            status = 'running' if storage.get('active') == 1 else 'stopped'
                            s_used = (storage.get('used') or 0) / 1073741824.0
                            s_tot = (storage.get('total') or 1) / 1073741824.0
                            self.ctx.add_metric((s_uid, s_name, 'storage', status, 0.0, 0.0, 0.0, s_used, s_tot, 0.0, 0.0, 0.0, 0.0, 0.0))
                        else:
                            self.ctx.add_metric((s_uid, s_name, 'storage', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                except Exception as e:
                    logging.debug(f"Proxmox storage fetch warning on {my_node}: {e}")

                try:
                    for lxc in proxmox.nodes(my_node).lxc.get() or []:
                        l_uid = f"px_{self.tag}lxc_{lxc.get('vmid')}"
                        if l_uid in self.ctx.ignored_uids:
                            continue
                        l_name = lxc.get('name') or f"LXC-{lxc.get('vmid')}"
                        self.ctx.mark_seen(l_uid)
                        if l_uid not in self.ctx.cfg:
                            self.ctx.add_entity((l_uid, l_name, 'lxc', px_ip, 0, '', 'Local', h_uid, my_node, self.inst_id))
                        if self.ctx.cfg.get(l_uid, {}).get('enabled', 1) != 0:
                            status = 'running' if lxc.get('status') == 'running' else 'stopped'
                            self.ctx.add_metric((l_uid, l_name, 'lxc', status, (lxc.get('cpu') or 0) * 100, (lxc.get('mem') or 0) / 1073741824.0, (lxc.get('maxmem') or 0) / 1073741824.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                        else:
                            self.ctx.add_metric((l_uid, l_name, 'lxc', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                except Exception as e:
                    logging.debug(f"Proxmox LXC fetch warning on {my_node}: {e}")

                try:
                    for vm in proxmox.nodes(my_node).qemu.get() or []:
                        v_uid = f"px_{self.tag}vm_{vm.get('vmid')}"
                        if v_uid in self.ctx.ignored_uids:
                            continue
                        v_name = vm.get('name') or f"VM-{vm.get('vmid')}"
                        self.ctx.mark_seen(v_uid)
                        if v_uid not in self.ctx.cfg:
                            self.ctx.add_entity((v_uid, v_name, 'vm', px_ip, 0, '', 'Local', h_uid, my_node, self.inst_id))
                        if self.ctx.cfg.get(v_uid, {}).get('enabled', 1) != 0:
                            v_cpu = (vm.get('cpu') or 0) * 100
                            v_mu = (vm.get('mem') or 0) / 1073741824.0
                            v_mt = (vm.get('maxmem') or 0) / 1073741824.0
                            if vm.get('status') == 'running':
                                try:
                                    v_stat = proxmox.nodes(my_node).qemu(vm.get('vmid')).status.current.get()
                                    v_cpu = (v_stat.get('cpu') or 0) * 100
                                    v_mu = (v_stat.get('mem') or 0) / 1073741824.0
                                    v_mt = (v_stat.get('maxmem') or 0) / 1073741824.0
                                except Exception as e:
                                    logging.debug(f"Proxmox VM {v_name} deep metrics fetch warning: {e}")
                                self.ctx.add_metric((v_uid, v_name, 'vm', 'running', v_cpu, v_mu, v_mt, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                            else:
                                self.ctx.add_metric((v_uid, v_name, 'vm', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                        else:
                            self.ctx.add_metric((v_uid, v_name, 'vm', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                except Exception as e:
                    logging.debug(f"Proxmox VM fetch warning on {my_node}: {e}")

            self.set_plugin_error(None)
        except Exception as e:
            self.mark_offline("px_")
            self.set_plugin_error(f"Failed to reach Proxmox API: {str(e)}")


class PterodactylPlugin(BasePlugin):
    def fetch_node(self, uid, name, uuid_str, url, token):
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        cache_key = f"{self.inst_id}:{uuid_str}"
        for _ in range(2):
            try:
                res = requests.get(f"{url}/api/client/servers/{uuid_str}/resources", headers=headers, timeout=5, verify=False)
                if res.status_code == 200:
                    r = res.json()['attributes']
                    status = 'running' if r['current_state'] == 'running' else 'stopped'

                    with STATE_LOCK:
                        limits = PTERO_LIMITS_CACHE.get(cache_key)
                    if not limits:
                        limits = {'cpu': 100, 'mem': 0.0}
                        try:
                            det = requests.get(f"{url}/api/client/servers/{uuid_str}", headers=headers, timeout=5, verify=False)
                            if det.status_code == 200:
                                lim = det.json()['attributes']['limits']
                                limits = {'cpu': max(lim.get('cpu') or 100, 100), 'mem': (lim.get('memory') or 0) / 1024.0}
                                with STATE_LOCK:
                                    PTERO_LIMITS_CACHE[cache_key] = limits
                        except Exception as e:
                            logging.debug(f"Pterodactyl limits fetch error: {e}")

                    actual_cpu = (r['resources'].get('cpu_absolute', 0.0) / limits['cpu']) * 100
                    mem_used = r['resources'].get('memory_bytes', 0.0) / (1024 ** 3)
                    return (uid, name, 'game', status, actual_cpu, mem_used, limits['mem'], 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
            except Exception as e:
                logging.debug(f"Pterodactyl node fetch retry for {name}: {e}")
                time.sleep(0.5)
        return (uid, name, 'game', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    def run(self):
        pt_url, pt_token = self.data.get('url', ''), self.data.get('token', '')
        if not (pt_url and pt_token):
            return
        safe_url = ensure_url(pt_url)
        if not safe_url:
            return

        try:
            res = requests.get(f"{safe_url}/api/client", headers={"Authorization": f"Bearer {pt_token}", "Accept": "application/json"}, timeout=6, verify=False)
            res.raise_for_status()

            for server in res.json().get('data', []):
                s_uuid, s_name = server['attributes']['uuid'], server['attributes']['name']
                uid = f"pt_{self.tag}{s_uuid}"
                if uid in self.ctx.ignored_uids:
                    continue
                self.ctx.mark_seen(uid)

                if uid not in self.ctx.cfg:
                    self.ctx.add_entity((uid, s_name, 'game', safe_url, 0, s_uuid, 'Local', '', '', self.inst_id))

                if self.ctx.cfg.get(uid, {}).get('enabled', 1) != 0:
                    self.ctx.add_future(self.ctx.executor.submit(self.fetch_node, uid, s_name, s_uuid, safe_url, pt_token))
                else:
                    self.ctx.add_metric((uid, s_name, 'game', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))

            self.set_plugin_error(None)
        except Exception as e:
            self.mark_offline("pt_")
            self.set_plugin_error(f"Failed to reach Pterodactyl Panel: {str(e)}")


class SynologyPlugin(BasePlugin):
    def _auth(self, base_url: str, user: str, pwd: str) -> str:
        auth_url = f"{base_url}/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=login&account={urllib.parse.quote(user)}&passwd={urllib.parse.quote(pwd)}"
        auth_res = requests.get(auth_url, timeout=5, verify=False).json()
        if auth_res.get('success'):
            return auth_res['data']['sid']
        raise ValueError(f"Synology auth error: {auth_res.get('error', 'unknown')}")

    def _fetch_storage_gb(self, base_url: str, sid: str):
        endpoints = [
            f"{base_url}/webapi/entry.cgi?api=SYNO.Core.Storage.Volume&version=1&method=list&_sid={sid}",
            f"{base_url}/webman/modules/StorageManager/storagehandler.cgi?api=SYNO.Storage.CGI.Storage&version=1&method=load_info&action=load_info&_sid={sid}",
        ]
        for ep in endpoints:
            try:
                res = requests.get(ep, timeout=5, verify=False).json()
                if not res.get('success'):
                    continue
                volumes = res.get('data', {}).get('volumes') or []
                used_b, total_b = 0, 0
                for vol in volumes:
                    sz = vol.get('size') or {}
                    used_b += int(sz.get('used') or 0)
                    total_b += int(sz.get('total') or 0)
                if total_b > 0:
                    return used_b / 1073741824.0, total_b / 1073741824.0
            except Exception as e:
                logging.debug(f"Synology storage fetch attempt skipped: {e}")
        return 0.0, 0.0

    def run(self):
        ip_raw, user, pwd = self.data.get('ip', ''), self.data.get('user', ''), self.data.get('password', '')
        if not (ip_raw and user and pwd):
            return
        base_url = parse_nas_input(ip_raw, 5000)
        if not base_url:
            return

        clean_ip = urllib.parse.urlparse(base_url).hostname or ip_raw
        uid = f"syn_{self.tag}{clean_ip}"
        if uid in self.ctx.ignored_uids:
            return
        name = "Synology DSM" if self.is_legacy else (self.label or "Synology DSM")
        self.ctx.mark_seen(uid)

        if uid not in self.ctx.cfg:
            self.ctx.add_entity((uid, name, 'storage', base_url, 0, '', 'Local', '', '', self.inst_id))

        if self.ctx.cfg.get(uid, {}).get('enabled', 1) == 0:
            self.ctx.add_metric((uid, name, 'storage', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
            return

        try:
            with STATE_LOCK:
                sess = SYNOLOGY_SESSIONS.get(self.inst_id)
                if not sess or sess['url'] != base_url or sess['user'] != user or sess['pwd'] != pwd:
                    sess = {'url': base_url, 'user': user, 'pwd': pwd, 'sid': ''}
                    SYNOLOGY_SESSIONS[self.inst_id] = sess
                sid = sess['sid']

            if not sid:
                sid = self._auth(base_url, user, pwd)
                with STATE_LOCK:
                    SYNOLOGY_SESSIONS[self.inst_id]['sid'] = sid

            util_res = requests.get(f"{base_url}/webapi/entry.cgi?api=SYNO.Core.System.Utilization&version=1&method=get&_sid={sid}", timeout=5, verify=False).json()
            if not util_res.get('success') and (util_res.get('error') or {}).get('code') in (105, 106, 107, 119):
                sid = self._auth(base_url, user, pwd)
                with STATE_LOCK:
                    SYNOLOGY_SESSIONS[self.inst_id]['sid'] = sid
                util_res = requests.get(f"{base_url}/webapi/entry.cgi?api=SYNO.Core.System.Utilization&version=1&method=get&_sid={sid}", timeout=5, verify=False).json()

            cpu, mem_u, mem_t = 0.0, 0.0, 1.0
            if util_res.get('success'):
                cpu = float(util_res['data']['cpu']['system_load'] + util_res['data']['cpu']['user_load'])
                mem_u = float(util_res['data']['memory']['real_usage']) / 100.0

            disk_u, disk_t = self._fetch_storage_gb(base_url, sid)
            self.ctx.add_metric((uid, name, 'storage', 'running', cpu, mem_u, mem_t, disk_u, disk_t, 0.0, 0.0, 0.0, 0.0, 0.0))
            self.set_plugin_error(None)
        except Exception as e:
            with STATE_LOCK:
                if self.inst_id in SYNOLOGY_SESSIONS:
                    SYNOLOGY_SESSIONS[self.inst_id]['sid'] = ''
            self.ctx.add_metric((uid, name, 'storage', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
            self.set_plugin_error(f"Failed to reach Synology DSM: {str(e)}")


class QNAPPlugin(BasePlugin):
    def _auth(self, base_url: str, user: str, pwd: str):
        encoded_user = urllib.parse.quote(user)
        b64_pwd = base64.b64encode(pwd.encode()).decode()
        session = requests.Session()
        for test_path in ["authLogin.cgi", "filemanager/wfm2Login.cgi"]:
            for pwd_payload in [urllib.parse.quote(b64_pwd), urllib.parse.quote(pwd)]:
                try:
                    res = session.get(f"{base_url}/cgi-bin/{test_path}?user={encoded_user}&pwd={pwd_payload}", timeout=5, verify=False)
                    if res.status_code == 200 and ('status="1"' in res.text or ('authPassed' in res.text and '<![CDATA[1]]' in res.text)):
                        sid = ''
                        try:
                            root = ET.fromstring(res.text)
                            sid_node = root.find('authSid')
                            if sid_node is not None and sid_node.text:
                                sid = sid_node.text.strip()
                        except Exception:
                            pass
                        return session, sid
                except Exception as e:
                    logging.debug(f"QNAP Auth attempt failed for {test_path}: {e}")
        return None, ''

    def run(self):
        ip_raw, user, pwd = self.data.get('ip', ''), self.data.get('user', ''), self.data.get('password', '')
        if not (ip_raw and user and pwd):
            return
        base_url = parse_nas_input(ip_raw, 8080)
        if not base_url:
            return

        clean_ip = urllib.parse.urlparse(base_url).hostname or ip_raw
        uid = f"qnap_{self.tag}{clean_ip}"
        if uid in self.ctx.ignored_uids:
            return
        name = "QNAP QTS" if self.is_legacy else (self.label or "QNAP QTS")
        self.ctx.mark_seen(uid)

        if uid not in self.ctx.cfg:
            self.ctx.add_entity((uid, name, 'storage', base_url, 0, '', 'Local', '', '', self.inst_id))

        if self.ctx.cfg.get(uid, {}).get('enabled', 1) == 0:
            self.ctx.add_metric((uid, name, 'storage', 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
            return

        try:
            with STATE_LOCK:
                sess = QNAP_SESSIONS.get(self.inst_id)
                if not sess or sess['url'] != base_url or sess['user'] != user or sess['pwd'] != pwd:
                    sess = {'url': base_url, 'user': user, 'pwd': pwd, 'sid': '', 'session': None}
                    QNAP_SESSIONS[self.inst_id] = sess
                session = sess['session']
                sid = sess['sid']

            if session is None:
                session, sid = self._auth(base_url, user, pwd)
                with STATE_LOCK:
                    QNAP_SESSIONS[self.inst_id]['session'] = session
                    QNAP_SESSIONS[self.inst_id]['sid'] = sid

            if session is None:
                self.ctx.add_metric((uid, name, 'storage', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                self.set_plugin_error("Failed to reach QNAP QTS. Check credentials or port configs.")
                return

            sys_url = f"{base_url}/cgi-bin/sysinfoReq.cgi" + (f"?sid={sid}" if sid else "")
            sys_res = session.get(sys_url, timeout=5, verify=False)
            if sys_res.status_code != 200 or '<authPassed><![CDATA[0]]' in sys_res.text:
                session, sid = self._auth(base_url, user, pwd)
                with STATE_LOCK:
                    QNAP_SESSIONS[self.inst_id]['session'] = session
                    QNAP_SESSIONS[self.inst_id]['sid'] = sid
                if session is None:
                    raise ValueError("QNAP session re-auth failed")
                sys_url = f"{base_url}/cgi-bin/sysinfoReq.cgi" + (f"?sid={sid}" if sid else "")
                sys_res = session.get(sys_url, timeout=5, verify=False)

            cpu, mem_u, mem_t, disk_u, disk_t = 0.0, 0.0, 1.0, 0.0, 0.0
            try:
                root = ET.fromstring(sys_res.text)
                cpu_node = root.find('cpuUsage')
                if cpu_node is not None and cpu_node.text:
                    cpu = float(cpu_node.text.replace('%', '').strip())
            except Exception as e:
                logging.debug(f"QNAP sysinfo parse skipped: {e}")

            if sid:
                try:
                    vol_res = session.get(f"{base_url}/cgi-bin/management/chartReq.cgi?chart_func=disk_usage&disk_select=all&include=all&sid={sid}", timeout=5, verify=False)
                    if vol_res.status_code == 200 and 'total_size' in vol_res.text:
                        vroot = ET.fromstring(vol_res.text)
                        tot_b, free_b = 0, 0
                        for v in vroot.findall('.//volumeUse'):
                            ts = v.findtext('total_size')
                            fs = v.findtext('free_size')
                            if ts and fs:
                                tot_b += int(ts)
                                free_b += int(fs)
                        if tot_b > 0:
                            disk_t = tot_b / 1073741824.0
                            disk_u = max(tot_b - free_b, 0) / 1073741824.0
                except Exception as e:
                    logging.debug(f"QNAP disk usage fetch skipped: {e}")

            self.ctx.add_metric((uid, name, 'storage', 'running', cpu, mem_u, mem_t, disk_u, disk_t, 0.0, 0.0, 0.0, 0.0, 0.0))
            self.set_plugin_error(None)
        except Exception as e:
            with STATE_LOCK:
                if self.inst_id in QNAP_SESSIONS:
                    QNAP_SESSIONS[self.inst_id]['session'] = None
                    QNAP_SESSIONS[self.inst_id]['sid'] = ''
            self.ctx.add_metric((uid, name, 'storage', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
            self.set_plugin_error(f"QNAP processing error: {str(e)}")


class ManualMonitorsPlugin(BasePlugin):
    def check_ping(self, uid, name, ip):
        if not ip:
            return (uid, name, 'network', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 100.0, 0.0)
        try:
            out = subprocess.run(['ping', '-c', '3', '-i', '0.3', '-W', '1', ip], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=6)
            pl_match = re.search(r'([\d\.]+)%\s*packet loss', out.stdout)
            packet_loss = float(pl_match.group(1)) if pl_match else 100.0
            rtt_match = re.search(r'= [\d\.]+/([\d\.]+)/[\d\.]+/([\d\.]+)', out.stdout)
            ping_ms = float(rtt_match.group(1)) if rtt_match else 0.0
            jitter_ms = float(rtt_match.group(2)) if rtt_match else 0.0
            if out.returncode == 0 or packet_loss < 100.0:
                return (uid, name, 'network', 'running', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, ping_ms, packet_loss, jitter_ms)
        except Exception as e:
            logging.debug(f"Ping monitor error for {name}: {e}")
        return (uid, name, 'network', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 100.0, 0.0)

    def check_tcp(self, uid, name, ip, port):
        if not ip or not port:
            return (uid, name, 'app', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        for _ in range(2):
            try:
                with socket.create_connection((ip, int(port)), timeout=3):
                    return (uid, name, 'app', 'running', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
            except Exception as e:
                logging.debug(f"TCP monitor error for {name}: {e}")
                time.sleep(0.5)
        return (uid, name, 'app', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    def check_http(self, uid, name, url):
        url = ensure_url(url)
        if not url:
            return (uid, name, 'http', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 100.0, 0.0)
        for _ in range(2):
            try:
                res = requests.get(url, timeout=5, verify=False)
                if res.status_code < 400:
                    return (uid, name, 'http', 'running', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, res.elapsed.total_seconds() * 1000, 0.0, 0.0)
            except Exception as e:
                logging.debug(f"HTTP monitor error for {name}: {e}")
                time.sleep(0.5)
        return (uid, name, 'http', 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 100.0, 0.0)

    def run(self):
        for uid, data in self.ctx.cfg.items():
            if uid.startswith('mnl_') and data['type'] in ['network', 'app', 'http']:
                self.ctx.mark_seen(uid)
                if data['enabled'] == 0:
                    self.ctx.add_metric((uid, data['name'], data['type'], 'paused', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
                    continue
                if data['type'] == 'network':
                    self.ctx.add_future(self.ctx.executor.submit(self.check_ping, uid, data['name'], data['ip']))
                elif data['type'] == 'app':
                    self.ctx.add_future(self.ctx.executor.submit(self.check_tcp, uid, data['name'], data['ip'], data['port']))
                elif data['type'] == 'http':
                    self.ctx.add_future(self.ctx.executor.submit(self.check_http, uid, data['name'], data['ip']))


PLUGIN_CLASSES = {
    "pihole": PiholePlugin,
    "plex": PlexPlugin,
    "jellyfin": JellyfinPlugin,
    "truenas": TrueNASPlugin,
    "synology": SynologyPlugin,
    "qnap": QNAPPlugin,
    "esxi": ESXiPlugin,
    "proxmox": ProxmoxPlugin,
    "portainer": PortainerPlugin,
    "pterodactyl": PterodactylPlugin,
}


# ==========================================
# CORE LOOP ENGINE
# ==========================================
def collect_and_store():
    settings = get_settings()
    if settings.get('is_setup_complete') != '1':
        return
    load_alert_state()

    global_mute = (settings.get('global_mute') == '1')
    enc_key = get_encryption_key(settings)
    primary_host_uid = (settings.get('primary_host_uid') or '').strip()

    try:
        conn = get_db_conn(row_factory=True)
        try:
            cols = [c[1] for c in conn.execute("PRAGMA table_info(monitored_targets)").fetchall()]
            has_inst_col = 'integration_id' in cols
            sel_inst = "integration_id" if has_inst_col else "'' AS integration_id"

            cfg = {
                r['uid']: {
                    'name': r['name'], 'type': r['entity_type'], 'ip': r['target_address'], 'port': r['port'], 'uuid': r['uuid'], 'enabled': r['is_enabled'],
                    'down_since': r['down_since'], 'cooldown': r['cooldown_interval'], 'cpu_thresh': r['cpu_threshold'], 'mem_thresh': r['mem_threshold'], 'location': r['location'],
                    'parent_uid': r['parent_uid'], 'stack_group': r['stack_group'], 'integration_id': r['integration_id'] or '',
                }
                for r in conn.execute(f"SELECT uid, name, entity_type, target_address, port, uuid, is_enabled, down_since, cooldown_interval, cpu_threshold, mem_threshold, location, parent_uid, stack_group, {sel_inst} FROM monitored_targets").fetchall()
            }
            try:
                ignored_uids = {r[0] for r in conn.execute("SELECT uid FROM ignored_targets").fetchall()}
            except sqlite3.OperationalError:
                ignored_uids = set()

            try:
                inst_rows = conn.execute("SELECT id, plugin_type, label, config_json, is_legacy FROM integrations").fetchall()
            except sqlite3.OperationalError:
                return  # Wait for API init_db() migration
        finally:
            conn.close()
    except Exception as e:
        logging.error(f"Database Read Error: {e}")
        return

    downtime_updates = []
    now = time.time()
    notification_queue = []

    executor = ThreadPoolExecutor(max_workers=40)
    ctx = PluginContext(settings, cfg, ignored_uids, executor, enc_key)

    try:
        plugins = [ManualMonitorsPlugin(ctx)]
        for r in inst_rows:
            cls = PLUGIN_CLASSES.get(r['plugin_type'])
            if not cls:
                continue
            try:
                dec_data = decrypt_config_dict(json.loads(r['config_json']), enc_key)
            except Exception:
                dec_data = {}
            plugins.append(cls(ctx, {
                "id": r['id'],
                "plugin_type": r['plugin_type'],
                "label": r['label'],
                "is_legacy": bool(r['is_legacy']),
                "data": dec_data,
            }))

        plugin_futures = [executor.submit(p.run) for p in plugins]
        try:
            for pf in as_completed(plugin_futures, timeout=12):
                try:
                    pf.result()
                except Exception as e:
                    logging.warning(f"Plugin thread error: {e}")
        except TimeoutError:
            logging.warning("One or more integration plugins timed out after 12s.")

        with ctx.lock:
            sub_futures = list(ctx.futures)

        try:
            for future in as_completed(sub_futures, timeout=12):
                try:
                    res = future.result()
                    if res:
                        ctx.add_metric(res)
                except Exception as e:
                    logging.warning(f"Monitor thread execution error: {e}")
        except TimeoutError:
            logging.warning("Sub-monitors timed out after 12s. Marking unanswered targets offline.")
        except Exception as e:
            logging.warning(f"Unexpected error during monitor loop: {e}")

        processed_uids = {m[0] for m in ctx.metrics_batch}
        for uid, data in cfg.items():
            if data['enabled'] != 0 and uid not in processed_uids:
                ctx.metrics_batch.append((uid, data['name'], data['type'], 'stopped', 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))

        # Persist per-host uptimes & primary host uptime
        if ctx.host_uptimes:
            ctx.sys_updates.append(('host_uptimes', json.dumps(ctx.host_uptimes)))
            if primary_host_uid and primary_host_uid in ctx.host_uptimes:
                ctx.sys_updates.append(('host_uptime', str(ctx.host_uptimes[primary_host_uid])))
            else:
                first_up = next(iter(ctx.host_uptimes.values()), 0)
                ctx.sys_updates.append(('host_uptime', str(first_up)))

        current_status = {m[0]: m[3] for m in ctx.metrics_batch}
        parent_offline_map = {m[0]: [] for m in ctx.metrics_batch if m[3] == 'stopped'}
        for uid, data in cfg.items():
            if data['parent_uid'] in parent_offline_map and current_status.get(uid) == 'stopped':
                parent_offline_map[data['parent_uid']].append(data['name'])

        alert_updates = []
        event_logs = []

        for m in ctx.metrics_batch:
            uid, name, e_type, status = m[0], m[1], m[2], m[3]

            if status == 'paused':
                for k in [k for k in ALERT_STATE if k.startswith(f"{uid}_")]:
                    del ALERT_STATE[k]
                continue

            db_down = cfg.get(uid, {}).get('down_since', 0.0)
            cldn = cfg.get(uid, {}).get('cooldown', 3600)
            cpu_t = cfg.get(uid, {}).get('cpu_thresh', 90.0)
            mem_t = cfg.get(uid, {}).get('mem_thresh', 90.0)
            parent_uid = cfg.get(uid, {}).get('parent_uid')
            is_game = (e_type == 'game')

            if status == 'stopped':
                down_since = now if db_down == 0.0 else db_down
                if db_down == 0.0:
                    downtime_updates.append((now, uid))

                is_suppressed = False
                alert_body = f"🚨 <b>CRITICAL SYSTEM OUTAGE</b> 🚨\n\n<b>Entity:</b> {name}\n<b>Type:</b> {e_type.upper()}"
                log_trigger = "Service went offline."

                if parent_uid and current_status.get(parent_uid) == 'stopped':
                    is_suppressed = True
                else:
                    if uid in parent_offline_map and len(parent_offline_map[uid]) > 0:
                        affected = parent_offline_map[uid]
                        alert_body += f"\n\n<b>Cascading Impact:</b>\n{len(affected)} dependent services are unreachable as a result.\n<i>└ {', '.join(affected)}</i>"
                        log_trigger += " (Cascading Impact Event)"

                    if parent_uid and current_status.get(parent_uid) == 'running':
                        parent_name = cfg.get(parent_uid, {}).get('name', 'Parent Node')
                        alert_body += f"\n\n<b>Diagnostics:</b>\nThe underlying host node ({parent_name}) is currently ONLINE. This indicates an isolated crash of this specific application."
                        log_trigger += " (Isolated Fault)"

                if not is_suppressed:
                    recover_body = f"✅ <b>SYSTEM RECOVERED</b> ✅\n\n<b>Entity:</b> {name}\n<b>Status:</b> Back Online and responding."
                    process_alert(
                        uid=uid, entity_name=name, metric='offline', condition_met=True, trigger_count=3,
                        alert_body=alert_body, recover_body=recover_body, log_trigger=log_trigger, log_recover="Service is back online.",
                        down_since=down_since, is_game=is_game, global_mute=global_mute, cooldown_interval=cldn,
                        silent_resolve=False, settings=settings, alert_updates=alert_updates, notification_queue=notification_queue, event_logs=event_logs,
                    )
            else:
                if db_down != 0.0:
                    downtime_updates.append((0.0, uid))

                recover_body = f"✅ <b>SYSTEM RECOVERED</b> ✅\n\n<b>Entity:</b> {name}\n<b>Status:</b> Back Online and responding."
                process_alert(
                    uid=uid, entity_name=name, metric='offline', condition_met=False, trigger_count=3,
                    alert_body="", recover_body=recover_body, log_trigger="", log_recover="Service is back online.",
                    down_since=db_down, is_game=is_game, global_mute=global_mute, cooldown_interval=cldn,
                    silent_resolve=False, settings=settings, alert_updates=alert_updates, notification_queue=notification_queue, event_logs=event_logs,
                )

                if e_type == 'storage' and m[8] > 0:
                    disk_pct = (m[7] / m[8]) * 100
                    alert_body = f"⚠️ <b>CAPACITY WARNING</b> ⚠️\n\n<b>Entity:</b> {name}\n<b>Metric:</b> Storage Volume is at {disk_pct:.1f}%\n<b>Threshold:</b> {mem_t}%"
                    recover_body = f"✅ <b>CAPACITY NORMALIZED</b> ✅\n\n<b>Entity:</b> {name}\n<b>Status:</b> Storage volume usage has dropped below threshold."
                    process_alert(
                        uid=uid, entity_name=name, metric='disk', condition_met=(disk_pct > mem_t), trigger_count=3,
                        alert_body=alert_body, recover_body=recover_body, log_trigger=f"Storage volume exceeded threshold ({disk_pct:.1f}%)", log_recover="Storage usage normalized.",
                        down_since=0.0, is_game=False, global_mute=global_mute, cooldown_interval=cldn,
                        silent_resolve=False, settings=settings, alert_updates=alert_updates, notification_queue=notification_queue, event_logs=event_logs,
                    )
                elif e_type in ['vm', 'lxc', 'host', 'game']:
                    alert_body = f"⚠️ <b>PERFORMANCE WARNING</b> ⚠️\n\n<b>Entity:</b> {name}\n<b>Metric:</b> CPU Usage is spiking at {m[4]:.1f}%\n<b>Threshold:</b> {cpu_t}%"
                    recover_body = f"✅ <b>PERFORMANCE NORMALIZED</b> ✅\n\n<b>Entity:</b> {name}\n<b>Status:</b> CPU Usage has stabilized."
                    process_alert(
                        uid=uid, entity_name=name, metric='cpu', condition_met=(m[4] > cpu_t), trigger_count=3,
                        alert_body=alert_body, recover_body=recover_body, log_trigger=f"CPU exceeded threshold ({m[4]:.1f}%)", log_recover="CPU usage stabilized.",
                        down_since=0.0, is_game=False, global_mute=global_mute, cooldown_interval=cldn,
                        silent_resolve=False, settings=settings, alert_updates=alert_updates, notification_queue=notification_queue, event_logs=event_logs,
                    )
                    if m[6] > 0:
                        ram_pct = (m[5] / m[6]) * 100
                        alert_body = f"⚠️ <b>MEMORY WARNING</b> ⚠️\n\n<b>Entity:</b> {name}\n<b>Metric:</b> RAM Usage is high at {ram_pct:.1f}%\n<b>Threshold:</b> {mem_t}%"
                        recover_body = f"✅ <b>MEMORY NORMALIZED</b> ✅\n\n<b>Entity:</b> {name}\n<b>Status:</b> RAM Usage has dropped below threshold."
                        process_alert(
                            uid=uid, entity_name=name, metric='ram', condition_met=(ram_pct > mem_t), trigger_count=3,
                            alert_body=alert_body, recover_body=recover_body, log_trigger=f"RAM exceeded threshold ({ram_pct:.1f}%)", log_recover="RAM usage stabilized.",
                            down_since=0.0, is_game=False, global_mute=global_mute, cooldown_interval=cldn,
                            silent_resolve=False, settings=settings, alert_updates=alert_updates, notification_queue=notification_queue, event_logs=event_logs,
                        )

        # Single batched DB write phase
        try:
            w_conn = get_db_conn()
            try:
                for uid, name, e_type, target, port, uuid_str, loc, parent_uid, stack_group, inst_id in ctx.new_entities:
                    if uid in ignored_uids:
                        continue
                    w_conn.execute(
                        'INSERT OR IGNORE INTO monitored_targets (uid, name, entity_type, target_address, port, uuid, is_enabled, down_since, cooldown_interval, cpu_threshold, mem_threshold, location, parent_uid, stack_group, integration_id) VALUES (?, ?, ?, ?, ?, ?, 1, 0.0, 3600, 90.0, 90.0, ?, ?, ?, ?)',
                        (uid, name, e_type, target, port, uuid_str, loc, parent_uid, stack_group, inst_id),
                    )
                for stamp, uid in downtime_updates:
                    w_conn.execute('UPDATE monitored_targets SET down_since = ? WHERE uid = ?', (stamp, uid))

                w_conn.executemany(
                    'INSERT INTO metrics (uid, entity_name, entity_type, status, cpu_usage, mem_used, mem_total, disk_used, disk_total, net_in, net_out, ping_ms, packet_loss, jitter_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    ctx.metrics_batch,
                )
                w_conn.executemany(
                    'INSERT OR REPLACE INTO latest_metrics (uid, entity_name, entity_type, status, cpu_usage, mem_used, mem_total, disk_used, disk_total, net_in, net_out, ping_ms, packet_loss, jitter_ms, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)',
                    ctx.metrics_batch,
                )

                # Aggregate multi-instance Pi-hole stats cleanly into the HUD summary row
                if ctx.pihole_samples:
                    tot_q = sum(s['queries'] for s in ctx.pihole_samples)
                    tot_b = sum(s['blocked'] for s in ctx.pihole_samples)
                    max_d = max(s['domains'] for s in ctx.pihole_samples)
                    agg_pct = (tot_b / tot_q * 100.0) if tot_q > 0 else 0.0
                    agg_status = 'enabled' if any(s['status'] in ('enabled', 'active', 'blocking') for s in ctx.pihole_samples) else ctx.pihole_samples[0]['status']
                    w_conn.execute('DELETE FROM pihole_stats')
                    w_conn.execute(
                        'INSERT INTO pihole_stats (id, status, domains_blocked, queries_today, ads_blocked, ads_percentage) VALUES (1, ?, ?, ?, ?, ?)',
                        (agg_status, max_d, tot_q, tot_b, agg_pct),
                    )

                if alert_updates:
                    w_conn.executemany(
                        'INSERT INTO alert_state (uid, is_alerting, first_alert_time, last_alert_time, count) VALUES (?, ?, ?, ?, ?) ON CONFLICT(uid) DO UPDATE SET is_alerting=excluded.is_alerting, first_alert_time=excluded.first_alert_time, last_alert_time=excluded.last_alert_time, count=excluded.count',
                        alert_updates,
                    )

                if event_logs:
                    w_conn.executemany('INSERT INTO event_logs (entity_name, event_type, message) VALUES (?, ?, ?)', event_logs)

                if ctx.sys_updates:
                    w_conn.executemany("INSERT OR REPLACE INTO sys_settings (key, value) VALUES (?, ?)", ctx.sys_updates)

                w_conn.commit()
            finally:
                w_conn.close()
        except Exception as e:
            logging.error(f"Database Write Error: {e}")

    finally:
        executor.shutdown(wait=False)

    for msg in notification_queue:
        if not send_notification_sync(msg, settings):
            try:
                conn = get_db_conn()
                try:
                    conn.execute('INSERT INTO notification_queue (message) VALUES (?)', (msg,))
                    conn.commit()
                finally:
                    conn.close()
            except Exception as e:
                logging.error(f"Failed to append to notification queue: {e}")

    flush_notification_queue(settings)


def check_scheduled_reports():
    settings = get_settings()
    if settings.get('is_setup_complete') != '1':
        return
    report_cfg = get_report_config(settings)
    if not report_cfg.get("enabled") or not report_cfg.get("times"):
        return

    now_tz = get_tz_now(report_cfg["timezone"])
    today_prefix = now_tz.strftime("%Y-%m-%d")
    current_hhmm = now_tz.strftime("%H:%M")
    slot_key = f"{today_prefix}_{current_hhmm}"

    for old_key in [k for k in SENT_REPORTS if not k.startswith(today_prefix)]:
        SENT_REPORTS.discard(old_key)

    if current_hhmm in report_cfg["times"] and slot_key not in SENT_REPORTS:
        generate_full_report(f"📊 <b>HackNet Scheduled Report ({current_hhmm})</b>")
        SENT_REPORTS.add(slot_key)


if __name__ == "__main__":
    loop_count = 0
    try:
        while True:
            start_time = time.time()
            collect_and_store()
            check_scheduled_reports()
            loop_count += 1

            if loop_count >= 360:
                try:
                    conn = get_db_conn()
                    try:
                        conn.execute("DELETE FROM metrics WHERE timestamp <= datetime('now', '-7 days')")
                        conn.execute("DELETE FROM event_logs WHERE timestamp <= datetime('now', '-30 days')")
                        conn.execute("DELETE FROM notification_queue WHERE added_at <= datetime('now', '-3 days')")
                        conn.commit()
                        conn.execute("PRAGMA incremental_vacuum(16);")
                    finally:
                        conn.close()
                except Exception as e:
                    logging.error(f"Maintenance DB error: {e}")
                loop_count = 0

            sleep_duration = max(0, POLL_INTERVAL - (time.time() - start_time))
            end_sleep = time.time() + sleep_duration

            while time.time() < end_sleep:
                time.sleep(2.0)
                try:
                    conn = get_db_conn()
                    try:
                        fp = conn.execute("SELECT value FROM sys_settings WHERE key='force_poll'").fetchone()
                        if fp and fp[0] == '1':
                            conn.execute("UPDATE sys_settings SET value='0' WHERE key='force_poll'")
                            conn.commit()
                            break

                        tr = conn.execute("SELECT value FROM sys_settings WHERE key='trigger_report'").fetchone()
                        if tr and tr[0] == '1':
                            conn.execute("UPDATE sys_settings SET value='0' WHERE key='trigger_report'")
                            conn.commit()
                            generate_full_report("📊 <b>HackNet On-Demand Status Report</b>")
                    finally:
                        conn.close()
                except sqlite3.OperationalError:
                    pass
                except Exception as e:
                    logging.debug(f"Sub-loop DB error: {e}")

    except KeyboardInterrupt:
        pass
        
            


        


        

    
    



    


    
    
    


    
    

    

    

    







    

    





    


    

