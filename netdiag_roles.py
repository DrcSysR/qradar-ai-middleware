"""Ролі netdiag-бота (самообслуговування, етап E1 плану gcp/netdiag-bot/docs/plans/2026-12-03-self-service.md).

Дві ролі:
  admin — член будь-якої групи адмінів (або в allowlist netdiag_allowed_users): усе поточне меню + «Налаштування»;
  user  — будь-хто з домену, ЛИШЕ коли самообслуговування ввімкнене: тільки картка користувача.
None  — доступу немає.

Групи адмінів = break-glass група з конфігу (netdiag_allowed_group, типово noc@; завжди адмін, щоб помилкою
в налаштуваннях не можна було заблокувати всіх) + список admin_groups з БД (редагує адмін у картці).

Самообслуговування діє, лише коли ввімкнено ОБИДВА перемикачі: netdiag_selfservice_enabled у config.json
(рівень розгортання, типово false) і selfservice_enabled у налаштуваннях БД (оперативний вимикач, типово true).
Поки вимкнено — роль user не видається, і бот поводиться точно як до E1.
"""
from __future__ import annotations

import json
import re
import time

import netdiag

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ADMIN = "admin"
USER = "user"
MAX_ADMIN_GROUPS = 10

SETTINGS_SQL = """
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated_by TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS settings_log (ts INTEGER, user TEXT, k TEXT, old TEXT, new TEXT);
"""

# Значення за замовчуванням для налаштувань у БД (ключі без префікса netdiag_: їх редагують у картці, не в config.json).
SETTING_DEFAULTS = {
    "admin_groups": [],
    "selfservice_enabled": True,
    # Мережі самообслуговування (E2; підтверджено користувачем 2026-12-04, далі веде адмін у картці «Налаштування»).
    "corp_internal_nets": ["172.17.104.0/22", "172.17.96.0/21", "172.17.111.0/24", "172.17.30.0/24", "172.17.24.0/24",
                           "172.17.40.0/22", "172.17.64.0/24", "172.17.20.0/22", "192.168.48.0/21"],
    "vpn_pools": ["172.20.22.0/24", "172.20.23.0/24", "172.20.24.0/24", "172.20.27.0/24"],
    "user_denied_nets": ["172.17.6.0/24", "172.17.61.0/24", "172.17.62.0/24", "172.17.65.0/24", "172.17.160.0/21",
                         "172.18.48.0/21", "172.18.12.0/24"],
    "corp_external_nets": ["188.163.216.96/28", "212.1.102.28/30", "212.1.102.136/29", "82.207.23.25/32",
                           "185.59.227.216/29"],
}
# Затримки дій користувача (R11), секунди; None = дія вимкнена для користувачів, 0 = без затримки.
COOLDOWN_ACTIONS = {
    "check": "Перевірити моє підключення",
    "quality": "Якість зʼєднання",
    "speedtest": "Повний спідтест",
    "inet": "Інтернет на годину",
    "unblock": "Розблокувати домашню IP",
    "notify": "Повідомити IT",
    "link": "Запит посилання",
}
SETTING_DEFAULTS["user_cooldowns"] = {"check": 60, "quality": 60, "speedtest": 600, "inet": 3600, "unblock": 600,
                                      "notify": 300, "link": 30}
NET_LISTS = ("corp_internal_nets", "vpn_pools", "user_denied_nets", "corp_external_nets")
NET_LIST_TITLES = {
    "corp_internal_nets": "Внутрішні мережі (самообслуговування дозволене)",
    "vpn_pools": "Пули VPN (GlobalProtect, IKEv2)",
    "user_denied_nets": "Винятки (заборонені для користувачів)",
    "corp_external_nets": "Наші зовнішні адреси",
}
MAX_NETS = 64


def _db(cfg: dict):
    con = netdiag.db(cfg)
    con.executescript(SETTINGS_SQL)
    return con


def get_setting(cfg: dict, key: str):
    if key not in SETTING_DEFAULTS:
        raise KeyError(key)
    try:
        con = _db(cfg)
        try:
            row = con.execute("SELECT v FROM settings WHERE k = ?", (key,)).fetchone()
        finally:
            con.close()
        return json.loads(row["v"]) if row else SETTING_DEFAULTS[key]
    except Exception:
        return SETTING_DEFAULTS[key]


def get_setting_strict(cfg: dict, key: str):
    """Як get_setting, але помилка БД = виняток (для рішень про доступ: збій читання не має повертати типові списки)."""
    if key not in SETTING_DEFAULTS:
        raise KeyError(key)
    con = _db(cfg)
    try:
        row = con.execute("SELECT v FROM settings WHERE k = ?", (key,)).fetchone()
    finally:
        con.close()
    return json.loads(row["v"]) if row else SETTING_DEFAULTS[key]


def parse_nets(text: str) -> tuple[list[str] | None, str]:
    """Список мереж IPv4 з поля діалогу (через пробіл/кому/новий рядок) -> (["a.b.c.d/n", ...], "") або (None, помилка)."""
    import ipaddress
    out = []
    for t in re.split(r"[\s,;]+", (text or "").strip()):
        if not t:
            continue
        try:
            n = ipaddress.IPv4Network(t, strict=False)
        except ValueError:
            return None, f"Некоректна мережа: {t[:40]}"
        if n.prefixlen < 8:
            return None, f"Занадто широка мережа: {n}"
        if str(n) not in out:
            out.append(str(n))
    if len(out) > MAX_NETS:
        return None, f"Не більше {MAX_NETS} мереж у списку."
    return out, ""


DUR_RE = re.compile(r"^\s*(\d{1,6})\s*(с|сек|s|sec|хв|м|min|m|год|г|h|hr)?\s*$", re.I)
DUR_MULT = {"с": 1, "сек": 1, "s": 1, "sec": 1, "хв": 60, "м": 60, "min": 60, "m": 60, "год": 3600, "г": 3600,
            "h": 3600, "hr": 3600}


def parse_duration(text: str) -> tuple[bool, int | None, str]:
    """«30 с» / «1 хв» / «2 год» / «0» / «» -> (ok, секунди або None=вимкнено, помилка). Без одиниці — секунди."""
    t = (text or "").strip()
    if not t:
        return True, None, ""
    m = DUR_RE.match(t)
    if not m:
        return False, None, f"Не розумію «{t[:20]}»: число і одиниця с / хв / год, напр. «10 хв»."
    v = int(m.group(1)) * DUR_MULT.get((m.group(2) or "с").lower(), 1)
    if v > 7 * 86400:
        return False, None, "Не більше 7 діб."
    return True, v, ""


def human_duration(v) -> str:
    if v is None:
        return "вимкнено"
    if v == 0:
        return "без затримки"
    if v % 3600 == 0:
        return f"{v // 3600} год"
    if v % 60 == 0:
        return f"{v // 60} хв"
    return f"{v} с"


def set_setting(cfg: dict, key: str, value, user: str) -> None:
    """Записати налаштування; кожна зміна — рядок у settings_log (хто, коли, було/стало)."""
    if key not in SETTING_DEFAULTS:
        raise KeyError(key)
    new = json.dumps(value, ensure_ascii=False, sort_keys=True)
    now = int(time.time())
    con = _db(cfg)
    try:
        with con:
            row = con.execute("SELECT v FROM settings WHERE k = ?", (key,)).fetchone()
            old = row["v"] if row else json.dumps(SETTING_DEFAULTS[key], ensure_ascii=False, sort_keys=True)
            con.execute("INSERT INTO settings (k, v, updated_by, ts) VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(k) DO UPDATE SET v = excluded.v, updated_by = excluded.updated_by, ts = excluded.ts",
                        (key, new, user, now))
            con.execute("INSERT INTO settings_log (ts, user, k, old, new) VALUES (?, ?, ?, ?, ?)",
                        (now, user, key, old, new))
    finally:
        con.close()


def settings_log(cfg: dict, limit: int = 15) -> list:
    con = _db(cfg)
    try:
        return [dict(r) for r in con.execute(
            "SELECT ts, user, k, old, new FROM settings_log ORDER BY ts DESC, rowid DESC LIMIT ?", (limit,))]
    finally:
        con.close()


def breakglass_group(cfg: dict) -> str:
    g = (cfg.get("netdiag_allowed_group") or "").strip().lower()
    return g if EMAIL_RE.match(g) else ""


def admin_groups(cfg: dict) -> list[str]:
    """Break-glass група першою, далі групи з налаштувань (без дублікатів, лише валідні адреси)."""
    out = []
    for g in [breakglass_group(cfg)] + list(get_setting(cfg, "admin_groups") or []):
        g = str(g).strip().lower()
        if g and EMAIL_RE.match(g) and g not in out:
            out.append(g)
    return out


def selfservice_on(cfg: dict) -> bool:
    return bool(cfg.get("netdiag_selfservice_enabled")) and bool(get_setting(cfg, "selfservice_enabled"))


def resolve_role(cfg: dict, email: str, in_group) -> str | None:
    """in_group(cfg, email, group) -> bool (Cloud Identity; помилка = False, тобто не адмін)."""
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email):
        return None
    if email in {u.strip().lower() for u in cfg.get("netdiag_allowed_users") or []}:
        return ADMIN
    if not email.endswith("@" + (cfg.get("netdiag_allowed_domain") or "").lower()):
        return None
    for g in admin_groups(cfg):
        if in_group(cfg, email, g):
            return ADMIN
    return USER if selfservice_on(cfg) else None


def parse_groups(cfg: dict, text: str) -> tuple[list[str] | None, str]:
    """Список груп з поля діалогу (через кому/пробіл/новий рядок). Повертає (groups, "") або (None, помилка).
    Перевіряє лише формат і домен; існування групи перевіряє викликач (Cloud Identity groups:lookup)."""
    domain = (cfg.get("netdiag_allowed_domain") or "").lower()
    groups = []
    for g in re.split(r"[\s,;]+", (text or "").strip().lower()):
        if not g:
            continue
        if not EMAIL_RE.match(g) or len(g) > 120:
            return None, f"Некоректна адреса групи: {g[:60]}"
        if not g.endswith("@" + domain):
            return None, f"Група має бути в домені {domain}: {g[:60]}"
        if g not in groups:
            groups.append(g)
    if len(groups) > MAX_ADMIN_GROUPS:
        return None, f"Не більше {MAX_ADMIN_GROUPS} груп."
    bg = breakglass_group(cfg)
    return [g for g in groups if g != bg], ""
