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
}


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
