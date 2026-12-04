"""Самообслуговування netdiag, етап E2: одноразове посилання «визначити мій пристрій» і фільтр мереж (R3, R14, R15).

Потік: кнопка в Chat -> mint() -> посилання https://netdiag.modern-expo.ua/i/<token> (зсередини DNS веде на nginx2, той
пускає лише приватні адреси і передає X-Real-IP) -> GET лише показує сторінку (нічого не витрачає: попередній перегляд
посилань і сканери не «з'їдають» токен) -> POST погашає токен атомарно -> classify(IP) -> запис ідентифікації ->
відповідь у тред бота. Нічого, крім визначення, на E2 не виконується.

Токен — випадковий (24 байти), зберігається в БД разом з email/тредом/строком; TTL 5 хв, одноразовий. Секрету немає.
Списки мереж читаються суворо: помилка БД = відмова (fail closed), не типові значення.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import time

import netdiag
import netdiag_roles as roles

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32}$")
TOKEN_TTL = 300
MINT_GAP = 30            # не частіше ніж раз на 30 с на людину (повна таблиця затримок — E3)

INTERNAL, VPN, DENIED, CORP_EXTERNAL, EXTERNAL, INVALID = "internal", "vpn", "denied", "corp_external", "external", "invalid"
KIND_TEXT = {
    INTERNAL: "офісна мережа",
    VPN: "VPN (GlobalProtect / IKEv2)",
    DENIED: "мережа, з якої самообслуговування недоступне",
    CORP_EXTERNAL: "зовнішня адреса компанії",
    EXTERNAL: "інтернет (поза мережею компанії)",
    INVALID: "невідома адреса",
}

SS_SQL = """
CREATE TABLE IF NOT EXISTS ss_tokens (token TEXT PRIMARY KEY, email TEXT NOT NULL, action TEXT NOT NULL,
  space TEXT, thread TEXT, created INTEGER NOT NULL, exp INTEGER NOT NULL, used INTEGER, ip TEXT);
CREATE INDEX IF NOT EXISTS ss_tokens_email ON ss_tokens(email, created);
CREATE TABLE IF NOT EXISTS ss_ident (email TEXT PRIMARY KEY, ip TEXT NOT NULL, kind TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ss_log (ts INTEGER NOT NULL, email TEXT, action TEXT, ip TEXT, kind TEXT, result TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ss_log_ts ON ss_log(ts);
"""


def _db(cfg: dict):
    con = netdiag.db(cfg)
    con.executescript(roles.SETTINGS_SQL + SS_SQL)
    # CREATE TABLE IF NOT EXISTS не додає колонок у вже створену таблицю (E2 04.12 жила без msg)
    if "msg" not in {r[1] for r in con.execute("PRAGMA table_info(ss_tokens)")}:
        con.execute("ALTER TABLE ss_tokens ADD COLUMN msg TEXT")
        con.commit()
    return con


def log_event(cfg: dict, email: str, action: str, ip: str, kind: str, result: str, detail: str = "") -> None:
    con = _db(cfg)
    try:
        with con:
            con.execute("INSERT INTO ss_log (ts, email, action, ip, kind, result, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (int(time.time()), email, action, ip, kind, result, detail[:300]))
    finally:
        con.close()


# ============================================================================ класифікація IP
def _nets(cfg: dict, key: str) -> list:
    return [ipaddress.IPv4Network(n, strict=False) for n in roles.get_setting_strict(cfg, key)]


def classify(cfg: dict, ip: str) -> str:
    """Порядок: винятки -> VPN -> внутрішні -> наші зовнішні -> інтернет. Будь-яка помилка списків = DENIED."""
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return INVALID
    try:
        lists = {k: _nets(cfg, k) for k in roles.NET_LISTS}
    except Exception:
        return DENIED
    if any(a in n for n in lists["user_denied_nets"]):
        return DENIED
    if any(a in n for n in lists["vpn_pools"]):
        return VPN
    if any(a in n for n in lists["corp_internal_nets"]):
        return INTERNAL
    if any(a in n for n in lists["corp_external_nets"]):
        return CORP_EXTERNAL
    if a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast:
        return DENIED           # приватна, але не з дозволених списків (сервери, невідомі VLAN)
    return EXTERNAL


# ============================================================================ токени
def mint(cfg: dict, email: str, action: str, space: str, thread: str, msg: str = "") -> tuple[str | None, int]:
    """-> (token, 0) або (None, секунд до наступної спроби)."""
    now = int(time.time())
    con = _db(cfg)
    try:
        with con:
            row = con.execute("SELECT MAX(created) AS c FROM ss_tokens WHERE email = ?", (email,)).fetchone()
            last = row["c"] if row and row["c"] else 0
            if now - last < MINT_GAP:
                return None, MINT_GAP - (now - last)
            con.execute("DELETE FROM ss_tokens WHERE exp < ?", (now - 86400,))
            tok = secrets.token_urlsafe(24)
            con.execute("INSERT INTO ss_tokens (token, email, action, space, thread, msg, created, exp) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (tok, email, action, space, thread, msg, now, now + TOKEN_TTL))
        return tok, 0
    finally:
        con.close()


def peek(cfg: dict, token: str) -> dict | None:
    """Чи дійсний токен (без погашення) — для GET-сторінки."""
    if not TOKEN_RE.match(token or ""):
        return None
    con = _db(cfg)
    try:
        r = con.execute("SELECT email, action, exp, used FROM ss_tokens WHERE token = ?", (token,)).fetchone()
    finally:
        con.close()
    if not r or r["used"] or r["exp"] < time.time():
        return None
    return dict(r)


def redeem(cfg: dict, token: str, ip: str) -> dict | None:
    """Атомарно погасити токен. -> {email, action, space, thread} або None (недійсний/прострочений/використаний)."""
    if not TOKEN_RE.match(token or ""):
        return None
    now = int(time.time())
    con = _db(cfg)
    try:
        with con:
            cur = con.execute("UPDATE ss_tokens SET used = ?, ip = ? WHERE token = ? AND used IS NULL AND exp >= ?",
                              (now, ip, token, now))
            if cur.rowcount != 1:
                return None
            r = con.execute("SELECT email, action, space, thread, msg FROM ss_tokens WHERE token = ?", (token,)).fetchone()
        return dict(r)
    finally:
        con.close()


def remember(cfg: dict, email: str, ip: str, kind: str) -> None:
    con = _db(cfg)
    try:
        with con:
            con.execute("INSERT INTO ss_ident (email, ip, kind, ts) VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(email) DO UPDATE SET ip = excluded.ip, kind = excluded.kind, ts = excluded.ts",
                        (email, ip, kind, int(time.time())))
    finally:
        con.close()


# ============================================================================ сторінка
def page(title: str, body: str, form_token: str = "", nonce: str = "", close: bool = False) -> str:
    """Мінімальна сторінка без зовнішніх ресурсів. form_token -> форма POST з автосабмітом (inline-скрипт з nonce);
    close -> кнопка «Закрити» (window.close(); браузер може не дозволити закрити вкладку — тоді підказка)."""
    e = netdiag._e
    form = ""
    if form_token:
        form = (f'<form id="f" method="post" action="/i/{form_token}">'
                '<button type="submit">Визначити цей пристрій</button></form>'
                f'<script nonce="{nonce}">document.getElementById("f").submit();</script>')
    elif close and nonce:
        form = ('<p><button id="close" type="button">Закрити</button></p>'
                '<p id="hint" style="display:none;color:#5f6368">Браузер не дозволив закрити вкладку — закрийте її вручну.</p>'
                f'<script nonce="{nonce}">document.getElementById("close").addEventListener("click",function(){{'
                'window.close();setTimeout(function(){document.getElementById("hint").style.display="block";},300);});'
                '</script>')
    return ("<!doctype html><html lang=\"uk\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{e(title)}</title><style>body{{font-family:sans-serif;max-width:36em;margin:3em auto;padding:0 1em}}"
            "button{font-size:1.1em;padding:.5em 1em}</style></head>"
            f"<body><h2>{e(title)}</h2><p>{body}</p>{form}</body></html>")
