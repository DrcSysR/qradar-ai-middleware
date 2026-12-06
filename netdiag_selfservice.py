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
IDENT_TTL = 1800         # визначення пристрою «живе» 30 хв: DHCP може віддати IP іншому — далі просимо перевірити знову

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
CREATE TABLE IF NOT EXISTS dm_spaces (email TEXT PRIMARY KEY, space TEXT NOT NULL, ts INTEGER NOT NULL, app TEXT);
CREATE TABLE IF NOT EXISTS ss_tokens (token TEXT PRIMARY KEY, email TEXT NOT NULL, action TEXT NOT NULL,
  space TEXT, thread TEXT, created INTEGER NOT NULL, exp INTEGER NOT NULL, used INTEGER, ip TEXT);
CREATE INDEX IF NOT EXISTS ss_tokens_email ON ss_tokens(email, created);
CREATE TABLE IF NOT EXISTS ss_ident (email TEXT PRIMARY KEY, ip TEXT NOT NULL, kind TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ss_cooldown (k TEXT PRIMARY KEY, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ss_log (ts INTEGER NOT NULL, email TEXT, action TEXT, ip TEXT, kind TEXT, result TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ss_log_ts ON ss_log(ts);
"""


def _db(cfg: dict):
    con = netdiag.db(cfg)
    con.executescript(roles.SETTINGS_SQL + SS_SQL)
    # CREATE TABLE IF NOT EXISTS не додає колонок у вже створену таблицю (E2 04.12 жила без msg)
    have = {r[1] for r in con.execute("PRAGMA table_info(ss_tokens)")}
    for col in ("msg", "app"):
        if col not in have:
            con.execute(f"ALTER TABLE ss_tokens ADD COLUMN {col} TEXT")
    if "app" not in {r[1] for r in con.execute("PRAGMA table_info(dm_spaces)")}:
        con.execute("ALTER TABLE dm_spaces ADD COLUMN app TEXT")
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
def mint(cfg: dict, email: str, action: str, space: str, thread: str, msg: str = "",
         app: str = "classic") -> tuple[str | None, int]:
    """-> (token, 0) або (None, секунд до наступної спроби)."""
    now = int(time.time())
    con = _db(cfg)
    try:
        with con:
            con.execute("DELETE FROM ss_tokens WHERE exp < ?", (now - 86400,))
            tok = secrets.token_urlsafe(24)
            con.execute("INSERT INTO ss_tokens (token, email, action, space, thread, msg, created, exp, app) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (tok, email, action, space, thread, msg, now, now + TOKEN_TTL, app))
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
            r = con.execute("SELECT email, action, space, thread, msg, app FROM ss_tokens WHERE token = ?", (token,)).fetchone()
        return dict(r)
    finally:
        con.close()


def get_ident(cfg: dict, email: str) -> dict | None:
    """Останнє визначення пристрою, якщо свіже (IDENT_TTL)."""
    con = _db(cfg)
    try:
        r = con.execute("SELECT ip, kind, ts FROM ss_ident WHERE email = ?", (email,)).fetchone()
    finally:
        con.close()
    if not r or time.time() - r["ts"] > IDENT_TTL:
        return None
    return dict(r)


def last_result(cfg: dict, email: str, action: str = "check") -> dict | None:
    """Останній результат дії (ss_log) за IDENT_TTL — для звернення в IT."""
    con = _db(cfg)
    try:
        r = con.execute("SELECT ts, ip, kind, result, detail FROM ss_log WHERE email = ? AND action = ? AND ts >= ? "
                        "ORDER BY ts DESC LIMIT 1", (email, action, int(time.time()) - IDENT_TTL)).fetchone()
    finally:
        con.close()
    return dict(r) if r else None


# ============================================================================ затримки дій (R11)
OK, WAIT, DISABLED, ERROR = "ok", "wait", "disabled", "error"


def cooldown_take(cfg: dict, email: str, action: str, extra: tuple = ()) -> tuple[str, int]:
    """Перевірити і ЗАПИСАТИ затримку атомарно (до будь-якої роботи). extra — додаткові ключі (напр. IP).
    -> (OK|WAIT|DISABLED|ERROR, unix-час, коли можна повторити). Помилка БД/налаштувань = ERROR (відмова)."""
    now = int(time.time())
    try:
        cds = roles.get_setting_strict(cfg, "user_cooldowns") or {}
        if action not in cds:
            cds = {**roles.SETTING_DEFAULTS["user_cooldowns"], **cds}
        gap = cds.get(action)
        if gap is None:
            return DISABLED, 0
        gap = int(gap)
        if gap <= 0:
            return OK, now
        keys = [f"{action}|u|{email}"] + [f"{action}|{x}" for x in extra]
        con = _db(cfg)
        try:
            con.isolation_level = None
            con.execute("BEGIN IMMEDIATE")
            try:
                last = 0
                for k in keys:
                    r = con.execute("SELECT ts FROM ss_cooldown WHERE k = ?", (k,)).fetchone()
                    if r:
                        last = max(last, int(r["ts"]))
                if now - last < gap:
                    con.execute("ROLLBACK")
                    return WAIT, last + gap
                for k in keys:
                    con.execute("INSERT INTO ss_cooldown (k, ts) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET ts = excluded.ts",
                                (k, now))
                con.execute("DELETE FROM ss_cooldown WHERE ts < ?", (now - 8 * 86400,))
                con.execute("COMMIT")
            except Exception:
                con.execute("ROLLBACK")
                raise
        finally:
            con.close()
        return OK, now
    except Exception:
        return ERROR, 0


def cooldown_text(status: str, until: int) -> str:
    if status == WAIT:
        return f"⏳ Цю дію можна повторити о {time.strftime('%H:%M', time.localtime(until))}."
    if status == DISABLED:
        return "Ця дія зараз вимкнена адміністратором."
    return "⚠️ Зараз не вдалося перевірити обмеження — спробуйте за хвилину."


# ============================================================================ спрощений висновок для користувача
# Фіксований набір результатів: користувач НЕ бачить свіч/порт/точку/NPS (лише адмін).
VERDICTS = {
    "ok": ("✅ Мережа в порядку", "З боку мережі проблем не видно. Якщо щось не працює — опишіть це кнопкою «Повідомити IT»."),
    "wifi_weak": ("📶 Слабкий сигнал Wi-Fi", "Підійдіть ближче до точки доступу або перейдіть у приміщення з кращим покриттям."),
    "wifi_unstable": ("🔁 Зʼєднання Wi-Fi нестабільне", "Пристрій перепідключається. Вимкніть і ввімкніть Wi-Fi; якщо повторюється — повідомте IT."),
    "wifi_busy": ("🚦 Точка доступу перевантажена", "Зараз багато пристроїв на цій точці; швидкість може бути нижчою."),
    "auth": ("🔐 Пристрій не пройшов авторизацію в мережі", "Повідомте IT — потрібна перевірка облікового запису або сертифіката пристрою."),
    "cable": ("🔌 Проблема з кабелем або портом", "Перевірте, що кабель щільно вставлений; спробуйте інший кабель або розетку."),
    "not_seen": ("❓ Пристрій зараз не видно в мережі", "Можливо, він щойно перепідключився. Спробуйте ще раз за хвилину."),
    "vpn": ("🔒 Ви підключені через VPN", "Підключення до мережі компанії працює (сторінка відкрилась через VPN)."),
}


def simplify(res: dict) -> tuple[str, str]:
    """Структура netdiag.diagnose_fast -> (код висновку, середовище). Без жодних технічних деталей."""
    med = res.get("medium")
    if med == "wifi":
        w = res.get("wifi") or {}
        h = res.get("history") or {}
        if (w.get("pm_state") and w.get("pm_state") != "RUN") or w.get("status") in (8, 9):
            return "auth", "Wi-Fi"
        rssi = w.get("rssi")
        if isinstance(rssi, int) and rssi <= -75:
            return "wifi_weak", "Wi-Fi"
        if h.get("reconnects", 0) >= 1 or h.get("absent", 0) >= 2 or h.get("roams", 0) >= 3:
            return "wifi_unstable", "Wi-Fi"
        if isinstance(w.get("util"), int) and w["util"] >= 60:
            return "wifi_busy", "Wi-Fi"
        if isinstance(rssi, int) and rssi <= -67:
            return "wifi_weak", "Wi-Fi"
        return "ok", "Wi-Fi"
    if med == "vpn":
        return "vpn", "VPN"
    if med == "vm":
        return "ok", "віртуальна машина"
    if med == "wifi_gone":
        return "wifi_unstable", "Wi-Fi"
    if med == "wifi_unknown":
        return "auth", "Wi-Fi"
    if med == "wired":
        tr = res.get("wired") or {}
        e = tr.get("edge") or {}
        if not tr.get("found") or not e:
            return "not_seen", "кабель"
        dx = e.get("dot1x") or {}
        if dx.get("port") == "unauthorized" or dx.get("pae") in ("held", "connecting", "authenticating") or e.get("pvid") == 500:
            return "auth", "кабель"
        if e.get("oper") == "down" or (e.get("in_err") or 0) + (e.get("out_err") or 0) > 1000 or \
                (isinstance(e.get("speed"), int) and 0 < e["speed"] < 1000):
            return "cable", "кабель"
        return "ok", "кабель"
    return "not_seen", "—"


def sanitize_user_text(t: str, limit: int = 500) -> str:
    """Текст користувача для вебхука Chat: без розмітки згадок/посилань (<users/all>, <url|label>) і зайвого."""
    t = " ".join((t or "").split())[:limit]
    return t.replace("<", "‹").replace(">", "›")


def remember(cfg: dict, email: str, ip: str, kind: str) -> None:
    con = _db(cfg)
    try:
        with con:
            con.execute("INSERT INTO ss_ident (email, ip, kind, ts) VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(email) DO UPDATE SET ip = excluded.ip, kind = excluded.kind, ts = excluded.ts",
                        (email, ip, kind, int(time.time())))
    finally:
        con.close()


def remember_dm(cfg: dict, email: str, space: str, app: str = "classic") -> None:
    """The user's DM space with the bot, learned from Chat events (the app cannot look it up by email)."""
    con = _db(cfg)
    try:
        with con:
            con.execute("INSERT INTO dm_spaces (email, space, ts, app) VALUES (?, ?, ?, ?) "
                        "ON CONFLICT(email) DO UPDATE SET space = excluded.space, ts = excluded.ts, app = excluded.app",
                        (email, space, int(time.time()), app))
    finally:
        con.close()


def forget_dm(cfg: dict, email: str) -> None:
    con = _db(cfg)
    try:
        with con:
            con.execute("DELETE FROM dm_spaces WHERE email = ?", (email,))
    finally:
        con.close()


def get_dm(cfg: dict, email: str) -> tuple[str, str] | None:
    """-> (space, app) of the user's DM with the bot, or None."""
    con = _db(cfg)
    try:
        r = con.execute("SELECT space, app FROM dm_spaces WHERE email = ?", (email,)).fetchone()
    finally:
        con.close()
    return (r[0], r[1] or "classic") if r else None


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
