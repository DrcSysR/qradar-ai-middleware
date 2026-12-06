"""Google Chat-бот діагностики підключення (netdiag): користувач пише IP (або MAC) —
бот відповідає, де пристрій: Wi-Fi (точка, сигнал, стан, історія 15 хв) чи дріт (свіч,
порт, 802.1X), і що каже NPS про авторизацію. Логіка — `netdiag.py`.

Окремий процес від тріажу (`app.py`/gunicorn :5000): свої таймаути, свій перезапуск.
Запуск (systemd `netdiag-bot.service`):
  uvicorn netdiag_bot:app --host 172.17.61.225 --port 5010 --ssl-certfile … --ssl-keyfile …

Ланцюг: Google Chat → https://netdiag.modern-expo.ua/chat (nginx2, публічно — Google
дзвонить зі своїх адрес) → https://172.17.61.225:5010/chat (TLS, nginx2 перевіряє наш
самопідписаний серт за пінінгом).

Захист (кожен запит):
  1. джерело TCP — лише `netdiag_trusted_proxies` (nginx2); інакше 403;
  2. Bearer — OIDC-токен Google з aud = `netdiag_chat_audience`, iss accounts.google.com,
     email chat@system.gserviceaccount.com (режим автентифікації «HTTP endpoint URL»);
     формат JWT/kid перевіряється до будь-якої мережі, ключі Google кешуються (`_google_certs`);
  3. користувач (event.user, HUMAN) — у домені `netdiag_allowed_domain` і в групі
     `netdiag_allowed_group` (Cloud Identity, SA з роллю Groups Reader) або в списку
     `netdiag_allowed_users`. Усе інше — відмова (deny by default);
  4. ліміт запитів на користувача; IP — лише з `netdiag_allowed_networks`.
"""
from __future__ import annotations

import asyncio
import base64
import calendar
import contextvars
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from logging.handlers import RotatingFileHandler

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

import netdiag
import netdiag_addon as addon
import netdiag_ai
import netdiag_oui
import netdiag_pa
import netdiag_roles as roles
import netdiag_selfservice as ss
import netdiag_wired
import netdiag_ui as ui
import tracker

BASE_DIR = netdiag.BASE_DIR
LOG_FILE = os.path.join(BASE_DIR, "netdiag_bot.log")

_h = RotatingFileHandler(LOG_FILE, maxBytes=5_000_000, backupCount=3, encoding="utf-8") \
    if os.access(BASE_DIR, os.W_OK) else logging.StreamHandler()
logging.basicConfig(level=logging.INFO, handlers=[_h], format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("netdiag_bot")

CHAT_ISSUER = "chat@system.gserviceaccount.com"
GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")
CI_API = "https://cloudidentity.googleapis.com/v1"
CI_SCOPE = "https://www.googleapis.com/auth/cloud-identity.groups.readonly"
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

BOT_DEFAULTS = {
    "netdiag_trusted_proxies": ["172.17.61.166"],
    "netdiag_chat_audience": "https://netdiag.modern-expo.ua/chat",
    "netdiag_allowed_domain": "modern-expo.com",
    "netdiag_allowed_group": "noc@modern-expo.com",
    "netdiag_allowed_users": [],
    "netdiag_sa_key_file": os.path.join(BASE_DIR, "netdiag_sa.json"),
    "netdiag_rate_per_minute": 6,
    "netdiag_dhcp_hours": 24,
    "netdiag_reply_budget_seconds": 26,
    "netdiag_selfservice_enabled": False,
    "netdiag_selfservice_base_url": "https://netdiag.modern-expo.ua",
}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def conf() -> dict:
    cfg = netdiag.load_config()
    for k, v in BOT_DEFAULTS.items():
        if cfg.get(k) in (None, ""):
            cfg[k] = v
    return cfg


# ============================================================================ автентифікація
_greq = None


def _google_request():
    global _greq
    if _greq is None:
        import requests
        from google.auth.transport import requests as greqs
        _greq = greqs.Request(session=requests.Session())
    return _greq


# Ключі Google кешуються (Cache-Control max-age), а сміття відсіюється ДО мережі: інакше кожен
# зовнішній запит з `Bearer <будь-що>` змушував бота качати сертифікати з googleapis (DoS-підсилювач).
GOOGLE_CERTS_URL = "https://www.googleapis.com/oauth2/v1/certs"
JWT_RE = re.compile(r"^[A-Za-z0-9_-]{10,2000}\.[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,1000}$")
CERTS_MIN_REFRESH = 60          # не частіше раз на хвилину на невідомий kid (ротація ключів Google)
_certs_lock = threading.Lock()
_certs: dict[str, str] = {}
_certs_exp = 0.0
_certs_fetched = 0.0


def _jwt_kid(token: str) -> str | None:
    """kid з заголовка JWT, якщо це схоже на RS256-токен Google; інакше None (без жодних мережевих звернень)."""
    import base64
    import json
    if len(token) > 7000 or not JWT_RE.match(token):
        return None
    try:
        h = token.split(".", 1)[0]
        hdr = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
    except Exception:
        return None
    if not isinstance(hdr, dict) or hdr.get("alg") != "RS256":
        return None
    kid = hdr.get("kid")
    return kid if isinstance(kid, str) and re.fullmatch(r"[A-Za-z0-9_-]{8,64}", kid) else None


def _google_certs(kid: str) -> dict[str, str]:
    """Кеш сертифікатів Google. Невідомий kid при свіжому кеші перекачує не частіше CERTS_MIN_REFRESH."""
    global _certs, _certs_exp, _certs_fetched
    with _certs_lock:
        now = time.time()
        if kid in _certs and now < _certs_exp:
            return _certs
        if now - _certs_fetched < CERTS_MIN_REFRESH:   # і після невдалої спроби — теж пауза
            return _certs
        _certs_fetched = now
        r = _google_request().session.get(GOOGLE_CERTS_URL, timeout=10)
        r.raise_for_status()
        certs = r.json()
        if not isinstance(certs, dict) or not certs:
            raise ValueError("empty certs")
        m = re.search(r"max-age=(\d+)", r.headers.get("Cache-Control", ""))
        _certs = {str(k): str(v) for k, v in certs.items()}
        _certs_exp = now + min(int(m.group(1)) if m else 3600, 6 * 3600)
        return _certs


def verify_chat_token(token: str, audience: str) -> bool:
    return verify_google_token(token, audience, CHAT_ISSUER, "chat")


def verify_google_token(token: str, audience: str, email: str, what: str) -> bool:
    """Google-signed OIDC token: iss accounts.google.com, aud = our endpoint URL, email = the expected Google SA."""
    from google.auth import jwt
    if not audience or not email:
        return False
    kid = _jwt_kid(token)
    if not kid:
        log.warning(f"{what} token rejected: malformed")
        return False
    try:
        certs = _google_certs(kid)
        if kid not in certs:
            log.warning("chat token rejected: unknown kid")
            return False
        claims = jwt.decode(token, certs={kid: certs[kid]}, audience=audience, clock_skew_in_seconds=30)
    except Exception as e:  # будь-яка помилка перевірки = відмова
        log.warning(f"{what} token rejected: {type(e).__name__}")
        return False
    ok = (claims.get("iss") in GOOGLE_ISSUERS and str(claims.get("email", "")).lower() == email.lower()
          and claims.get("email_verified", False))
    if not ok:     # aud already matched; the signer email is not a secret and is needed to configure a new project
        log.warning(f"{what} token rejected: issuer/email email={str(claims.get('email', ''))[:120]}")
    return ok


_ci_lock = threading.Lock()
_ci_session = None
_group_name: dict[str, str] = {}
_member_cache: dict[tuple, tuple[bool, float]] = {}


def _ci(cfg: dict):
    global _ci_session
    with _ci_lock:
        if _ci_session is None:
            from google.auth.transport.requests import AuthorizedSession
            from google.oauth2 import service_account
            creds = service_account.Credentials.from_service_account_file(cfg.get("netdiag_sa_key_file"), scopes=[CI_SCOPE])
            _ci_session = AuthorizedSession(creds)
        return _ci_session


def in_group(cfg: dict, email: str, group: str) -> bool:
    key = (group, email)
    now = time.monotonic()
    hit = _member_cache.get(key)
    if hit and hit[1] > now:
        return hit[0]
    try:
        s = _ci(cfg)
        if group not in _group_name:
            r = s.get(f"{CI_API}/groups:lookup", params={"groupKey.id": group}, timeout=10)
            r.raise_for_status()
            _group_name[group] = r.json()["name"]
        r = s.get(f"{CI_API}/{_group_name[group]}/memberships:checkTransitiveMembership",
                  params={"query": f"member_key_id == '{email}'"}, timeout=10)  # email провалідований regex — без лапок
        r.raise_for_status()
        member = bool(r.json().get("hasMembership"))
    except Exception as e:
        log.error(f"group check failed ({group}): {type(e).__name__}")
        return False
    _member_cache[key] = (member, now + 120)
    return member


def group_exists(cfg: dict, group: str) -> bool:
    """Чи існує група в Cloud Identity (перед збереженням у admin_groups). Помилка = False."""
    try:
        if group in _group_name:
            return True
        r = _ci(cfg).get(f"{CI_API}/groups:lookup", params={"groupKey.id": group}, timeout=10)
        if r.status_code != 200:
            return False
        _group_name[group] = r.json()["name"]
        return True
    except Exception as e:
        log.error(f"group lookup failed ({group}): {type(e).__name__}")
        return False


def user_role(cfg: dict, email: str) -> str | None:
    """admin | user | None — див. netdiag_roles. Поки самообслуговування вимкнене: admin = як старе authorized()."""
    return roles.resolve_role(cfg, email, in_group)


def authorized(cfg: dict, email: str) -> bool:
    return user_role(cfg, email) is not None


def is_dm(event: dict) -> bool:
    sp = event.get("space") or {}
    return sp.get("type") == "DM" or sp.get("spaceType") == "DIRECT_MESSAGE" or bool(sp.get("singleUserBotDm"))


# ============================================================================ Chat API (асинхронні відповіді)
CHAT_SCOPE = "https://www.googleapis.com/auth/chat.bot"
SPACE_RE = re.compile(r"^spaces/[A-Za-z0-9_-]{1,64}$")
THREAD_RE = re.compile(r"^spaces/[A-Za-z0-9_-]{1,64}/threads/[A-Za-z0-9_-]{1,64}$")
_chat_session = None
_bg_tasks: set = set()


# Two Chat app flavours during the migration (EA), converted in place in project me-network-diagnistics: "classic"
# (/chat) and "addon" (/addon). Both send with the same project SA (netdiag_sa_key_file) unless
# netdiag_addon_sa_key_file overrides it; the stored app (tokens, DMs, AI jobs) decides how buttons are written.
APPS = ("classic", "addon")
APP: contextvars.ContextVar[str] = contextvars.ContextVar("netdiag_chat_app", default="classic")
_chat_sessions: dict[str, object] = {}


def use_app(app) -> str:
    """Set the current request/task app from a stored value (unknown -> classic). Returns the app."""
    a = app if app in APPS else "classic"
    APP.set(a)
    return a


def _chat(cfg: dict):
    app = APP.get()
    with _ci_lock:
        if app not in _chat_sessions:
            from google.auth.transport.requests import AuthorizedSession
            from google.oauth2 import service_account
            key = cfg.get("netdiag_sa_key_file")
            if app == "addon" and cfg.get("netdiag_addon_sa_key_file"):
                key = cfg.get("netdiag_addon_sa_key_file")
            creds = service_account.Credentials.from_service_account_file(key, scopes=[CHAT_SCOPE])
            _chat_sessions[app] = AuthorizedSession(creds)
        return _chat_sessions[app]


def _for_app(body: dict) -> dict:
    """Cards posted over REST by the add-on app need the endpoint URL in every button (see netdiag_addon)."""
    if APP.get() == "addon":
        return addon.rewrite_actions(body, conf().get("netdiag_addon_audience"))
    return body


def chat_post(cfg: dict, space: str, body: dict, thread: str = "") -> bool:
    """Повідомлення від імені застосунку (SA проєкту Chat app, scope chat.bot) — для відповідей,
    які не вкладаються в синхронний таймаут Chat (діалог чекає лише ~8 с)."""
    if not SPACE_RE.match(space or ""):
        log.error("chat_post: некоректний space")
        return False
    msg = _for_app({k: v for k, v in body.items() if k in ("text", "cardsV2", "fallbackText")})
    params = {}
    if thread and THREAD_RE.match(thread):
        msg["thread"] = {"name": thread}
        params["messageReplyOption"] = "REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"
    try:
        r = _chat(cfg).post(f"https://chat.googleapis.com/v1/{space}/messages", params=params, json=msg, timeout=20)
    except Exception as e:
        log.error(f"chat_post: {type(e).__name__}")
        return False
    if r.status_code >= 300:
        log.error(f"chat_post HTTP {r.status_code}: {r.text[:300]}")
        return False
    return True


MSG_RE = re.compile(r"^spaces/[A-Za-z0-9_-]{1,64}/messages/[A-Za-z0-9_.-]{1,128}$")


def chat_patch(cfg: dict, msg_name: str, body: dict) -> bool:
    """Замінити вміст власного повідомлення застосунку (картка меню змінюється на місці, як у боті тривог)."""
    if not MSG_RE.match(msg_name or ""):
        return False
    msg = {k: body.get(k) for k in ("text", "cardsV2")}
    msg = _for_app({"text": msg["text"] or "", "cardsV2": msg["cardsV2"] or []})
    try:
        r = _chat(cfg).patch(f"https://chat.googleapis.com/v1/{msg_name}", params={"updateMask": "text,cardsV2"},
                             json=msg, timeout=20)
    except Exception as e:
        log.error(f"chat_patch: {type(e).__name__}")
        return False
    if r.status_code >= 300:
        log.error(f"chat_patch HTTP {r.status_code}: {r.text[:300]}")
        return False
    return True


def event_msg(event: dict) -> str:
    return (event.get("message") or {}).get("name", "")


def deliver(cfg: dict, space: str, thread: str, msg_name: str, body: dict) -> bool:
    """Асинхронний результат: спершу замінити картку, з якої натиснули (msg_name); не вийшло — новим повідомленням у тред."""
    if msg_name and chat_patch(cfg, msg_name, body):
        return True
    return chat_post(cfg, space, body, thread)


def spawn(coro) -> None:
    t = asyncio.create_task(coro)
    _bg_tasks.add(t)
    t.add_done_callback(_bg_tasks.discard)


def tag_action(body: dict, aid: str) -> dict:
    """ID дії в підзаголовок картки — щоб тред у чаті зіставлявся з рядками журналу."""
    try:
        h = body["cardsV2"][0]["card"].setdefault("header", {})
        h["subtitle"] = (h.get("subtitle", "") + f" · дія #{aid}").lstrip(" ·")
    except (KeyError, IndexError, TypeError):
        pass
    return body


async def diag_async(cfg: dict, raw: str, pa: bool, space: str, thread: str, email: str, aid: str, msg: str = "") -> None:
    t0 = time.monotonic()
    body = ui.screen(tag_action(await diag_body(cfg, raw, pa), aid))
    ok = await asyncio.to_thread(deliver, cfg, space, thread, msg, body)
    log.info(f"[#{aid}] diag done user={email} delivered={ok} in {time.monotonic() - t0:.1f}s thread={thread or '-'}")


_rate: dict[str, list[float]] = {}


def rate_ok(cfg: dict, email: str) -> bool:
    now = time.monotonic()
    q = [t for t in _rate.get(email, []) if now - t < 60]
    if len(q) >= int(cfg.get("netdiag_rate_per_minute")):
        _rate[email] = q
        return False
    q.append(now)
    _rate[email] = q
    return True


# ============================================================================ діагностика
def _qradar(cfg: dict) -> tuple[str, dict]:
    return f"{cfg['qradar_url']}/api", {"SEC": cfg["qradar_token"], "Accept": "application/json", "Version": "20.0"}


async def run_query(cfg: dict, text: str) -> dict:
    """Повна діагностика → тіло відповіді Chat (cardsV2 + fallbackText)."""
    deadline = time.monotonic() + float(cfg.get("netdiag_reply_budget_seconds"))
    res = await asyncio.to_thread(netdiag.diagnose_fast, cfg, text)
    if res.get("error") == "no_target":
        return {"text": netdiag.render_fast(res)}
    api, headers = _qradar(cfg)
    notes: list[str] = []
    nps = None
    minutes = int(cfg.get("netdiag_nps_minutes") or 60)
    # QRadar — самопідписаний серт (як і в app.py/tracker), трафік лише в LAN
    async with httpx.AsyncClient(verify=False, timeout=20) as client:
        if not res.get("mac") and res.get("ip"):
            left = deadline - time.monotonic()
            if left > 6:
                aql = netdiag.dhcp_aql(res["ip"], None, int(cfg.get("netdiag_dhcp_hours")),
                                       cfg.get("track_dhcp_logsource") or "LinuxDHCP @ dhcp1")
                ev = await tracker.run_aql(client, api, headers, aql, min(left - 4, 15)) or []
                for e in ev:
                    m = netdiag.DHCP_RE.search(e.get("p") or "")
                    if m and m.group(1) == res["ip"]:
                        notes.append(f"📒 DHCP: остання видача {res['ip']} → {m.group(2)}"
                                     + (f" ({m.group(3)})" if m.group(3) else "")
                                     + f" о {time.strftime('%d.%m %H:%M', time.localtime(int(e['ts']) // 1000))}")
                        res = await asyncio.to_thread(netdiag.diagnose_fast, cfg, f"{res['ip']} {m.group(2)}")
                        break
                else:
                    notes.append(f"📒 DHCP: за {cfg.get('netdiag_dhcp_hours')} год видач цього IP немає — адреса статична або не з наших пулів.")
        mac = res.get("mac")
        if mac:
            left = deadline - time.monotonic()
            if left > 4:
                ev = await tracker.run_aql(client, api, headers, netdiag.nps_aql(mac, minutes), min(left - 2, 20))
                nps = None if ev is None else [netdiag.parse_nps(e) for e in ev]
    body = netdiag.render_card(res, nps, notes, minutes)
    # wifi_unknown: MAC за WLC, але без асоціації — типова скарга «не підключається»
    if res.get("medium") in ("wifi", "wifi_gone", "wifi_unknown") and res.get("mac"):
        body["_ai"] = {"mac": res["mac"], "ip": res.get("ip") or ""}   # для кнопки розширеної аналітики
    elif res.get("medium") == "wired" and res.get("mac") and ((res.get("wired") or {}).get("edge") or {}).get("ip"):
        e = res["wired"]["edge"]
        body["_ai"] = {"mac": res["mac"], "ip": res.get("ip") or "", "m": "wired", "sw": e["ip"],
                       "ifn": str(e.get("ifname") or "")[:48], "ifi": str(e.get("ifindex") or ""), "bp": str(e.get("bport") or "")}
    return body


MEMO_RE = re.compile(r"^\s*/?(памятка|команди|commands?|cmds?)\s*$", re.I)
DIAG_RE = re.compile(r"^\s*(діагностика|діаг|diag)\b", re.I)

HELP = ("Я діагностую підключення пристрою. Надішліть його *IP* (або MAC), напр. `172.17.104.25`.\n"
        "Покажу: Wi-Fi чи кабель; для Wi-Fi — точку, SSID, сигнал/SNR, стан на контролері і історію за 15 хв; "
        "для кабелю — свіч, порт, швидкість, помилки, 802.1X; і що каже NPS (чому не авторизувався).")


# ============================================================================ розширена аналітика: обробник черги
_ai_wake = asyncio.Event()


async def ai_run_wifi(cfg: dict, job: dict) -> None:
    """Wi-Fi: знімки WLC + локація + QRadar DHCP/NPS/PA → LLM → картка в тред."""
    t0 = time.monotonic()
    mins = int(netdiag_ai.opt(cfg, "netdiag_ai_minutes"))
    mac, ip = job["mac"], job.get("ip") or ""
    now = int(time.time())
    sf = await asyncio.to_thread(netdiag_ai.snapshot_facts, cfg, mac, mins)
    loc = await asyncio.to_thread(netdiag_ai.location_facts, cfg, mac, sf.get("ap_macs") or [], mins)
    api, headers = _qradar(cfg)
    async with httpx.AsyncClient(verify=False, timeout=20) as client:
        q = [tracker.run_aql(client, api, headers, netdiag_ai.dhcp_mac_aql(mac, mins), 60),
             tracker.run_aql(client, api, headers, netdiag.nps_aql(mac, mins), 60)]
        if ip:
            q += [tracker.run_aql(client, api, headers, netdiag_ai.dhcp_ip_aql(ip, mins), 60),
                  tracker.run_aql(client, api, headers, netdiag_ai.pa_aql(ip, mins), 90)]
        got = await asyncio.gather(*q, return_exceptions=True)
    got = [None if isinstance(g, BaseException) else g for g in got] + [None, None]
    dh = netdiag_ai.dhcp_facts(got[0], mac)
    np_ = netdiag_ai.nps_facts(got[1])
    others, owned, pa = None, None, None
    if ip:
        acks = netdiag_ai.ip_acks(got[2], ip)
        others = netdiag_ai.ip_other_macs(acks, mac)
        if acks is not None:
            owned = netdiag_ai.ip_ownership(acks, mac, now - mins * 60, now, ip in (sf.get("ips") or []))
            pa = netdiag_ai.pa_facts(got[3], owned)
    hint_lines = netdiag_ai.hints(sf, dh, np_, loc, pa)
    t1 = time.monotonic()
    llm, err, llm_s = None, "для пристрою немає жодних даних за вікно", 0.0
    if sf.get("present") or (dh and dh.get("events")) or (np_ and (np_.get("granted") or np_.get("denied"))) \
            or (pa and pa.get("events")):
        prompt = netdiag_ai.build_prompt(netdiag_ai.facts_lines(sf, dh, np_, loc, pa), hint_lines,
                                         job.get("complaint") or "other", job.get("details") or "")
        llm, err, llm_s, attempts = await netdiag_ai.ask_llm(cfg, prompt)
        log.info(f"[#{job['id']}] ai llm ok={bool(llm)} err={err or '-'} {llm_s:.0f}s attempts={attempts}")
    timing = {"queue": job["started"] - job["created"], "collect": t1 - t0, "llm": llm_s}
    ips = sorted(set((sf.get("ips") or []) + ((dh or {}).get("ips") or [])))
    dv = await asyncio.to_thread(netdiag_oui.vendor, cfg, mac)
    body = netdiag_ai.render(job, [f"Пристрій: вендор за MAC — {dv['vendor'] or 'невідомий'}"
                                   + (f"; WLC визначає тип як {sf['devtype']}" if sf.get("devtype") else "") + "."]
                             + netdiag_ai.facts_lines(sf, dh, np_, loc, pa), hint_lines, llm, err, timing,
                             netdiag_ai.model_label(cfg), others, owned, ips, mins, "Wi-Fi")
    body["cardsV2"][0]["card"]["sections"].append(ui.result_actions(ip or mac, False))
    ok = await asyncio.to_thread(chat_post, cfg, job["space"], body, job.get("thread") or "")
    await asyncio.to_thread(netdiag_ai.finish, cfg, job["id"], netdiag_ai.DONE if ok else netdiag_ai.ERROR,
                            f"llm={'ok' if llm else err} delivered={ok}")
    log.info(f"[#{job['id']}] ai done user={job.get('email')} mac={mac} delivered={ok} in {time.monotonic() - t0:.0f}s")


async def _qradar_common(cfg: dict, mac: str, ip: str, mins: int, now: int, seen_ip_on_wlc: bool):
    """DHCP за MAC, NPS, власність IP і Palo Alto — спільне для Wi-Fi і кабелю."""
    api, headers = _qradar(cfg)
    async with httpx.AsyncClient(verify=False, timeout=20) as client:
        q = [tracker.run_aql(client, api, headers, netdiag_ai.dhcp_mac_aql(mac, mins), 60),
             tracker.run_aql(client, api, headers, netdiag.nps_aql(mac, mins), 60)]
        if ip:
            q += [tracker.run_aql(client, api, headers, netdiag_ai.dhcp_ip_aql(ip, mins), 60),
                  tracker.run_aql(client, api, headers, netdiag_ai.pa_aql(ip, mins), 90)]
        got = await asyncio.gather(*q, return_exceptions=True)
    got = [None if isinstance(g, BaseException) else g for g in got] + [None, None]
    dh = netdiag_ai.dhcp_facts(got[0], mac)
    np_ = netdiag_ai.nps_facts(got[1])
    others, owned, pa = None, None, None
    if ip:
        acks = netdiag_ai.ip_acks(got[2], ip)
        others = netdiag_ai.ip_other_macs(acks, mac)
        if acks is not None:
            owned = netdiag_ai.ip_ownership(acks, mac, now - mins * 60, now, seen_ip_on_wlc)
            pa = netdiag_ai.pa_facts(got[3], owned)
    return dh, np_, others, owned, pa


async def ai_run_wired(cfg: dict, job: dict) -> None:
    """Кабель: порт (SNMP + MAU), LibreNMS (події/syslog порту й свіча), NetBox (місце), QRadar DHCP/NPS/PA → LLM → картка."""
    t0 = time.monotonic()
    mins = int(netdiag_ai.opt(cfg, "netdiag_ai_minutes"))
    now = int(time.time())
    mac, ip = job["mac"], job.get("ip") or ""
    try:
        ctx = json.loads(job.get("ctx") or "{}")
    except ValueError:
        ctx = {}
    notes = []
    tr = await asyncio.to_thread(netdiag.wired_trace, cfg, mac, None)
    edge = tr.get("edge") if tr.get("found") else None
    if edge and ctx.get("sw") and (edge.get("ip") != ctx["sw"] or (ctx.get("ifn") and edge.get("ifname") != ctx["ifn"])):
        notes.append(f"Пристрій зараз на {edge.get('switch')} {edge.get('ifname')} (під час діагностики був на {ctx['sw']} {ctx.get('ifn')}).")
    if not edge and ctx.get("sw") and ctx.get("bp"):
        info = (netdiag.switches(cfg) or {}).get(ctx["sw"]) or {}
        d = await asyncio.to_thread(netdiag._safe_port, ctx["sw"], info, int(ctx["bp"]), float(netdiag.opt(cfg, "netdiag_snmp_timeout")))
        edge = {"ip": ctx["sw"], "switch": info.get("name", ctx["sw"]), **(d or {})}
        notes.append("Зараз MAC на свічах не видно — дані взято за портом, де він був під час діагностики.")
    if not edge:
        await asyncio.to_thread(chat_post, cfg, job["space"], {"text": (
            f"⚠️ Аналітика {ip or mac} (дія #{job['id']}): не вдалося визначити порт підключення — запустіть діагностику ще раз.")},
            job.get("thread") or "")
        await asyncio.to_thread(netdiag_ai.finish, cfg, job["id"], netdiag_ai.ERROR, "no edge port")
        return
    ifindex = edge.get("ifindex") or (int(ctx["ifi"]) if ctx.get("ifi") else None)
    ifname = edge.get("ifname") or ctx.get("ifn") or ""
    link = edge.get("speed") if isinstance(edge.get("speed"), int) else None
    mau_t = asyncio.to_thread(netdiag_wired.mau_info, cfg, edge["ip"], ifindex, link) if ifindex else asyncio.sleep(0, result={})
    ln_t = asyncio.to_thread(netdiag_wired.librenms_facts, cfg, edge["ip"], ifname, edge.get("bport"), ifindex, mins)
    nb_t = asyncio.to_thread(netdiag_wired.netbox_facts, cfg, edge["ip"], ifname)
    q_t = _qradar_common(cfg, mac, ip, mins, now, False)
    pm_t = asyncio.to_thread(netdiag_wired.port_macs, cfg, edge["ip"], edge.get("bport") or (int(ctx["bp"]) if ctx.get("bp") else None), mac)
    got = await asyncio.gather(mau_t, ln_t, nb_t, q_t, pm_t, return_exceptions=True)
    for name, g in zip(("MAU", "LibreNMS", "NetBox", "QRadar", "FDB"), got):
        if isinstance(g, BaseException):
            log.warning(f"[#{job['id']}] ai(wired) {name} failed: {type(g).__name__}: {g}")
    mau = got[0] if isinstance(got[0], dict) else {}
    ln = None if isinstance(got[1], BaseException) else got[1]
    nb = None if isinstance(got[2], BaseException) else got[2]
    dh, np_, others, owned, pa = got[3] if not isinstance(got[3], BaseException) else (None, None, None, None, None)
    pm = got[4] if isinstance(got[4], dict) else None
    hint_lines = netdiag_wired.hints(edge, mau, ln, pm)
    if dh and dh.get("grants", 0) >= 6 and (dh.get("grant_regular_pct") or 0) >= 50:
        hint_lines.append(f"⚠️ DHCP видає адресу заново {dh['grants']} разів, кожні ~{dh.get('grant_period_s')} с — пристрій "
                          "регулярно перепідключається (лінк або мережевий стек ПК).")
    hint_lines += netdiag_ai.common_hints(dh, np_, pa)
    if not hint_lines:
        hint_lines.append("✅ За правилами явних проблем за вікно не видно.")
    dv = await asyncio.to_thread(netdiag_oui.vendor, cfg, mac)
    facts = [f"Пристрій: вендор за MAC — {dv['vendor'] or 'невідомий'}" + (f" (тип: {dv['kind']})" if dv.get("kind") else "") + "."] \
        + netdiag_wired.facts_lines(edge, mau, ln, nb, pm) + netdiag_ai._qradar_lines(dh, np_, None, pa)
    t1 = time.monotonic()
    llm, err, llm_s, attempts = await netdiag_ai.ask_llm(cfg, netdiag_ai.build_prompt(
        ["Підключення: КАБЕЛЬ."] + facts, hint_lines, job.get("complaint") or "other", job.get("details") or ""))
    log.info(f"[#{job['id']}] ai(wired) llm ok={bool(llm)} err={err or '-'} {llm_s:.0f}s attempts={attempts}")
    timing = {"queue": job["started"] - job["created"], "collect": t1 - t0, "llm": llm_s}
    body = netdiag_ai.render(job, facts, hint_lines, llm, err, timing, netdiag_ai.model_label(cfg), others, owned,
                             (dh or {}).get("ips"), mins, "кабель", notes)
    body["cardsV2"][0]["card"]["sections"].append(ui.result_actions(ip or mac, False))
    ok = await asyncio.to_thread(chat_post, cfg, job["space"], body, job.get("thread") or "")
    await asyncio.to_thread(netdiag_ai.finish, cfg, job["id"], netdiag_ai.DONE if ok else netdiag_ai.ERROR,
                            f"wired llm={'ok' if llm else err} delivered={ok}")
    log.info(f"[#{job['id']}] ai(wired) done user={job.get('email')} mac={mac} sw={edge['ip']} port={ifname} "
             f"delivered={ok} in {time.monotonic() - t0:.0f}s")


async def ai_run(cfg: dict, job: dict) -> None:
    if job.get("medium") == "wired":
        await ai_run_wired(cfg, job)
    else:
        await ai_run_wifi(cfg, job)


async def ai_worker() -> None:
    """Одна задача за раз (llm01 і так одна; черга — порядок і пріоритет людини над тріажем)."""
    try:
        n = await asyncio.to_thread(netdiag_ai.recover, conf())
        if n:
            log.info(f"ai worker: {n} незавершених задач повернуто в чергу")
    except Exception as e:
        log.error(f"ai worker recover: {type(e).__name__}: {e}")
    while True:
        try:
            cfg = conf()
            job, expired = await asyncio.to_thread(netdiag_ai.claim, cfg)
            for x in expired:
                use_app(x.get("app"))
                await asyncio.to_thread(chat_post, cfg, x["space"], {"text": (
                    f"⌛ Аналітика {x.get('ip') or x['mac']} (дія #{x['id']}) не дочекалась черги — запустіть ще раз."
                )}, x.get("thread") or "")
            if not job:
                _ai_wake.clear()
                try:
                    await asyncio.wait_for(_ai_wake.wait(), timeout=30)
                except asyncio.TimeoutError:
                    pass
                continue
            use_app(job.get("app"))
            log.info(f"[#{job['id']}] ai start mac={job['mac']} waited={job['started'] - job['created']}s")
            try:
                await ai_run(cfg, job)
            except Exception as e:
                log.exception(f"[#{job['id']}] ai failed: {e}")
                await asyncio.to_thread(netdiag_ai.finish, cfg, job["id"], netdiag_ai.ERROR, f"{type(e).__name__}: {e}")
                await asyncio.to_thread(chat_post, cfg, job["space"], {"text": (
                    f"⚠️ Аналітика {job.get('ip') or job['mac']} (дія #{job['id']}) впала з помилкою — деталі в журналі бота."
                )}, job.get("thread") or "")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.error(f"ai worker loop: {type(e).__name__}: {e}")
            await asyncio.sleep(10)


@app.on_event("startup")
async def _start_ai_worker():
    spawn(ai_worker())
    spawn(unblock_poller())


# ============================================================================ HTTP
@app.get("/healthz")
async def healthz():
    return {"ok": True}


# ============================================================================ самообслуговування: /i/<token> (E2)
SS_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{n}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"


def _ss_html(html: str, status: int = 200, nonce: str = "x") -> HTMLResponse:
    return HTMLResponse(html, status_code=status, headers={
        "Content-Security-Policy": SS_CSP.format(n=nonce), "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"})


def _ss_client_ip(cfg: dict, request: Request) -> str | None:
    """IP клієнта — лише з X-Real-IP, і лише якщо запит прийшов від довіреного проксі (nginx2). Прямий запит у
    172.17.61.225:5010 з LAN (ядро його не фільтрує) підробленим заголовком нічого не дасть: peer не nginx2 -> None."""
    peer = request.client.host if request.client else ""
    if peer not in set(cfg.get("netdiag_trusted_proxies")):
        return None
    ip = (request.headers.get("x-real-ip") or "").strip()
    try:
        import ipaddress
        return str(ipaddress.IPv4Address(ip))
    except ValueError:
        return None


SS_BAD_LINK = ss.page("Посилання недійсне", "Посилання застаріло (діє 5 хв) або вже використане. Натисніть кнопку в боті ще раз.")


@app.get("/i/{token}")
async def ss_get(token: str, request: Request):
    cfg = conf()
    if _ss_client_ip(cfg, request) is None:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    if not ss.TOKEN_RE.match(token) or not await asyncio.to_thread(ss.peek, cfg, token):
        return _ss_html(SS_BAD_LINK, 410)
    nonce = secrets.token_urlsafe(12)
    return _ss_html(ss.page("Визначення пристрою", "Зачекайте секунду…", form_token=token, nonce=nonce), nonce=nonce)


@app.post("/i/{token}")
async def ss_post(token: str, request: Request):
    cfg = conf()
    ip = _ss_client_ip(cfg, request)
    if ip is None:
        return JSONResponse({"error": "forbidden"}, status_code=403)
    if not ss.TOKEN_RE.match(token):
        return _ss_html(SS_BAD_LINK, 410)
    t = await asyncio.to_thread(ss.redeem, cfg, token, ip)
    if not t:
        return _ss_html(SS_BAD_LINK, 410)
    use_app(t.get("app"))            # results go back through the app that issued the link
    email = t["email"]
    if t.get("action") not in ("check", "ident", "inet"):
        await asyncio.to_thread(ss.log_event, cfg, email, "ident", ip, "-", "wrong_action")
        log.info(f"ss-redeem user={email} ip={ip} action={t.get('action')} result=wrong_action")
        return _ss_html(ss.page("Не те посилання", "Це посилання — для розблокування домашньої IP: відкрийте його "
                                "вдома, без VPN."), 403)
    role = await asyncio.to_thread(user_role, cfg, email)       # ще раз: самообслуговування могли вимкнути
    if role is None:
        await asyncio.to_thread(ss.log_event, cfg, email, "ident", ip, "-", "no_role")
        log.info(f"ss-redeem user={email} ip={ip} result=no_role")
        return _ss_html(ss.page("Недоступно", "Самообслуговування зараз вимкнене."), 403)
    if t.get("action") == "inet":
        return await ss_inet_redeem(cfg, t, ip, role == roles.ADMIN)
    kind = await asyncio.to_thread(ss.classify, cfg, ip)
    ok = kind in (ss.INTERNAL, ss.VPN)
    if ok:
        await asyncio.to_thread(ss.remember, cfg, email, ip, kind)
    await asyncio.to_thread(ss.log_event, cfg, email, "ident", ip, kind, "ok" if ok else "refused")
    log.info(f"ss-redeem user={email} ip={ip} kind={kind} action={t.get('action')}")
    e = netdiag._e
    nonce = secrets.token_urlsafe(12)
    if ok and t.get("action") == "check":
        why = await take(cfg, email, "check", role == roles.ADMIN)
        if why:
            body = {"text": why}
        else:
            spawn(user_check(cfg, t, ip, kind))    # відповідь сторінці одразу: nginx2 чекає 15 с, перевірка — до 25 с
            body = {"text": f"🔎 Перевіряю підключення пристрою <b>{e(ip)}</b>… результат зʼявиться тут."}
        if t.get("space") or t.get("msg"):
            spawn(asyncio.to_thread(deliver, cfg, t.get("space") or "", t.get("thread") or "", t.get("msg") or "",
                                    ui.screen(body)))
        html = ss.page("Перевіряю", f"Ваш пристрій: <b>{e(ip)}</b> ({ss.KIND_TEXT[kind]}). Результат — у чаті з ботом, "
                       "цю сторінку можна закрити.", nonce=nonce, close=True)
        return _ss_html(html, 200, nonce=nonce)
    if ok:
        msg = f"✅ Пристрій визначено: <b>{e(ip)}</b> — {ss.KIND_TEXT[kind]}."
        html = ss.page("Готово", f"Ваш пристрій: <b>{e(ip)}</b> ({ss.KIND_TEXT[kind]}). Результат — у чаті з ботом, цю сторінку можна закрити.",
                       nonce=nonce, close=True)
    else:
        msg = (f"⛔ Адреса {e(ip)} — {ss.KIND_TEXT[kind]}. Звідси самообслуговування недоступне: відкрийте посилання з "
               "робочого компʼютера в офісі або з підключеним VPN.")
        html = ss.page("Недоступно з цього пристрою", msg, nonce=nonce, close=True)
    if t.get("space") or t.get("msg"):
        spawn(asyncio.to_thread(deliver, cfg, t.get("space") or "", t.get("thread") or "", t.get("msg") or "",
                                ui.screen({"text": msg})))
    return _ss_html(html, 200 if ok else 403, nonce=nonce)


async def ss_inet_redeem(cfg: dict, t: dict, ip: str, admin: bool) -> HTMLResponse:
    """«Інтернет на годину» from the bot: the IP is the one that opened the link (R4), never typed."""
    email = t["email"]
    code, kind, text = await inet_core(cfg, email, ip, admin)
    await asyncio.to_thread(ss.log_event, cfg, email, "inet", ip, kind, code)
    log.info(f"ss-inet user={email} ip={ip} kind={kind} result={code}")
    if t.get("space") or t.get("msg"):
        spawn(asyncio.to_thread(deliver, cfg, t.get("space") or "", t.get("thread") or "", t.get("msg") or "",
                                ui.screen({"text": text})))
    nonce = secrets.token_urlsafe(12)
    title = "Готово" if code == "ok" else "Не виконано"
    return _ss_html(ss.page(title, text, nonce=nonce, close=True), 200 if code == "ok" else 403, nonce=nonce)


@app.post("/chat")
async def chat(request: Request):
    cfg = conf()
    peer = request.client.host if request.client else ""
    if peer not in set(cfg.get("netdiag_trusted_proxies")):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    if not await asyncio.to_thread(verify_chat_token, token.strip(), cfg.get("netdiag_chat_audience")):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    try:
        event = await request.json()
    except Exception:
        return JSONResponse({"error": "bad request"}, status_code=400)
    if not isinstance(event, dict):
        return JSONResponse({"error": "bad request"}, status_code=400)

    return JSONResponse(await handle_event(cfg, event))


@app.post("/addon")
async def addon_event(request: Request):
    """Workspace add-on flavour of the same bot (EA): Google OIDC of the add-on SA, event translated to the classic shape."""
    cfg = conf()
    peer = request.client.host if request.client else ""
    if peer not in set(cfg.get("netdiag_trusted_proxies")):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    if not cfg.get("netdiag_addon_enabled"):
        return JSONResponse({"error": "not found"}, status_code=404)
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    if not await asyncio.to_thread(verify_google_token, token.strip(), cfg.get("netdiag_addon_audience"),
                                   cfg.get("netdiag_addon_sa_email"), "addon"):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    try:
        raw = await request.json()
    except Exception:
        return JSONResponse({"error": "bad request"}, status_code=400)
    event = addon.to_classic(raw) if isinstance(raw, dict) else None
    if event is None:
        return JSONResponse({})
    use_app("addon")
    return JSONResponse(addon.from_classic(await handle_event(cfg, event), cfg.get("netdiag_addon_audience")))


async def handle_event(cfg: dict, event: dict) -> dict:
    """One Chat event (classic shape), already authenticated. Returns the classic-dialect reply."""
    etype = event.get("type")
    user = event.get("user") or {}
    email = (user.get("email") or "").strip().lower() if user.get("type") == "HUMAN" else ""
    dm_space = (event.get("space") or {}).get("name", "") if is_dm(event) else ""
    if etype == "REMOVED_FROM_SPACE" and email and dm_space:
        await asyncio.to_thread(ss.forget_dm, cfg, email)
    if etype not in ("MESSAGE", "ADDED_TO_SPACE", "CARD_CLICKED"):
        return ({})
    role = await asyncio.to_thread(user_role, cfg, email)
    if role is not None and email and SPACE_RE.match(dm_space):
        await asyncio.to_thread(ss.remember_dm, cfg, email, dm_space, APP.get())    # where to send form results
    if role is None:
        log.info(f"deny user={email or '?'} event={etype}")
        if event.get("isDialogEvent"):
            return (ui.dialog_error("У вас немає доступу до діагностики мережі."))
        return ({"text": "⛔ У вас немає доступу до діагностики мережі. Зверніться до NOC."})
    note = ""
    if role == roles.ADMIN and not is_dm(event) and await asyncio.to_thread(roles.selfservice_on, cfg):
        # адмінські дії і технічні деталі — лише в особистому чаті (тут їх бачили б усі учасники простору)
        role, note = roles.USER, "Адмінські функції доступні лише в особистому чаті з ботом."
    if role == roles.USER:
        return (await user_event(cfg, event, email, note))
    if etype == "CARD_CLICKED":
        try:
            return (ui.as_screen(await card_clicked(cfg, event, email)))
        except Exception as e:
            log.exception(f"card click failed: {e}")
            if event.get("isDialogEvent"):
                return (ui.dialog_error("Внутрішня помилка — деталі в журналі бота."))
            return ({"actionResponse": {"type": "NEW_MESSAGE"}, "text": "⚠️ Внутрішня помилка — деталі в журналі бота."})
    text = ((event.get("message") or {}).get("argumentText") or (event.get("message") or {}).get("text") or "")[:500]
    pa = await asyncio.to_thread(pa_allowed, cfg, email)
    if etype == "ADDED_TO_SPACE" or not text.strip() or text.strip().lower() in ("help", "/help", "допомога", "?", "меню", "menu", "/menu", "start", "/start"):
        log.info(f"home user={email} event={etype} dm={is_dm(event)}")
        return (ui.home(email, pa, settings=is_dm(event), unblock=unblock_on(cfg)))
    if MEMO_RE.match(text):
        return ({"text": ui.memo(pa)})
    if text.strip().lower() in ("налаштування", "settings", "/settings"):
        if not is_dm(event):
            return ({"text": "Налаштування — лише в особистому чаті з ботом."})
        return (await asyncio.to_thread(settings_body, cfg))
    if not rate_ok(cfg, email):
        return ({"text": "⏳ Забагато запитів — спробуйте за хвилину."})
    cmd = netdiag_pa.parse_command(text)
    if cmd and cmd["op"] == "log":
        if not pa:
            return ({"text": "⛔ Дії на Palo Alto вам не дозволені."})
        return (await asyncio.to_thread(netdiag_pa.log_card, cfg, 0))
    if cmd and cmd["op"] == "list":
        if not pa:
            return ({"text": "⛔ Дії на Palo Alto вам не дозволені."})
        return (await asyncio.to_thread(netdiag_pa.blocks_card, cfg))
    if DIAG_RE.match(text) and not (netdiag.parse_ip(text, cfg) or netdiag.parse_mac(text)):
        return ({"text": "Потрібен IP або MAC. Напр. `діагностика 172.17.104.25`.\n\n" + ui.memo(pa)})
    if cmd:
        log.info(f"pa-ask user={email} op={cmd['op']} ip={cmd.get('ip')}")
        if not pa:
            return ({"text": "⛔ Дії на Palo Alto вам не дозволені."})
        p, err = netdiag_pa.validate(cfg, cmd["op"], cmd.get("ip"), cmd.get("hours"), desc=cmd.get("desc", ""))
        if not p:
            return ({"text": f"⚠️ {err}\n\n{netdiag_pa.HELP_PA}"})
        return (await asyncio.to_thread(netdiag_pa.confirm_card, cfg, p))
    target = netdiag.parse_ip(text, cfg) or netdiag.parse_mac(text)
    log.info(f"query user={email} target={target or '-'} dm={is_dm(event)}")
    if not target:
        return (ui.home(email, pa, settings=is_dm(event), unblock=unblock_on(cfg)))
    return (await diag_body(cfg, text, pa))


async def diag_body(cfg: dict, text: str, pa: bool) -> dict:
    try:
        body = await run_query(cfg, text)
    except Exception as e:
        log.exception(f"diagnose failed: {e}")
        return {"text": "⚠️ Діагностика впала з помилкою — деталі в журналі netdiag_bot.log."}
    ai = body.pop("_ai", None)
    if "cardsV2" in body:
        body["cardsV2"][0]["card"]["sections"].append(
            ui.result_actions(netdiag.parse_ip(text, cfg) or netdiag.parse_mac(text), pa, ai))
    return body


def pa_allowed(cfg: dict, email: str) -> bool:
    """Дії на PA — окрема група (типово та сама noc@); allowlist netdiag_allowed_users теж діє."""
    email = (email or "").strip().lower()
    if email in {u.strip().lower() for u in cfg.get("netdiag_allowed_users") or []}:
        return True
    group = (cfg.get("netdiag_pa_group") or netdiag_pa.DEFAULTS["netdiag_pa_group"]).strip().lower()
    return bool(EMAIL_RE.match(email)) and email.endswith("@" + cfg.get("netdiag_allowed_domain").lower()) \
        and in_group(cfg, email, group)


def _click_params(event: dict) -> tuple[str, dict]:
    common = event.get("common") or {}
    fn = common.get("invokedFunction") or (event.get("action") or {}).get("actionMethodName") or ""
    params = dict(common.get("parameters") or {})
    for kv in (event.get("action") or {}).get("parameters") or []:
        if isinstance(kv, dict) and "key" in kv:
            params.setdefault(kv["key"], kv.get("value"))
    return fn, {k: str(v)[:(160 if k == "d" else 64)] for k, v in params.items()}


IFNAME_RE = re.compile(r"^[A-Za-z0-9/._:\- ]{1,48}$")


def _ai_ctx(cfg: dict, prm: dict) -> dict:
    """Контекст порту з параметрів кнопки — недовірений ввід: свіч має бути в нашому списку, решта — за форматом."""
    if prm.get("m") != "wired":
        return {}
    sw = netdiag.parse_ip(prm.get("sw", ""), cfg) or ""
    if not sw or sw not in (netdiag.switches(cfg) or {}):
        return {}
    ctx = {"m": "wired", "sw": sw}
    if IFNAME_RE.match(prm.get("ifn", "")):
        ctx["ifn"] = prm["ifn"]
    for k in ("ifi", "bp"):
        if str(prm.get(k, "")).isdigit():
            ctx[k] = str(int(prm[k]))
    return ctx


async def in_thread(cfg: dict, event: dict, resp: dict) -> dict:
    """Every non-dialog reply to a button click goes into the thread of the clicked (menu) message, not as a new
    top-level message. Sync NEW_MESSAGE responses are re-posted through the Chat API into that thread; if that
    fails (or there is no thread) the original sync response is returned unchanged."""
    if (resp.get("actionResponse") or {}).get("type") != "NEW_MESSAGE":
        return resp
    space = (event.get("space") or {}).get("name", "")
    thread = ((event.get("message") or {}).get("thread") or {}).get("name", "")
    if not (space and thread and THREAD_RE.match(thread)):
        return resp
    body = {k: v for k, v in resp.items() if k != "actionResponse"}
    if await asyncio.to_thread(chat_post, cfg, space, body, thread):
        return {}
    return resp


# ============================================================================ роль «користувач» (E1)
# Default-deny: користувачу доступні ЛИШЕ кнопки з цього списку. Усе інше (діагностика будь-якої IP, Palo Alto,
# аналітика, журнал, налаштування) — відмова ще до будь-якої роботи. Новий обробник для користувача = додати сюди.
USER_FNS = frozenset({"show_home", "ss_check", "ss_ident", "dlg_notify", "submit_notify", "ss_unblock", "ss_inet"})
SETTINGS_FNS = frozenset({"set_show", "dlg_admin_groups", "submit_admin_groups", "set_ss", "dlg_nets", "submit_nets",
                          "dlg_cooldowns", "submit_cooldowns"})
SS_FNS = frozenset({"ss_check", "ss_ident", "dlg_notify", "submit_notify", "ss_unblock", "ss_inet"})
USER_DENY = "Ця дія доступна лише адміністраторам мережі."


async def user_event(cfg: dict, event: dict, email: str, note: str = "") -> dict:
    etype = event.get("type")
    if etype == "CARD_CLICKED":
        fn, _ = _click_params(event)
        if fn not in USER_FNS:
            log.info(f"user-deny user={email} fn={fn or '-'}")
            if event.get("isDialogEvent"):
                return ui.dialog_error(USER_DENY)
            return ui.as_screen({"actionResponse": {"type": "NEW_MESSAGE"}, "text": "⛔ " + USER_DENY})
        if fn in SS_FNS:
            return ui.as_screen(await ss_click(cfg, event, fn, email, admin=False))
        return ui.as_screen({"actionResponse": {"type": "UPDATE_MESSAGE"}, **ui.user_home(note, unblock_on(cfg))})
    log.info(f"user-home user={email} event={etype}")
    return ui.user_home(note, unblock_on(cfg))


def unblock_on(cfg: dict) -> bool:
    return str(cfg.get("netdiag_unblock_base_url") or "").startswith("https://") and \
        bool(cfg.get("netdiag_unblock_subscription"))


def settings_body(cfg: dict) -> dict:
    return ui.settings_card(roles.admin_groups(cfg), roles.breakglass_group(cfg),
                            bool(cfg.get("netdiag_selfservice_enabled")),
                            bool(roles.get_setting(cfg, "selfservice_enabled")), roles.settings_log(cfg),
                            {k: roles.get_setting(cfg, k) for k in roles.NET_LISTS}, roles.NET_LIST_TITLES,
                            cooldowns_text(cfg))


def cooldowns_text(cfg: dict) -> str:
    cds = {**roles.SETTING_DEFAULTS["user_cooldowns"], **(roles.get_setting(cfg, "user_cooldowns") or {})}
    return "<br>".join(f"{t}: <b>{roles.human_duration(cds.get(k))}</b>" for k, t in roles.COOLDOWN_ACTIONS.items())


async def take(cfg: dict, email: str, action: str, admin: bool, extra: tuple = ()) -> str:
    """Затримка дії: "" = можна, інакше текст відмови (і запис у журнал). Адмінам не діє."""
    if admin:
        return ""
    st, until = await asyncio.to_thread(ss.cooldown_take, cfg, email, action, extra)
    if st == ss.OK:
        return ""
    await asyncio.to_thread(ss.log_event, cfg, email, action, "", "-", "cooldown_" + st)
    log.info(f"ss-cooldown user={email} action={action} status={st}")
    return ss.cooldown_text(st, until)


_user_diag_sem = asyncio.Semaphore(3)    # кожна перевірка — SNMP на всі свічі; паралельно не більше трьох


async def ss_click(cfg: dict, event: dict, fn: str, email: str, admin: bool) -> dict:
    """Дії самообслуговування. Ціль (IP) ніколи не береться з параметрів кнопки чи форми — лише з визначення на сервері."""
    new = {"actionResponse": {"type": "NEW_MESSAGE"}}
    if fn == "dlg_notify":
        idn = await asyncio.to_thread(ss.get_ident, cfg, email)
        return ui.dlg_notify(f"{idn['ip']} ({ss.KIND_TEXT[idn['kind']]})" if idn else "")
    if fn == "submit_notify":
        return await notify_submit(cfg, event, email, admin)
    # ss_check / ss_ident: одноразове посилання на картці (замінює її)
    if not is_dm(event):   # посилання в груповому просторі могли б відкрити інші люди від імені того, хто натиснув
        return {**new, "text": "Перевірка підключення — лише в особистому чаті з ботом."}
    if fn == "ss_unblock" and not unblock_on(cfg):
        return {**new, "text": "Розблокування домашньої IP ще не налаштовано."}
    why = await take(cfg, email, "link", admin)
    if why:
        return {**new, "text": why}
    space = (event.get("space") or {}).get("name", "")
    thread = ((event.get("message") or {}).get("thread") or {}).get("name", "")
    action = {"ss_unblock": "unblock", "ss_inet": "inet"}.get(fn, "check")
    tok, _ = await asyncio.to_thread(ss.mint, cfg, email, action, space if SPACE_RE.match(space) else "",
                                     thread if THREAD_RE.match(thread) else "",
                                     event_msg(event) if MSG_RE.match(event_msg(event)) else "", APP.get())
    log.info(f"ss-mint user={email} action={action}")
    if action == "unblock":
        # token in the URL fragment: never sent in GET, so it is not in Cloud Run request logs
        url = cfg.get("netdiag_unblock_base_url").rstrip("/") + "/u#" + tok
        return {**new, **ui.ss_unblock_link_card(url, ss.TOKEN_TTL // 60)}
    url = cfg.get("netdiag_selfservice_base_url").rstrip("/") + "/i/" + tok
    if action == "inet":
        return {**new, **ui.ss_inet_link_card(url, ss.TOKEN_TTL // 60)}
    return {**new, **ui.ss_link_card(url, ss.TOKEN_TTL // 60)}


async def user_check(cfg: dict, t: dict, ip: str, kind: str) -> None:
    """Спрощена перевірка для користувача: висновок без технічних деталей, замінює картку з посиланням."""
    email = t["email"]
    code, med = "vpn", "VPN"
    if kind != ss.VPN:
        try:
            async with _user_diag_sem:
                res = await asyncio.wait_for(asyncio.to_thread(netdiag.diagnose_fast, cfg, ip), timeout=25)
            code, med = ss.simplify(res)
        except Exception as e:
            log.error(f"ss-check user={email} ip={ip} failed: {type(e).__name__}")
            code, med = "not_seen", "—"
    await asyncio.to_thread(ss.log_event, cfg, email, "check", ip, kind, code, med)
    log.info(f"ss-check user={email} ip={ip} kind={kind} result={code} medium={med}")
    body = ui.check_card(code, med, ip, ss.KIND_TEXT[kind], ss.VERDICTS)
    await asyncio.to_thread(deliver, cfg, t.get("space") or "", t.get("thread") or "", t.get("msg") or "", body)


UNBLOCK_TEXT = {
    "corp": "Це адреса компанії — розблокування через бота для неї не виконується.",
    "not_home": "Посилання треба відкрити з домашньої мережі (без VPN і не з робочої мережі) — "
                "з того пристрою, у якого не працює доступ.",
    "admin_block": "Цю IP заблоковано адміністратором — самостійно розблокувати не можна. Скористайтеся «Повідомити IT».",
    "wrong_action": "Це посилання не для розблокування.",
}


def _admin_block(cfg: dict, ip: str) -> bool:
    """Active block placed by an admin from the bot (pa_blocks): never lifted by self-service. DB error = treat as blocked."""
    netdiag_pa._blocks_db(cfg, "SELECT 1")          # creates/migrates the table if needed
    try:
        con = netdiag.db(cfg)
        try:
            r = con.execute("SELECT 1 FROM pa_blocks WHERE ip=? AND active=1 AND (until IS NULL OR until > ?)",
                            (ip, int(time.time()))).fetchone()
        finally:
            con.close()
    except Exception as e:
        log.error(f"ss-unblock pa_blocks check failed: {type(e).__name__}")
        return True
    return r is not None


INET_TEXT = {
    "vpn": "Це адреса VPN: у VPN інтернет іде напряму, «інтернет на годину» не потрібен.",
    "external": "Це зовнішня адреса. «Інтернет на годину» дається лише робочим компʼютерам у мережі компанії.",
    "denied": "Для цієї мережі «інтернет на годину» недоступний.",
}


async def unblock_core(cfg: dict, email: str, ip: str, admin: bool, via: str = "") -> tuple[str, str, str]:
    """Checks + wan-block removal, shared by the Cloud Run link and the form. -> (code, kind, text for the user)."""
    kind = await asyncio.to_thread(ss.classify, cfg, ip)
    e = netdiag._e
    if kind == ss.CORP_EXTERNAL:
        return "corp", kind, f"⛔ {e(ip)}: " + UNBLOCK_TEXT["corp"]
    if kind != ss.EXTERNAL:
        return "not_home", kind, f"⛔ {e(ip)}: " + UNBLOCK_TEXT["not_home"]
    p, err = netdiag_pa.validate(cfg, "unblock", ip)
    if not p:
        return "invalid", kind, f"⛔ {e(err)}"
    if await asyncio.to_thread(_admin_block, cfg, ip):
        return "admin_block", kind, f"⛔ {e(ip)}: " + UNBLOCK_TEXT["admin_block"]
    why = await take(cfg, email, "unblock", admin, extra=(f"ip:{ip}",))
    if why:
        return "cooldown", kind, why
    if via:
        p["via"] = via
    ok, _text = await asyncio.to_thread(netdiag_pa.execute, cfg, p, email, secrets.token_hex(3))   # notifies admins
    if ok:
        return "ok", kind, (f"✅ Блокування з <b>{e(ip)}</b> знято (якщо воно було). Доступ відновиться за хвилину; "
                            "якщо ні — «Повідомити IT».")
    return "pa_error", kind, "⚠️ Не вдалося зняти блокування — спробуйте пізніше або «Повідомити IT»."


async def inet_core(cfg: dict, email: str, ip: str, admin: bool, via: str = "") -> tuple[str, str, str]:
    """tmp-inet for one hour on an internal office IP (R4/R5), shared by the /i/ link and the form."""
    kind = await asyncio.to_thread(ss.classify, cfg, ip)
    e = netdiag._e
    if kind == ss.INVALID:
        return "bad_ip", kind, "⛔ Некоректна IP-адреса."
    if kind == ss.VPN:
        return "vpn", kind, f"⛔ {e(ip)}: " + INET_TEXT["vpn"]
    if kind in (ss.EXTERNAL, ss.CORP_EXTERNAL):
        return "external", kind, f"⛔ {e(ip)}: " + INET_TEXT["external"]
    if kind != ss.INTERNAL:
        return "denied", kind, f"⛔ {e(ip)}: " + INET_TEXT["denied"]
    p, err = netdiag_pa.validate(cfg, "inet", ip, hours=1)
    if not p:
        return "invalid", kind, f"⛔ {e(err)}"
    why = await take(cfg, email, "inet", admin, extra=(f"ip:{ip}",))
    if why:
        return "cooldown", kind, why
    if via:
        p["via"] = via
    ok, _text = await asyncio.to_thread(netdiag_pa.execute, cfg, p, email, secrets.token_hex(3))
    if ok:
        till = time.strftime("%H:%M", time.localtime(time.time() + 3600))
        return "ok", kind, (f"✅ Для <b>{e(ip)}</b> відкрито інтернет на годину (до {till}). Якщо програма не "
                            "підключилась — перезапустіть її.")
    return "pa_error", kind, "⚠️ Не вдалося відкрити доступ — спробуйте пізніше або «Повідомити IT»."


async def user_unblock(cfg: dict, token: str, ip: str) -> str:
    """One message from the Cloud Run page: {token, ip as seen by Google}. Returns a result code (for tests/log)."""
    try:
        ip = str(ipaddress.IPv4Address(ip))
    except ValueError:
        log.info("ss-unblock bad ip in message")
        return "bad_ip"
    t = await asyncio.to_thread(ss.redeem, cfg, token, ip)
    if not t:
        log.info(f"ss-unblock ip={ip} result=bad_token")
        return "bad_token"
    use_app(t.get("app"))
    email = t["email"]

    async def done(code: str, kind: str, text: str) -> str:
        await asyncio.to_thread(ss.log_event, cfg, email, "unblock", ip, kind, code)
        log.info(f"ss-unblock user={email} ip={ip} kind={kind} result={code}")
        if t.get("space") or t.get("msg"):
            await asyncio.to_thread(deliver, cfg, t.get("space") or "", t.get("thread") or "", t.get("msg") or "",
                                    ui.screen({"text": text}))
        return code

    if t.get("action") != "unblock":
        return await done("wrong_action", "-", "⛔ " + UNBLOCK_TEXT["wrong_action"])
    role = await asyncio.to_thread(user_role, cfg, email)
    if role is None:
        return await done("no_role", "-", "⛔ Самообслуговування зараз вимкнене.")
    return await done(*await unblock_core(cfg, email, ip, role == roles.ADMIN))


# ---- Google Form (replaces the wimip Web App; decision 2026-12-06: the IP is typed in the form, as in wimip).
# Path: form script -> Cloud Run /form (Google ID token of the form owner, checked there) -> Pub/Sub -> this poller.
# Nothing new is reachable from the internet on our side; the topic accepts publishes only from the Cloud Run SA.
FORM_ACTIONS = {"unblock": "unblock", "inet": "inet"}
FORM_MAX_AGE = 1800      # form requests survive a bot restart / short outage; older ones are logged as stale
TAG_RE = re.compile(r"<[^>]+>")


def form_email(cfg: dict, email) -> str | None:
    """The respondent's verified email from the form; only our domain."""
    dom = re.escape(str(cfg.get("netdiag_allowed_domain") or "modern-expo.com").lower())
    em = str(email or "").strip().lower()
    return em if re.fullmatch(r"[a-z0-9._%+-]{1,64}@" + dom, em) else None


def find_dm(cfg: dict, email: str) -> tuple[str, str] | None:
    """(space, app) of the user's DM with the bot, remembered from their Chat events (no lookup by email in Chat API)."""
    try:
        got = ss.get_dm(cfg, email)
    except Exception as e:
        log.warning(f"find_dm: {type(e).__name__}")
        return None
    return got if got and SPACE_RE.match(got[0]) else None


# What a form user is told in the bot DM: the result only, no hosts, services or tags.
FORM_DM_GENERIC = {
    "invalid": "Цю адресу не можна обробити — перевірте IP у формі.",
    "pa_error": "Не вдалося виконати запит — спробуйте пізніше або зверніться в IT.",
    "disabled": "Самообслуговування зараз вимкнене.",
}


def form_dm_text(cfg: dict, action: str, code: str, ip: str, text: str) -> str:
    head = "📝 Ваша заявка з форми самообслуговування"
    e_ip = ip if ip != "-" else ""
    if code == "ok":
        cds = {**roles.SETTING_DEFAULTS["user_cooldowns"], **(roles.get_setting(cfg, "user_cooldowns") or {})}
        nxt = roles.human_duration(cds.get(action))
        if action == "inet":
            till = time.strftime("%H:%M", time.localtime(time.time() + 3600))
            res = f"✅ Доступ надано для {e_ip} на 1 годину (до {till})."
        else:
            res = f"✅ IP {e_ip} розблоковано. Доступ відновиться протягом хвилини."
        return f"{head}\n{res}\nДію записано; наступний такий запит — через {nxt}."
    return f"{head}\n" + (("⛔ " + FORM_DM_GENERIC[code]) if code in FORM_DM_GENERIC else TAG_RE.sub("", text))


def form_dm(cfg: dict, email: str, action: str, code: str, ip: str, text: str) -> None:
    got = find_dm(cfg, email)
    if not got:
        log.info(f"ss-form dm user={email} skipped (no DM with the bot)")
        return
    use_app(got[1])
    ok = chat_post(cfg, got[0], {"text": form_dm_text(cfg, action, code, ip, text)})
    log.info(f"ss-form dm user={email} ok={ok}")


async def form_request(cfg: dict, email: str, action: str, ip: str) -> tuple[str, str]:
    """Never admin here: a form answer is not a Chat-authenticated session, so cooldowns always apply."""
    try:
        ip = str(ipaddress.IPv4Address(str(ip or "").strip()))
    except ValueError:
        ip = "-"         # never log the raw typed string
        code, kind, text = "bad_ip", "-", "⛔ Некоректна IP-адреса. Приклад: 93.75.1.2"
    else:
        if not bool(roles.get_setting(cfg, "selfservice_enabled")):
            code, kind, text = "disabled", "-", "⛔ Самообслуговування зараз вимкнене."
        elif action == "unblock":
            code, kind, text = await unblock_core(cfg, email, ip, False, via="форма")
        else:
            code, kind, text = await inet_core(cfg, email, ip, False, via="форма")
    await asyncio.to_thread(ss.log_event, cfg, email, action, ip, kind, code, "form")
    log.info(f"ss-form user={email} action={action} ip={ip} kind={kind} result={code}")
    spawn(asyncio.to_thread(form_dm, cfg, email, action, code, ip, text))
    return code, TAG_RE.sub("", text)


PUBSUB_SCOPE = "https://www.googleapis.com/auth/pubsub"
SUB_RE = re.compile(r"^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/subscriptions/[A-Za-z][A-Za-z0-9._~+%-]{2,254}$")
_pubsub_session = None


def _pubsub(cfg: dict):
    global _pubsub_session
    with _ci_lock:
        if _pubsub_session is None:
            from google.auth.transport.requests import AuthorizedSession
            from google.oauth2 import service_account
            creds = service_account.Credentials.from_service_account_file(cfg.get("netdiag_sa_key_file"), scopes=[PUBSUB_SCOPE])
            _pubsub_session = AuthorizedSession(creds)
        return _pubsub_session


def pubsub_pull(cfg: dict, sub: str) -> list[dict]:
    """Pull and ACK at once (at-most-once: a token is single-use anyway). Messages older than the token TTL are dropped."""
    import requests   # AuthorizedSession is requests-based
    s = _pubsub(cfg)
    try:
        r = s.post(f"https://pubsub.googleapis.com/v1/{sub}:pull", json={"maxMessages": 10}, timeout=(10, 40))
    except requests.exceptions.ReadTimeout:
        return []        # an empty pull may be held open by Google: that is "no messages", not an error
    r.raise_for_status()
    msgs = r.json().get("receivedMessages") or []
    if msgs:
        s.post(f"https://pubsub.googleapis.com/v1/{sub}:acknowledge",
               json={"ackIds": [m["ackId"] for m in msgs]}, timeout=15).raise_for_status()
    out = []
    for m in msgs:
        try:
            msg = m["message"]
            data = json.loads(base64.b64decode(msg.get("data") or b"").decode("utf-8"))
            pt = msg.get("publishTime", "")
            age = time.time() - calendar.timegm(time.strptime(pt[:19], "%Y-%m-%dT%H:%M:%S")) if pt else 0
            is_form = isinstance(data, dict) and isinstance(data.get("form"), dict)
            if age > (FORM_MAX_AGE if is_form else ss.TOKEN_TTL + 60):
                if is_form:
                    f = data["form"]
                    em, act = form_email(cfg, f.get("email")) or "-", FORM_ACTIONS.get(str(f.get("action")), "-")
                    ss.log_event(cfg, em, act, "", "-", "stale", "form")
                    log.warning(f"ss-form dropped stale message user={em} action={act} age={int(age)}s")
                else:
                    log.info("ss-unblock dropped stale message")
                continue
            if isinstance(data, dict) and isinstance(data.get("t"), str) and isinstance(data.get("ip"), str):
                out.append({"t": data["t"][:64], "ip": data["ip"][:64]})
            elif isinstance(data, dict) and isinstance(data.get("form"), dict):
                f = data["form"]
                if all(isinstance(f.get(k), str) for k in ("email", "action", "ip")):
                    out.append({"form": {k: f[k][:128] for k in ("email", "action", "ip")}})
        except Exception as e:
            log.warning(f"ss-unblock bad message: {type(e).__name__}")
    return out


async def form_message(cfg: dict, f: dict) -> str:
    email, action = form_email(cfg, f.get("email")), FORM_ACTIONS.get(f.get("action", ""))
    if not email or not action:
        log.info("ss-form refused: bad email or action")
        return "bad_request"
    if not cfg.get("netdiag_form_enabled"):
        await asyncio.to_thread(ss.log_event, cfg, email, action, f.get("ip", "")[:64], "-", "form_off", "form")
        log.info(f"ss-form user={email} action={action} result=form_off")
        return "form_off"
    return (await form_request(cfg, email, action, f.get("ip", "")))[0]


async def unblock_poller() -> None:
    while True:
        cfg = conf()
        sub = str(cfg.get("netdiag_unblock_subscription") or "")
        if not SUB_RE.match(sub):
            await asyncio.sleep(60)
            continue
        try:
            items = await asyncio.to_thread(pubsub_pull, cfg, sub)
            for it in items:
                if "form" in it:
                    await form_message(cfg, it["form"])
                else:
                    await user_unblock(cfg, it["t"], it["ip"])
            if not items:
                await asyncio.sleep(2)
        except Exception as e:
            log.error(f"ss-unblock poller: {type(e).__name__}")
            await asyncio.sleep(30)


async def notify_diag(cfg: dict, url: str, email: str, ip: str) -> None:
    """Full technical diagnostics of the identified device, posted as a reply in the IT thread."""
    try:
        async with _user_diag_sem:
            res = await asyncio.wait_for(asyncio.to_thread(netdiag.diagnose_fast, cfg, ip), timeout=25)
        txt = netdiag.render_fast(res).replace(" Перевіряю DHCP у QRadar…", "")   # no async DHCP step on this path
    except Exception as e:
        log.error(f"ss-notify diag user={email} ip={ip} failed: {type(e).__name__}")
        txt = f"⚠️ Діагностика `{ip}` не вдалася ({type(e).__name__})."
    if len(txt) > 3800:
        txt = txt[:3800] + "\n…"
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(url, json={"text": txt})
        ok = r.status_code < 300
    except Exception as e:
        log.error(f"ss-notify diag user={email} send failed: {type(e).__name__}")
        ok = False
    log.info(f"ss-notify diag user={email} ip={ip} ok={ok}")


async def notify_submit(cfg: dict, event: dict, email: str, admin: bool) -> dict:
    text = ss.sanitize_user_text(ui.form_text(event, "text", 600))
    if len(text) < 3:
        return ui.dialog_error("Опишіть проблему кількома словами.")
    hook = (cfg.get("netdiag_it_notify_webhook") or "").strip()
    if not hook.startswith("https://chat.googleapis.com/"):
        return ui.dialog_error("Канал звернень ще не налаштовано — зверніться до IT іншим способом.")
    why = await take(cfg, email, "notify", admin)
    if why:
        return ui.dialog_error(why)
    idn = await asyncio.to_thread(ss.get_ident, cfg, email)
    last = await asyncio.to_thread(ss.last_result, cfg, email, "check")
    dev = f"{idn['ip']} ({ss.KIND_TEXT[idn['kind']]})" if idn else "не визначено"
    chk = "—"
    if last and last.get("result") in ss.VERDICTS:
        chk = f"{ss.VERDICTS[last['result']][0]}" + (f", {last['detail']}" if last.get("detail") else "") + \
              f" ({time.strftime('%H:%M', time.localtime(last['ts']))})"
    msg = f"📩 *Звернення в IT*\nВід: {email}\nПристрій: {dev}\nОстання перевірка: {chk}\nТекст: {text}"
    if idn and idn["kind"] in (ss.INTERNAL, ss.VPN):
        msg += "\n_Повна діагностика пристрою — відповіддю нижче._"
    url = hook + ("&" if "?" in hook else "?") + "threadKey=nd-" + secrets.token_hex(8) + \
        "&messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(url, json={"text": msg})
        ok = r.status_code < 300
    except Exception as e:
        log.error(f"ss-notify user={email} send failed: {type(e).__name__}")   # без URL: він секрет
        ok = False
    await asyncio.to_thread(ss.log_event, cfg, email, "notify", idn["ip"] if idn else "", idn["kind"] if idn else "-",
                            "sent" if ok else "send_failed", text[:200])
    log.info(f"ss-notify user={email} ok={ok}")
    if ok and idn and idn["kind"] in (ss.INTERNAL, ss.VPN):
        spawn(notify_diag(cfg, url, email, idn["ip"]))   # AIS = admins + support: full technical detail is fine (04.12)
    if not ok:
        return ui.dialog_error("Не вдалося надіслати звернення — спробуйте пізніше.")
    return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {
        "statusCode": "OK", "userFacingMessage": "Звернення надіслано в IT."}}}}


async def settings_click(cfg: dict, event: dict, fn: str, prm: dict, email: str) -> dict:
    new = {"actionResponse": {"type": "NEW_MESSAGE"}}
    if fn == "set_show":
        return {**new, **await asyncio.to_thread(settings_body, cfg)}
    if fn == "dlg_admin_groups":
        return ui.dlg_admin_groups(roles.admin_groups(cfg), roles.breakglass_group(cfg))
    if fn == "dlg_nets":
        k = prm.get("k", "")
        if k not in roles.NET_LISTS:
            return {**new, "text": "⚠️ Невідомий список."}
        return ui.dlg_nets(k, roles.NET_LIST_TITLES[k], roles.get_setting(cfg, k))
    if fn == "submit_nets":
        k = prm.get("k", "")
        if k not in roles.NET_LISTS:
            return ui.dialog_error("Невідомий список.")
        nets, err = roles.parse_nets(ui.form_text(event, "nets", 3000))
        if nets is None:
            return ui.dialog_error(err)
        await asyncio.to_thread(roles.set_setting, cfg, k, nets, email)
        log.info(f"settings user={email} {k}={len(nets)} nets")
        return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {
            "statusCode": "OK", "userFacingMessage": f"Збережено: {len(nets)} мереж."}}}}
    if fn == "dlg_cooldowns":
        cds = {**roles.SETTING_DEFAULTS["user_cooldowns"], **(roles.get_setting(cfg, "user_cooldowns") or {})}
        return ui.dlg_cooldowns(roles.COOLDOWN_ACTIONS, cds, roles.human_duration)
    if fn == "submit_cooldowns":
        out = {}
        for k, title in roles.COOLDOWN_ACTIONS.items():
            ok, v, err = roles.parse_duration(ui.form_value(event, f"cd_{k}"))
            if not ok:
                return ui.dialog_error(f"{title}: {err}")
            out[k] = v
        await asyncio.to_thread(roles.set_setting, cfg, "user_cooldowns", out, email)
        log.info(f"settings user={email} user_cooldowns={out}")
        return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {
            "statusCode": "OK", "userFacingMessage": "Затримки збережено."}}}}
    if fn == "set_ss":
        v = prm.get("v") == "1"
        await asyncio.to_thread(roles.set_setting, cfg, "selfservice_enabled", v, email)
        log.info(f"settings user={email} selfservice_enabled={v}")
        return {"actionResponse": {"type": "UPDATE_MESSAGE"}, **await asyncio.to_thread(settings_body, cfg)}
    # submit_admin_groups
    groups, err = roles.parse_groups(cfg, ui.form_text(event, "groups", 2000))
    if groups is None:
        return ui.dialog_error(err)
    for g in groups:
        if not await asyncio.to_thread(group_exists, cfg, g):
            return ui.dialog_error(f"Групу {g} не знайдено в Google Workspace (або немає доступу до неї).")
    await asyncio.to_thread(roles.set_setting, cfg, "admin_groups", groups, email)
    log.info(f"settings user={email} admin_groups={groups}")
    return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {
        "statusCode": "OK", "userFacingMessage": f"Збережено: {len(groups)} додаткових груп адмінів."}}}}


async def card_clicked(cfg: dict, event: dict, email: str) -> dict:
    fn, prm = _click_params(event)
    aid = secrets.token_hex(3)  # ID дії: ключ треду + мітка в журналі
    if event.get("isDialogEvent") and event.get("dialogEventType") == "CANCEL_DIALOG":
        return ui.dialog_close()
    pa = await asyncio.to_thread(pa_allowed, cfg, email)
    new = {"actionResponse": {"type": "NEW_MESSAGE"}}

    # --- відкрити діалоги / меню
    if fn == "dlg_diag":
        return ui.dlg_diag(prm.get("ip", ""))
    if fn in ("dlg_inet", "dlg_unblock", "dlg_block"):
        if not pa:
            return {**new, "text": "⛔ Дії на Palo Alto вам не дозволені."}
        ip = netdiag_pa.parse_ipv4(prm.get("ip", "")) or ""
        return {"dlg_inet": ui.dlg_inet, "dlg_unblock": ui.dlg_unblock, "dlg_block": ui.dlg_block}[fn](ip)
    if fn == "pa_log":
        if not pa:
            return {**new, "text": "⛔ Дії на Palo Alto вам не дозволені."}
        off = int(prm["o"]) if str(prm.get("o", "")).isdigit() else 0
        body = await asyncio.to_thread(netdiag_pa.log_card, cfg, off)
        # paging edits the card in place; the first open is a new message (threaded by in_thread)
        return {"actionResponse": {"type": "UPDATE_MESSAGE"}, **body} if off else {**new, **body}
    if fn == "pa_list":
        if not pa:
            return {**new, "text": "⛔ Дії на Palo Alto вам не дозволені."}
        return {**new, **await asyncio.to_thread(netdiag_pa.blocks_card, cfg)}
    if fn == "show_home":
        return {**new, **ui.home(email, pa, settings=is_dm(event), unblock=unblock_on(cfg))}
    if fn in SS_FNS:
        return await ss_click(cfg, event, fn, email, admin=True)

    # --- налаштування (лише адмін і лише в особистому чаті)
    if fn in SETTINGS_FNS:
        if not is_dm(event):
            msg = "Налаштування — лише в особистому чаті з ботом."
            return ui.dialog_error(msg) if event.get("isDialogEvent") else {**new, "text": "⛔ " + msg}
        return await settings_click(cfg, event, fn, prm, email)

    # --- діагностика (діалог або кнопка «ще раз»)
    if fn in ("submit_diag", "run_diag"):
        raw = ui.form_value(event, "ip") if fn == "submit_diag" else prm.get("ip", "")
        target = netdiag.parse_ip(raw, cfg) or netdiag.parse_mac(raw)
        if not target:
            msg = "Потрібен внутрішній IP (172.17.x.x, 172.18.48-55.x, 192.168.48-55.x) або MAC."
            return ui.dialog_error(msg) if fn == "submit_diag" else {**new, "text": "⚠️ " + msg}
        if not rate_ok(cfg, email):
            return ui.dialog_error("Забагато запитів — спробуйте за хвилину.") if fn == "submit_diag" \
                else {**new, "text": "⏳ Забагато запитів — спробуйте за хвилину."}
        log.info(f"[#{aid}] diag start user={email} target={target} via={fn}")
        # Діалог/кнопку Chat чекає лише кілька секунд, а діагностика з NPS — 5–10 с: відповідаємо одразу,
        # результат доставляємо окремим повідомленням через Chat API.
        space = (event.get("space") or {}).get("name", "")
        # усе — в один тред: тред повідомлення з кнопкою (меню або картка в треді меню).
        # На телефоні купа окремих тредів незручна (відгук користувача 12.11).
        thread = ((event.get("message") or {}).get("thread") or {}).get("name", "")
        spawn(diag_async(cfg, raw, pa, space, thread, email, aid, event_msg(event)))
        note = f"🔎 Діагностую {target}… результат зʼявиться тут за кілька секунд."
        if fn == "submit_diag":
            return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {
                "statusCode": "OK", "userFacingMessage": note}}}}
        return {**new, "text": note}

    # --- розширена аналітика Wi-Fi: діалог «на що скарга» → черга → результат окремим повідомленням у той самий тред
    if fn == "dlg_ai":
        mac = netdiag.parse_mac(prm.get("mac", ""))
        if not mac:
            return {**new, "text": "⚠️ Немає MAC пристрою — запустіть діагностику ще раз."}
        return ui.dlg_ai(mac, netdiag.parse_ip(prm.get("ip", ""), cfg) or "", _ai_ctx(cfg, prm))
    if fn == "submit_ai":
        mac = netdiag.parse_mac(prm.get("mac", ""))
        ip = netdiag.parse_ip(prm.get("ip", ""), cfg) or ""
        if not mac:
            return ui.dialog_error("Немає MAC пристрою — запустіть діагностику ще раз.")
        if not rate_ok(cfg, email):
            return ui.dialog_error("Забагато запитів — спробуйте за хвилину.")
        complaint = ui.form_value(event, "complaint") or "other"
        details = ui.form_text(event, "details")
        space = (event.get("space") or {}).get("name", "")
        thread = ((event.get("message") or {}).get("thread") or {}).get("name", "")
        ctx = await asyncio.to_thread(_ai_ctx, cfg, prm)
        medium = "wired" if ctx.get("m") == "wired" else "wifi"
        allowed = netdiag_ai.WIRED_COMPLAINTS if medium == "wired" else netdiag_ai.WIFI_COMPLAINTS
        complaint = complaint if complaint in allowed else "other"
        job, pos, why = await asyncio.to_thread(netdiag_ai.enqueue, cfg, mac, ip, space, thread, email, complaint, details,
                                                medium, ctx, APP.get())
        log.info(f"[#{job['id'] if job else '-'}] ai enqueue user={email} mac={mac} ip={ip or '-'} complaint={complaint} "
                 f"pos={pos} {why or 'new'}")
        if why == "full":
            return ui.dialog_error(f"Черга аналітики заповнена ({pos} задач) — спробуйте пізніше.")
        _ai_wake.set()
        mins = int(netdiag_ai.opt(cfg, "netdiag_ai_minutes"))
        local = str(netdiag_ai.opt(cfg, "netdiag_ai_provider")).lower() == "openai"
        eta = max(1, pos) * (2 if local else 1)
        head = (f"🧠 Аналітика {mac} уже в черзі (дія #{job['id']})" if why == "dup"
                else f"🧠 Розширену аналітику {ip or mac} (MAC {mac}, {mins} хв) поставлено в чергу, дія #{job['id']}")
        where = "виконується зараз" if pos == 0 else f"позиція {pos}"
        note = (f"{head}: {where}. Результат прийде в цей тред орієнтовно за ~{eta} хв"
                + (" (локальна LLM, на час аналізу тріаж QRadar на паузі)." if local else "."))
        return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {
            "statusCode": "OK", "userFacingMessage": note[:250]}}}}

    # --- дії на Palo Alto з діалогів
    if fn in ("submit_inet", "submit_unblock", "submit_block"):
        if not pa:
            return ui.dialog_error("Дії на Palo Alto вам не дозволені.")
        if not rate_ok(cfg, email):
            return ui.dialog_error("Забагато запитів — спробуйте за хвилину.")
        if fn == "submit_inet":
            hours = ui.form_value(event, "custom_hours") or ui.form_value(event, "hours")
            p, err = netdiag_pa.validate(cfg, "inet", ui.form_value(event, "ip"), hours)
        elif fn == "submit_block":
            p, err = netdiag_pa.validate(cfg, "block", ui.form_value(event, "ip"), ui.form_value(event, "hours"),
                                         desc=ui.form_text(event, "desc", 160))
        else:
            p, err = netdiag_pa.validate(cfg, "unblock", ui.form_value(event, "ip"))
        if not p:
            return ui.dialog_error(err)
        log.info(f"[#{aid}] pa start user={email} op={p['op']} ip={p['ip']}" + (f" hours={p['hours']}" if p.get("hours") else ""))
        ok, msg = await asyncio.to_thread(netdiag_pa.execute, cfg, p, email, aid)
        body = await asyncio.to_thread(netdiag_pa.result_card, cfg, p, ok, msg, email)
        body["cardsV2"][0]["card"]["sections"].append(ui.result_actions(p["ip"] if p["op"] == "inet" else None, pa))
        # усе — в один тред повідомлення з кнопкою (тред меню)
        space = (event.get("space") or {}).get("name", "")
        thread = ((event.get("message") or {}).get("thread") or {}).get("name", "")
        tag_action(body, aid)
        delivered = await asyncio.to_thread(deliver, cfg, space, thread, event_msg(event), ui.screen(body))
        log.info(f"[#{aid}] pa done ok={ok} delivered={delivered} thread={thread or '-'}")
        if delivered:
            return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {
                "statusCode": "OK", "userFacingMessage": ("✅ " if ok else "⛔ ") + msg[:200]}}}}
        return {**new, **body}

    # --- текстові команди: картка підтвердження
    if fn not in ("pa_ask", "pa_confirm", "pa_cancel"):
        return {}
    if fn == "pa_cancel":
        log.info(f"pa-cancel user={email} ip={prm.get('ip')}")
        return {"actionResponse": {"type": "UPDATE_MESSAGE"}, "text": f"Скасовано ({netdiag._e(prm.get('ip'))})."}
    if not pa:
        return {**new, "text": "⛔ Дії на Palo Alto вам не дозволені."}
    if not rate_ok(cfg, email):
        return {**new, "text": "⏳ Забагато запитів — спробуйте за хвилину."}
    p, err = netdiag_pa.validate(cfg, prm.get("op", ""), prm.get("ip"), prm.get("hours"), desc=prm.get("d", ""))
    if not p:
        return {**new, "text": f"⚠️ {err}"}
    if fn == "pa_ask":
        body = await asyncio.to_thread(netdiag_pa.confirm_card, cfg, p)
        return {**new, **body}
    try:
        age = time.time() - int(prm.get("t", "0"))
    except ValueError:
        age = 1e9
    if not 0 <= age <= 600:
        return {"actionResponse": {"type": "UPDATE_MESSAGE"}, "text": "⌛ Підтвердження застаріло (> 10 хв) — надішліть команду ще раз."}
    ok, msg = await asyncio.to_thread(netdiag_pa.execute, cfg, p, email)
    body = await asyncio.to_thread(netdiag_pa.result_card, cfg, p, ok, msg, email)
    return {"actionResponse": {"type": "UPDATE_MESSAGE"}, **body}
