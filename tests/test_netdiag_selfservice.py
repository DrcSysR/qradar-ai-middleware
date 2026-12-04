# Tests for netdiag self-service stage E2: /i/<token> trust boundary, token lifecycle, IP classification (fail closed).
import asyncio
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import netdiag_bot as nb  # noqa: E402
import netdiag_roles as roles  # noqa: E402
import netdiag_selfservice as ss  # noqa: E402

ADMIN = "admin1@modern-expo.com"
USER = "user1@modern-expo.com"
NGINX2 = "172.17.61.166"


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    c = {"netdiag_db": str(tmp_path / "nd.db"), "netdiag_allowed_domain": "modern-expo.com",
         "netdiag_allowed_group": "noc@modern-expo.com", "netdiag_allowed_users": [],
         "netdiag_selfservice_enabled": True, "netdiag_trusted_proxies": [NGINX2],
         "netdiag_chat_audience": "x", "netdiag_rate_per_minute": 6,
         "netdiag_selfservice_base_url": "https://netdiag.modern-expo.ua"}
    monkeypatch.setattr(nb, "in_group", lambda cf, e, g: (g, e) == ("noc@modern-expo.com", ADMIN))
    monkeypatch.setattr(nb, "conf", lambda: dict(c))
    posted = []
    monkeypatch.setattr(nb, "chat_post", lambda cf, sp, body, th="": posted.append((sp, th, body)) or True)
    c["_posted"] = posted
    return c


class Req:
    def __init__(self, peer, real_ip):
        self.client = type("C", (), {"host": peer})()
        self.headers = {"x-real-ip": real_ip} if real_ip else {}


def run(coro):
    async def go():
        r = await coro
        await asyncio.sleep(0.05)          # let spawned chat_post run
        return r
    return asyncio.run(go())


def test_classify_order(cfg):
    assert ss.classify(cfg, "172.17.104.10") == ss.INTERNAL
    assert ss.classify(cfg, "172.20.22.50") == ss.VPN
    assert ss.classify(cfg, "172.20.27.9") == ss.VPN
    assert ss.classify(cfg, "172.17.61.20") == ss.DENIED          # servers
    assert ss.classify(cfg, "172.18.48.20") == ss.DENIED          # guest
    assert ss.classify(cfg, "172.17.162.5") == ss.DENIED          # CCTV
    assert ss.classify(cfg, "10.9.9.9") == ss.DENIED              # private, not listed
    assert ss.classify(cfg, "188.163.216.100") == ss.CORP_EXTERNAL
    assert ss.classify(cfg, "93.75.1.2") == ss.EXTERNAL
    assert ss.classify(cfg, "nope") == ss.INVALID


def test_classify_denied_inside_allowed(cfg):
    roles.set_setting(cfg, "user_denied_nets", ["172.17.104.0/24"], ADMIN)
    assert ss.classify(cfg, "172.17.104.10") == ss.DENIED
    assert ss.classify(cfg, "172.17.105.10") == ss.INTERNAL


def test_classify_fails_closed(cfg, monkeypatch):
    monkeypatch.setattr(roles, "get_setting_strict", lambda c, k: (_ for _ in ()).throw(RuntimeError("db locked")))
    assert ss.classify(cfg, "172.17.104.10") == ss.DENIED


def test_token_single_use_and_gap(cfg):
    tok, wait = ss.mint(cfg, USER, "ident", "spaces/A", "spaces/A/threads/T")
    assert tok and wait == 0 and ss.TOKEN_RE.match(tok)
    assert ss.mint(cfg, USER, "ident", "", "")[0] is None           # 30 s gap
    assert ss.peek(cfg, tok) and ss.peek(cfg, tok)                   # GET does not consume
    assert ss.redeem(cfg, tok, "172.17.104.10")["email"] == USER
    assert ss.redeem(cfg, tok, "172.17.104.10") is None              # single use
    assert ss.peek(cfg, tok) is None


def test_token_expired(cfg, monkeypatch):
    tok, _ = ss.mint(cfg, USER, "ident", "", "")
    t0 = ss.time.time()
    monkeypatch.setattr(ss.time, "time", lambda: t0 + ss.TOKEN_TTL + 5)
    assert ss.peek(cfg, tok) is None and ss.redeem(cfg, tok, "172.17.104.10") is None


def test_direct_hit_with_forged_header_rejected(cfg):
    tok, _ = ss.mint(cfg, USER, "ident", "", "")
    r = run(nb.ss_post(tok, Req("172.17.104.10", "172.17.104.10")))
    assert r.status_code == 403
    assert ss.peek(cfg, tok)                                         # token not burned


def test_get_does_not_consume_and_has_csp(cfg):
    tok, _ = ss.mint(cfg, USER, "ident", "", "")
    r = run(nb.ss_get(tok, Req(NGINX2, "172.17.104.10")))
    assert r.status_code == 200 and "script-src 'nonce-" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    assert ss.peek(cfg, tok)


def test_garbage_token(cfg):
    assert run(nb.ss_get("../../etc", Req(NGINX2, "172.17.104.10"))).status_code == 410
    assert run(nb.ss_post("x" * 32, Req(NGINX2, "172.17.104.10"))).status_code == 410


def test_redeem_internal_posts_to_thread(cfg):
    tok, _ = ss.mint(cfg, USER, "ident", "spaces/A", "spaces/A/threads/T")
    r = run(nb.ss_post(tok, Req(NGINX2, "172.17.104.10")))
    assert r.status_code == 200
    sp, th, body = cfg["_posted"][0]
    assert (sp, th) == ("spaces/A", "spaces/A/threads/T") and "172.17.104.10" in str(body)


def test_redeem_from_denied_net_refused(cfg):
    tok, _ = ss.mint(cfg, USER, "ident", "spaces/A", "")
    r = run(nb.ss_post(tok, Req(NGINX2, "172.18.48.20")))
    assert r.status_code == 403 and "⛔" in str(cfg["_posted"][0][2])


def test_redeem_after_selfservice_switched_off(cfg):
    tok, _ = ss.mint(cfg, USER, "ident", "spaces/A", "")
    roles.set_setting(cfg, "selfservice_enabled", False, ADMIN)
    r = run(nb.ss_post(tok, Req(NGINX2, "172.17.104.10")))
    assert r.status_code == 403 and not cfg["_posted"]


def test_user_cannot_mint_when_flag_off(cfg):
    cfg["netdiag_selfservice_enabled"] = False
    assert nb.user_role(cfg, USER) is None        # /chat rejects before any handler -> no mint possible


def test_mint_only_in_dm(cfg):
    ev = {"type": "CARD_CLICKED", "space": {"name": "spaces/A", "type": "ROOM"},
          "message": {"thread": {"name": "spaces/A/threads/T"}}, "common": {"invokedFunction": "ss_ident"}}
    r = run(nb.ss_ident_click(cfg, ev, USER))
    assert "особистому чаті" in r["text"]
    ev["space"]["type"] = "DM"
    r = run(nb.ss_ident_click(cfg, ev, USER))
    url = r["cardsV2"][0]["card"]["sections"][0]["widgets"][1]["buttonList"]["buttons"][0]["onClick"]["openLink"]["url"]
    assert url.startswith("https://netdiag.modern-expo.ua/i/")


def test_parse_nets():
    assert roles.parse_nets("172.17.104.0/22\n10.0.0.1/24") == (["172.17.104.0/22", "10.0.0.0/24"], "")
    assert roles.parse_nets("0.0.0.0/0")[0] is None
    assert roles.parse_nets("bad")[0] is None


def test_click_responses_update_in_place_with_back(cfg):
    import netdiag_ui as ui
    r = ui.as_screen({"actionResponse": {"type": "NEW_MESSAGE"}, "text": "hello"})
    assert r["actionResponse"]["type"] == "UPDATE_MESSAGE" and "show_home" in str(r) and "hello" in str(r)
    home = ui.as_screen({"actionResponse": {"type": "NEW_MESSAGE"}, **ui.user_home()})
    assert home["actionResponse"]["type"] == "UPDATE_MESSAGE"
    assert str(home).count("show_home") == 0                       # main card has no back button
    dlg = {"actionResponse": {"type": "DIALOG"}}
    assert ui.as_screen(dlg) is dlg


def test_redeem_patches_link_card(cfg, monkeypatch):
    patched = []
    monkeypatch.setattr(nb, "chat_patch", lambda c, m, b: patched.append((m, b)) or True)
    tok, _ = ss.mint(cfg, USER, "ident", "spaces/A", "spaces/A/threads/T", "spaces/A/messages/M1")
    run(nb.ss_post(tok, Req(NGINX2, "172.17.104.10")))
    assert patched and patched[0][0] == "spaces/A/messages/M1" and not cfg["_posted"]
    assert "show_home" in str(patched[0][1])


def test_result_page_has_close_button(cfg):
    tok, _ = ss.mint(cfg, USER, "ident", "", "")
    r = run(nb.ss_post(tok, Req(NGINX2, "172.17.104.10")))
    html = r.body.decode()
    assert 'id="close"' in html and "window.close()" in html
    nonce = html.split('nonce="')[1].split('"')[0]
    assert f"'nonce-{nonce}'" in r.headers["content-security-policy"]
