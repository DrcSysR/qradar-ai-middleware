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
          "message": {"thread": {"name": "spaces/A/threads/T"}}, "common": {"invokedFunction": "ss_check"}}
    r = run(nb.ss_click(cfg, ev, "ss_check", USER, admin=False))
    assert "особистому чаті" in r["text"]
    ev["space"]["type"] = "DM"
    r = run(nb.ss_click(cfg, ev, "ss_check", USER, admin=False))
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


# ---------------------------------------------------------------- E3a
def dm_click(fn, params=None, form=None):
    ev = {"type": "CARD_CLICKED", "space": {"name": "spaces/A", "type": "DM"},
          "message": {"name": "spaces/A/messages/M1", "thread": {"name": "spaces/A/threads/T"}},
          "common": {"invokedFunction": fn, "parameters": params or {}}}
    if form:
        ev["isDialogEvent"] = True
        ev["common"]["formInputs"] = {k: {"stringInputs": {"value": [v]}} for k, v in form.items()}
    return ev


def test_cooldown_link_persists_and_admin_exempt(cfg):
    assert run(nb.ss_click(cfg, dm_click("ss_check"), "ss_check", USER, admin=False))["cardsV2"]
    r = run(nb.ss_click(cfg, dm_click("ss_check"), "ss_check", USER, admin=False))
    assert "повторити о" in r["text"]
    for _ in range(3):
        assert run(nb.ss_click(cfg, dm_click("ss_check"), "ss_check", ADMIN, admin=True))["cardsV2"]


def test_cooldown_disabled_zero_error(cfg, monkeypatch):
    roles.set_setting(cfg, "user_cooldowns", {"link": None, "check": 0}, ADMIN)
    assert ss.cooldown_take(cfg, USER, "link")[0] == ss.DISABLED
    assert ss.cooldown_take(cfg, USER, "check")[0] == ss.OK and ss.cooldown_take(cfg, USER, "check")[0] == ss.OK
    assert ss.cooldown_take(cfg, USER, "notify")[0] == ss.OK          # missing key -> default
    monkeypatch.setattr(roles, "get_setting_strict", lambda c, k: (_ for _ in ()).throw(RuntimeError("locked")))
    assert ss.cooldown_take(cfg, USER, "notify")[0] == ss.ERROR


def test_cooldown_extra_key_shared_between_users(cfg):
    assert ss.cooldown_take(cfg, USER, "inet", ("ip:172.17.104.10",))[0] == ss.OK
    assert ss.cooldown_take(cfg, "other@modern-expo.com", "inet", ("ip:172.17.104.10",))[0] == ss.WAIT


def test_parse_duration():
    assert roles.parse_duration("10 хв") == (True, 600, "")
    assert roles.parse_duration("1 год") == (True, 3600, "")
    assert roles.parse_duration("30") == (True, 30, "")
    assert roles.parse_duration("0") == (True, 0, "")
    assert roles.parse_duration("") == (True, None, "")
    assert roles.parse_duration("abc")[0] is False


def test_check_flow_simplified_no_internals(cfg, monkeypatch):
    patched = []
    monkeypatch.setattr(nb, "chat_patch", lambda c, m, b: patched.append(b) or True)
    res = {"medium": "wired", "ip": "172.17.104.10", "mac": "aa:bb:cc:dd:ee:ff",
           "wired": {"found": True, "edge": {"ip": "172.17.6.117", "name": "SW-ADM-3", "ifname": "Gi1/0/17",
                                              "oper": "up", "speed": 100, "in_err": 0, "out_err": 0}}}
    monkeypatch.setattr(nb.netdiag, "diagnose_fast", lambda c, q: res)
    tok, _ = ss.mint(cfg, USER, "check", "spaces/A", "spaces/A/threads/T", "spaces/A/messages/M1")
    r = run(nb.ss_post(tok, Req(NGINX2, "172.17.104.10")))
    assert r.status_code == 200
    run(asyncio.sleep(0.1))
    final = str(patched[-1])
    assert "кабелем" in final and "172.17.104.10" in final
    for leak in ("172.17.6.117", "SW-ADM-3", "Gi1/0/17", "aa:bb:cc"):
        assert leak not in final
    assert ss.last_result(cfg, USER)["result"] == "cable"


def test_check_vpn_no_diag(cfg, monkeypatch):
    patched = []
    monkeypatch.setattr(nb, "chat_patch", lambda c, m, b: patched.append(b) or True)
    monkeypatch.setattr(nb.netdiag, "diagnose_fast", _boom)
    tok, _ = ss.mint(cfg, USER, "check", "spaces/A", "", "spaces/A/messages/M1")
    run(nb.ss_post(tok, Req(NGINX2, "172.20.27.9")))
    run(asyncio.sleep(0.1))
    assert "VPN" in str(patched[-1])


def _boom(*a, **k):
    raise AssertionError("must not run")


def test_user_fns_ignore_forged_target(cfg, monkeypatch):
    monkeypatch.setattr(nb.netdiag, "diagnose_fast", _boom)
    for fn in ("ss_check", "dlg_notify"):
        run(nb.user_event(cfg, dm_click(fn, {"ip": "172.17.61.1", "mac": "aa:bb:cc:dd:ee:ff"}), USER))


def test_notify_sanitized_and_cooldown(cfg, monkeypatch):
    sent = []

    class C:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, url, json): sent.append(json); return type("R", (), {"status_code": 200})()
    monkeypatch.setattr(nb.httpx, "AsyncClient", C)
    cfg["netdiag_it_notify_webhook"] = ""
    r = run(nb.notify_submit(cfg, dm_click("submit_notify", form={"text": "не працює"}), USER, False))
    assert "не налаштовано" in str(r)
    cfg["netdiag_it_notify_webhook"] = "https://chat.googleapis.com/v1/spaces/X/messages?key=k&token=t"
    r = run(nb.notify_submit(cfg, dm_click("submit_notify", form={"text": "help <users/all> <http://x|y>"}), USER, False))
    assert "надіслано" in str(r)
    assert "<users/all>" not in sent[0]["text"] and "‹users/all›" in sent[0]["text"] and USER in sent[0]["text"]
    r = run(nb.notify_submit(cfg, dm_click("submit_notify", form={"text": "ще раз"}), USER, False))
    assert "повторити о" in str(r) and len(sent) == 1


def test_notify_full_diag_reply_in_thread(cfg, monkeypatch):
    sent = []

    class C:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, url, json): sent.append((url, json)); return type("R", (), {"status_code": 200})()
    monkeypatch.setattr(nb.httpx, "AsyncClient", C)
    monkeypatch.setattr(nb.netdiag, "diagnose_fast", lambda c, q: {"ip": q})
    monkeypatch.setattr(nb.netdiag, "render_fast", lambda r: f"DIAG {r['ip']} SSID x VLAN 104")
    cfg["netdiag_it_notify_webhook"] = "https://chat.googleapis.com/v1/spaces/X/messages?key=k&token=t"
    ss.remember(cfg, USER, "172.17.104.10", ss.INTERNAL)
    r = run(nb.notify_submit(cfg, dm_click("submit_notify", form={"text": "не працює"}), USER, False))
    assert "надіслано" in str(r) and len(sent) == 2
    (u1, m1), (u2, m2) = sent
    assert u1 == u2 and "threadKey=nd-" in u1 and "&messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD" in u1
    assert u1.startswith("https://chat.googleapis.com/v1/spaces/X/messages?key=k&token=t&")
    assert "172.17.104.10" in m1["text"] and m2["text"] == "DIAG 172.17.104.10 SSID x VLAN 104"


def test_notify_no_diag_for_external(cfg, monkeypatch):
    sent = []

    class C:
        def __init__(self, *a, **k): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def post(self, url, json): sent.append(json); return type("R", (), {"status_code": 200})()
    monkeypatch.setattr(nb.httpx, "AsyncClient", C)
    monkeypatch.setattr(nb.netdiag, "diagnose_fast", _boom)
    cfg["netdiag_it_notify_webhook"] = "https://chat.googleapis.com/v1/spaces/X/messages?key=k&token=t"
    ss.remember(cfg, USER, "8.8.8.8", ss.EXTERNAL)
    run(nb.notify_submit(cfg, dm_click("submit_notify", form={"text": "не працює"}), USER, False))
    assert len(sent) == 1


def test_ident_expires(cfg, monkeypatch):
    ss.remember(cfg, USER, "172.17.104.10", ss.INTERNAL)
    assert ss.get_ident(cfg, USER)["ip"] == "172.17.104.10"
    t0 = ss.time.time()
    monkeypatch.setattr(ss.time, "time", lambda: t0 + ss.IDENT_TTL + 5)
    assert ss.get_ident(cfg, USER) is None


# ---- diagnostics: VPN pools and virtual machines (2026-12-04)
import netdiag  # noqa: E402
import netdiag_oui  # noqa: E402


def _no_network(monkeypatch, wifi=None):
    monkeypatch.setattr(netdiag, "wifi_by_ip", lambda c, ip: None)
    monkeypatch.setattr(netdiag, "wifi_live", lambda c, m: wifi)
    monkeypatch.setattr(netdiag, "wifi_history", lambda c, m, mins: [])
    monkeypatch.setattr(netdiag_oui, "_ensure", lambda c: {})
    traced = []
    monkeypatch.setattr(netdiag, "wired_trace", lambda c, m, v: traced.append(m) or {"found": True, "edge": {
        "switch": "SW", "ip": "172.17.6.1", "ifname": "0/9", "oper": "up", "speed": 1000, "pvid": 1}})
    return traced


@pytest.mark.parametrize("ip", ["172.20.22.33", "172.20.24.5", "172.20.27.9"])
def test_diag_vpn_pool_no_arp_lookup(cfg, monkeypatch, ip):
    _no_network(monkeypatch)
    monkeypatch.setattr(netdiag, "ip_to_mac", _boom)
    r = netdiag.diagnose_fast(cfg, ip)
    assert r["medium"] == "vpn" and r["ip"] == ip
    txt = netdiag.render_fast(r)
    assert "VPN" in txt and "ARP" not in txt and "DHCP" not in txt
    assert ss.simplify(r) == ("vpn", "VPN")
    assert "VPN" in str(netdiag.render_card(r, None, [], 30))


def test_diag_vmware_vm_skips_switch_trace(cfg, monkeypatch):
    traced = _no_network(monkeypatch)
    monkeypatch.setattr(netdiag, "ip_to_mac", lambda c, ip: {"mac": "00:50:56:ad:70:dd", "ifname": "vlan604"})
    r = netdiag.diagnose_fast(cfg, "172.17.64.241")
    assert r["medium"] == "vm" and traced == []
    assert "Віртуальна машина" in netdiag.render_fast(r)
    assert ss.simplify(r) == ("ok", "віртуальна машина")


@pytest.mark.parametrize("mac", ["52:54:00:12:34:56", "02:42:ac:11:00:02", "da:a1:19:00:11:22"])
def test_diag_random_mac_never_vm(cfg, monkeypatch, mac):
    """Locally administered MAC = possibly Wi-Fi privacy address: never call it a VM, keep tracing, add a note."""
    traced = _no_network(monkeypatch)
    monkeypatch.setattr(netdiag, "ip_to_mac", lambda c, ip: {"mac": mac, "ifname": "vlan104"})
    r = netdiag.diagnose_fast(cfg, "172.17.104.20")
    assert r["medium"] == "wired" and traced == [mac]
    assert any("локально згенерований" in v for v in r["verdict"])


def test_diag_wifi_checked_before_vm(cfg, monkeypatch):
    w = {"ap_name": "AP1", "ssid": "corp", "vlan": 104, "rssi": -55, "snr": 40, "pm_state": "RUN", "status": 4}
    traced = _no_network(monkeypatch, wifi=w)
    monkeypatch.setattr(netdiag, "wifi_verdict", lambda cur, summ: ["ok"])
    monkeypatch.setattr(netdiag, "ip_to_mac", lambda c, ip: {"mac": "00:50:56:aa:bb:cc", "ifname": "vlan104"})
    r = netdiag.diagnose_fast(cfg, "172.17.104.21")
    assert r["medium"] == "wifi" and traced == []


# ---- E4a: unblock home IP from outside (Cloud Run page -> Pub/Sub -> bot)
import netdiag_pa  # noqa: E402


@pytest.fixture
def pa_calls(cfg, monkeypatch):
    calls = []
    monkeypatch.setattr(netdiag_pa, "execute", lambda c, p, u, aid="": calls.append((p, u)) or (True, "wan-block: знято"))
    cfg["netdiag_unblock_base_url"] = "https://netdiag-whoami-x.a.run.app"
    cfg["netdiag_unblock_subscription"] = "projects/me-network-diagnistics/subscriptions/netdiag-unblock-bot"
    return calls


def _utok(cfg, who=USER, action="unblock"):
    return ss.mint(cfg, who, action, "spaces/A", "spaces/A/threads/T")[0]


def test_unblock_ok_then_ip_cooldown_for_other_user(cfg, pa_calls):
    assert run(nb.user_unblock(cfg, _utok(cfg), "93.75.1.2")) == "ok"
    assert pa_calls == [({"op": "unblock", "ip": "93.75.1.2"}, USER)]
    assert "знято" in str(cfg["_posted"][-1])
    other = "user2@modern-expo.com"
    assert run(nb.user_unblock(cfg, _utok(cfg, other), "93.75.1.2")) == "cooldown"     # same IP, other user
    assert len(pa_calls) == 1


def test_unblock_token_single_use_and_action_bound(cfg, pa_calls):
    tok = _utok(cfg)
    assert run(nb.user_unblock(cfg, tok, "93.75.1.2")) == "ok"
    assert run(nb.user_unblock(cfg, tok, "93.75.1.3")) == "bad_token"
    assert run(nb.user_unblock(cfg, _utok(cfg, action="check"), "93.75.1.4")) == "wrong_action"
    assert run(nb.user_unblock(cfg, "x" * 32, "93.75.1.5")) == "bad_token"
    assert len(pa_calls) == 1


@pytest.mark.parametrize("ip,code", [("188.163.216.100", "corp"), ("172.17.104.10", "not_home"),
                                     ("172.20.22.5", "not_home"), ("10.1.1.1", "not_home"), ("1.2.3", "bad_ip")])
def test_unblock_refuses_non_home_ips(cfg, pa_calls, ip, code):
    assert run(nb.user_unblock(cfg, _utok(cfg), ip)) == code
    assert pa_calls == []


def test_unblock_refuses_admin_block(cfg, pa_calls):
    netdiag_pa._blocks_db(cfg, "INSERT INTO pa_blocks VALUES(?,?,?,?,1,NULL)", ("93.75.9.9", 1, ADMIN, "brute"))
    assert run(nb.user_unblock(cfg, _utok(cfg), "93.75.9.9")) == "admin_block"
    assert pa_calls == [] and "адміністратором" in str(cfg["_posted"][-1])


def test_unblock_admin_block_check_fails_closed(cfg, pa_calls, monkeypatch):
    real = nb.netdiag.db
    monkeypatch.setattr(nb.netdiag, "db", lambda c: (_ for _ in ()).throw(RuntimeError("db down")))
    assert nb._admin_block(cfg, "93.75.1.2") is True
    monkeypatch.setattr(nb.netdiag, "db", real)


def test_unblock_token_rejected_on_internal_page(cfg, pa_calls):
    r = run(nb.ss_post(_utok(cfg), Req(NGINX2, "172.17.104.10")))
    assert r.status_code == 403 and pa_calls == []


def test_unblock_selfservice_off(cfg, pa_calls):
    tok = _utok(cfg)
    roles.set_setting(cfg, "selfservice_enabled", False, ADMIN)
    assert run(nb.user_unblock(cfg, tok, "93.75.1.2")) == "no_role"
    assert pa_calls == []


def test_unblock_button_only_when_configured(cfg, pa_calls):
    assert "ss_unblock" in str(nb.ui.user_home("", nb.unblock_on(cfg)))
    cfg["netdiag_unblock_subscription"] = ""
    assert "ss_unblock" not in str(nb.ui.user_home("", nb.unblock_on(cfg)))


def test_unblock_link_uses_fragment(cfg, pa_calls):
    r = run(nb.ss_click(cfg, dm_click("ss_unblock"), "ss_unblock", USER, False))
    url = str(r)
    assert "https://netdiag-whoami-x.a.run.app/u#" in url and "/i/" not in url


def test_pubsub_pull_drops_stale_and_acks(cfg, monkeypatch):
    import base64 as b64
    import json as js
    import time as tm
    now = tm.strftime("%Y-%m-%dT%H:%M:%S", tm.gmtime())
    old = tm.strftime("%Y-%m-%dT%H:%M:%S", tm.gmtime(tm.time() - 3600))
    msgs = [{"ackId": "a1", "message": {"data": b64.b64encode(js.dumps({"t": "T" * 32, "ip": "93.75.1.2"}).encode()).decode(),
                                        "publishTime": now + ".1Z"}},
            {"ackId": "a2", "message": {"data": b64.b64encode(js.dumps({"t": "S" * 32, "ip": "93.75.1.3"}).encode()).decode(),
                                        "publishTime": old + ".1Z"}},
            {"ackId": "a3", "message": {"data": "!!notbase64", "publishTime": now + "Z"}}]
    acked = []

    class R:
        def __init__(self, j=None): self._j = j or {}
        def raise_for_status(self): pass
        def json(self): return self._j

    class S:
        def post(self, url, json, timeout):
            if url.endswith(":pull"):
                return R({"receivedMessages": msgs})
            acked.extend(json["ackIds"])
            return R()
    monkeypatch.setattr(nb, "_pubsub", lambda c: S())
    out = nb.pubsub_pull(cfg, "projects/p/subscriptions/s")
    assert out == [{"t": "T" * 32, "ip": "93.75.1.2"}] and acked == ["a1", "a2", "a3"]


def test_pubsub_pull_read_timeout_is_empty(cfg, monkeypatch):
    import requests

    class S:
        def post(self, url, json, timeout):
            raise requests.exceptions.ReadTimeout()
    monkeypatch.setattr(nb, "_pubsub", lambda c: S())
    assert nb.pubsub_pull(cfg, "projects/p/subscriptions/s") == []


# ---- Google Form -> Cloud Run /form -> Pub/Sub -> bot (wimip replacement, 2026-12-06) and E4 core
import base64 as _b64  # noqa: E402
import json as _json  # noqa: E402


@pytest.fixture
def form_on(cfg, pa_calls, monkeypatch):
    cfg["netdiag_form_enabled"] = True
    monkeypatch.setattr(nb, "find_dm", lambda c, e: ("spaces/DM1", "classic") if e == USER else None)
    return cfg


def _form(cfg, email=USER, action="unblock", ip="93.75.1.2"):
    return run(nb.form_message(cfg, {"email": email, "action": action, "ip": ip}))


def test_form_unblock_ok_marks_source(form_on, pa_calls):
    assert _form(form_on, email=USER.upper(), ip=" 93.75.1.2 ") == "ok"
    p, who = pa_calls[0]
    assert p["op"] == "unblock" and p["ip"] == "93.75.1.2" and p["via"] == "форма" and who == USER
    assert "через: форма" in netdiag_pa._notify_text(who, p, True, "ok", "a1")


def test_form_inet_ok_then_cooldown(form_on, pa_calls):
    assert _form(form_on, action="inet", ip="172.17.104.10") == "ok"
    assert pa_calls[0][0]["op"] == "inet" and pa_calls[0][0]["hours"] == 1
    assert _form(form_on, action="inet", ip="172.17.104.11") == "cooldown"                      # same user
    assert _form(form_on, "user2@modern-expo.com", "inet", "172.17.104.10") == "cooldown"       # same IP
    assert len(pa_calls) == 1


def test_form_admin_email_gets_no_bypass(form_on, pa_calls):
    assert _form(form_on, ADMIN, ip="93.75.1.2") == "ok"
    assert _form(form_on, ADMIN, ip="93.75.1.3") == "cooldown"


@pytest.mark.parametrize("action,ip,code", [
    ("unblock", "172.17.104.10", "not_home"), ("unblock", "188.163.216.100", "corp"),
    ("inet", "93.75.1.2", "external"), ("inet", "188.163.216.100", "external"), ("inet", "172.20.22.5", "vpn"),
    ("inet", "172.17.61.20", "denied"), ("inet", "172.18.48.20", "denied"), ("unblock", "1.2.3", "bad_ip")])
def test_form_refuses_wrong_targets(form_on, pa_calls, action, ip, code):
    assert _form(form_on, action=action, ip=ip) == code
    assert pa_calls == []


@pytest.mark.parametrize("email,action", [("x@gmail.com", "unblock"), ("anonymous@form", "unblock"),
                                          ("a@modern-expo.com.evil.io", "unblock"), (USER, "block")])
def test_form_bad_email_or_action(form_on, pa_calls, email, action):
    assert _form(form_on, email, action) == "bad_request" and pa_calls == []


def test_form_off_and_kill_switch(cfg, pa_calls):
    assert _form(cfg) == "form_off"
    cfg["netdiag_form_enabled"] = True
    roles.set_setting(cfg, "selfservice_enabled", False, ADMIN)
    assert _form(cfg) == "disabled"
    assert pa_calls == []


def test_pull_parses_form_message(cfg, monkeypatch):
    def msg(d):
        return {"ackId": "a", "message": {"data": _b64.b64encode(_json.dumps(d).encode()).decode()}}
    got = [msg({"form": {"email": USER, "action": "inet", "ip": "172.17.104.10"}}),
           msg({"form": {"email": USER, "action": 1, "ip": "x"}}), msg({"t": "x" * 32, "ip": "93.75.1.2"})]

    class R:
        def __init__(self, j): self.j = j
        def raise_for_status(self): pass
        def json(self): return self.j

    class S:
        def post(self, url, json=None, timeout=None):
            return R({"receivedMessages": got} if url.endswith(":pull") else {})
    monkeypatch.setattr(nb, "_pubsub", lambda c: S())
    out = nb.pubsub_pull(cfg, "projects/p-xxxxx/subscriptions/s")
    assert out == [{"form": {"email": USER, "action": "inet", "ip": "172.17.104.10"}}, {"t": "x" * 32, "ip": "93.75.1.2"}]


def test_inet_link_uses_opening_ip(cfg, pa_calls):
    tok = ss.mint(cfg, USER, "inet", "spaces/A", "spaces/A/threads/T")[0]
    r = run(nb.ss_post(tok, Req(NGINX2, "172.17.104.10")))
    assert r.status_code == 200 and pa_calls[0][0] == {"op": "inet", "ip": "172.17.104.10", "hours": 1}
    tok = ss.mint(cfg, "user2@modern-expo.com", "inet", "spaces/A", "spaces/A/threads/T")[0]
    r = run(nb.ss_post(tok, Req(NGINX2, "172.20.22.5")))                 # VPN: refused
    assert r.status_code == 403 and len(pa_calls) == 1


def test_inet_button_for_users():
    assert "ss_inet" in str(nb.ui.user_home("", False)) and "ss_inet" in nb.USER_FNS


def test_pull_form_stale_logged_and_long_window(cfg, monkeypatch):
    import time as _t
    def msg(d, age):
        pt = _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(_t.time() - age))
        return {"ackId": "a", "message": {"publishTime": pt, "data": _b64.b64encode(_json.dumps(d).encode()).decode()}}
    f = {"form": {"email": USER, "action": "unblock", "ip": "93.75.1.2"}}
    got = [msg(f, 600), msg(f, 4000)]

    class R:
        def __init__(self, j): self.j = j
        def raise_for_status(self): pass
        def json(self): return self.j

    class S:
        def post(self, url, json=None, timeout=None):
            return R({"receivedMessages": got} if url.endswith(":pull") else {})
    monkeypatch.setattr(nb, "_pubsub", lambda c: S())
    out = nb.pubsub_pull(cfg, "projects/p-xxxxx/subscriptions/s")
    assert len(out) == 1                          # 10 min old: still processed (form window 30 min)
    con = ss._db(cfg)
    rows = con.execute("SELECT email, action, result, detail FROM ss_log").fetchall()
    con.close()
    assert [tuple(r) for r in rows] == [(USER, "unblock", "stale", "form")]


def test_form_bad_ip_not_logged_raw(form_on, pa_calls):
    assert _form(form_on, ip="<script>1.2.3") == "bad_ip"
    con = ss._db(form_on)
    assert con.execute("SELECT ip FROM ss_log WHERE result='bad_ip'").fetchone()[0] == "-"
    con.close()


FORBIDDEN_WORDS = ("wan-block", "tmp-inet", "pa-vm", "palo", "qradar", "nginx", "mdlwr", "cloud run")


def _dms(cfg):
    return [b["text"] for sp, th, b in cfg["_posted"] if sp == "spaces/DM1"]


def test_form_dm_unblock_ok_and_cooldown(form_on, pa_calls):
    assert _form(form_on, ip="93.75.1.2") == "ok"
    assert _form(form_on, ip="93.75.1.3") == "cooldown"
    d = _dms(form_on)
    assert len(d) == 2
    assert "розблоковано" in d[0] and "93.75.1.2" in d[0] and "наступний такий запит — через 10 хв" in d[0]
    assert "повторити о" in d[1]
    assert not any(w in t.lower() for t in d for w in FORBIDDEN_WORDS)


def test_form_dm_inet_ok_and_refusal_without_internals(form_on, pa_calls, monkeypatch):
    assert _form(form_on, action="inet", ip="172.17.104.10") == "ok"
    monkeypatch.setattr(nb.netdiag_pa, "validate", lambda *a, **k: (None, "x — tmp-inet дається лише внутрішнім IP"))
    assert _form(form_on, action="inet", ip="172.17.104.12") == "invalid"
    d = _dms(form_on)
    assert "Доступ надано для 172.17.104.10 на 1 годину" in d[0] and "через 1 год" in d[0]
    assert "перевірте IP" in d[1]
    assert not any(w in t.lower() for t in d for w in FORBIDDEN_WORDS)


def test_form_no_dm_when_user_has_no_bot(form_on, pa_calls):
    assert _form(form_on, "user2@modern-expo.com", ip="93.75.1.2") == "ok"
    assert _dms(form_on) == []


def test_dm_space_learned_from_events_and_forgotten(cfg, monkeypatch):
    monkeypatch.setattr(nb, "verify_chat_token", lambda t, a: True)

    class CReq:
        def __init__(self, ev):
            self.client = type("C", (), {"host": NGINX2})()
            self.headers = {"authorization": "Bearer x"}
            self._ev = ev

        async def json(self):
            return self._ev
    ev = {"type": "MESSAGE", "user": {"type": "HUMAN", "email": USER}, "space": {"name": "spaces/DMu", "type": "DM"},
          "message": {"text": "меню"}}
    run(nb.chat(CReq(ev)))
    assert nb.find_dm(cfg, USER) == ("spaces/DMu", "classic")
    run(nb.chat(CReq({**ev, "space": {"name": "spaces/GRP", "type": "ROOM"}})))     # group spaces are not stored
    assert nb.find_dm(cfg, USER) == ("spaces/DMu", "classic")
    run(nb.chat(CReq({**ev, "type": "REMOVED_FROM_SPACE"})))
    assert nb.find_dm(cfg, USER) is None
