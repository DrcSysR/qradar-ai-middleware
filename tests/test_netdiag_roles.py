# Tests for netdiag self-service roles (stage E1): default-deny for the user role, flag-off parity,
# admin-only settings in DM only, admin_groups validation and break-glass group.
import asyncio
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import netdiag_bot as nb  # noqa: E402
import netdiag_roles as roles  # noqa: E402

ADMIN = "admin1@modern-expo.com"
USER = "user1@modern-expo.com"


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    c = {"netdiag_db": str(tmp_path / "nd.db"), "netdiag_allowed_domain": "modern-expo.com",
         "netdiag_allowed_group": "noc@modern-expo.com", "netdiag_allowed_users": [],
         "netdiag_selfservice_enabled": True, "netdiag_trusted_proxies": ["127.0.0.1"],
         "netdiag_chat_audience": "x", "netdiag_rate_per_minute": 6}
    members = {("noc@modern-expo.com", ADMIN)}
    monkeypatch.setattr(nb, "in_group", lambda cf, e, g: (g, e) in members)
    monkeypatch.setattr(nb, "conf", lambda: dict(c))
    c["_members"] = members
    return c


def _boom(*a, **k):
    raise AssertionError("must not run for the user role")


@pytest.fixture
def no_work(monkeypatch):
    for mod, names in ((nb, ["run_query", "chat_post", "diag_async"]),
                       (nb.netdiag_pa, ["execute", "validate", "confirm_card", "log_card", "blocks_card"]),
                       (nb.netdiag_ai, ["enqueue"])):
        for n in names:
            monkeypatch.setattr(mod, n, _boom)


def card_fns() -> set[str]:
    src = open(nb.__file__, encoding="utf-8").read()
    fns = set(re.findall(r'fn == "([a-z_]+)"', src))
    for grp in re.findall(r'fn (?:not )?in \(([^)]*)\)', src):
        fns |= set(re.findall(r'"([a-z_]+)"', grp))
    return fns | set(nb.SETTINGS_FNS)


def click(fn, dm=True, dialog=False, params=None):
    ev = {"type": "CARD_CLICKED", "user": {"type": "HUMAN", "email": USER},
          "space": {"name": "spaces/AAA", "type": "DM" if dm else "ROOM"},
          "common": {"invokedFunction": fn, "parameters": params or {"ip": "172.17.1.10"}}}
    if dialog:
        ev["isDialogEvent"] = True
    return ev


def test_roles(cfg):
    assert nb.user_role(cfg, ADMIN) == roles.ADMIN
    assert nb.user_role(cfg, USER) == roles.USER
    assert nb.user_role(cfg, "x@gmail.com") is None
    assert nb.user_role(cfg, "not-an-email") is None


def test_flag_off_parity(cfg):
    cfg["netdiag_selfservice_enabled"] = False
    assert nb.user_role(cfg, ADMIN) == roles.ADMIN
    assert nb.user_role(cfg, USER) is None           # exactly as before E1: only noc@ gets in


def test_db_switch_off(cfg):
    roles.set_setting(cfg, "selfservice_enabled", False, ADMIN)
    assert nb.user_role(cfg, USER) is None
    assert roles.settings_log(cfg)[0]["k"] == "selfservice_enabled"


def test_breakglass_always_admin(cfg):
    roles.set_setting(cfg, "admin_groups", ["it@modern-expo.com"], ADMIN)
    assert roles.admin_groups(cfg) == ["noc@modern-expo.com", "it@modern-expo.com"]
    assert nb.user_role(cfg, ADMIN) == roles.ADMIN
    cfg["_members"].add(("it@modern-expo.com", USER))
    assert nb.user_role(cfg, USER) == roles.ADMIN


def test_user_denied_every_admin_fn(cfg, no_work):
    fns = card_fns() - nb.USER_FNS
    assert {"dlg_diag", "submit_diag", "run_diag", "submit_inet", "pa_confirm", "submit_ai", "set_ss"} <= fns
    for fn in sorted(fns):
        for dialog in (False, True):
            r = asyncio.run(nb.user_event(cfg, click(fn, dialog=dialog), USER))
            txt = str(r)
            assert nb.USER_DENY in txt, (fn, r)


def test_user_text_gets_only_user_card(cfg, no_work):
    for text in ("172.17.1.10", "інтернет 172.17.1.10 4г", "розблокуй 8.8.8.8", "журнал", "налаштування", "меню"):
        ev = {"type": "MESSAGE", "user": {"type": "HUMAN", "email": USER}, "space": {"name": "spaces/AAA", "type": "DM"},
              "message": {"text": text}}
        r = asyncio.run(nb.user_event(cfg, ev, USER))
        assert r["cardsV2"][0]["cardId"] == "user_home", text


def test_user_show_home_allowed(cfg, no_work, monkeypatch):
    r = asyncio.run(nb.user_event(cfg, click("show_home", params={}), USER))
    assert r["cardsV2"][0]["cardId"] == "user_home"


def test_settings_dm_only(cfg):
    ev = click("set_show", dm=False)
    r = asyncio.run(nb.card_clicked(cfg, ev, ADMIN))
    assert "лише в особистому чаті" in str(r)
    r = asyncio.run(nb.card_clicked(cfg, click("set_show"), ADMIN))
    assert r["cardsV2"][0]["cardId"] == "settings"


def test_admin_in_room_downgraded_when_selfservice_on(cfg, no_work, monkeypatch):
    class Req:
        client = type("C", (), {"host": "127.0.0.1"})()
        headers = {"authorization": "Bearer t"}

        async def json(self):
            ev = click("dlg_inet", dm=False)
            ev["user"]["email"] = ADMIN
            return ev
    monkeypatch.setattr(nb, "verify_chat_token", lambda t, a: True)
    r = asyncio.run(nb.chat(Req()))
    assert nb.USER_DENY in r.body.decode()


def test_parse_groups(cfg):
    assert roles.parse_groups(cfg, "it@modern-expo.com\nIT@modern-expo.com, noc@modern-expo.com") == \
        (["it@modern-expo.com"], "")
    assert roles.parse_groups(cfg, "x@gmail.com")[0] is None
    assert roles.parse_groups(cfg, "bad group")[0] is None
    assert roles.parse_groups(cfg, "") == ([], "")


def test_submit_admin_groups_requires_existing_group(cfg, monkeypatch):
    monkeypatch.setattr(nb, "group_exists", lambda c, g: g == "it@modern-expo.com")
    ev = click("submit_admin_groups", dialog=True)
    ev["common"]["formInputs"] = {"groups": {"stringInputs": {"value": ["ghost@modern-expo.com"]}}}
    r = asyncio.run(nb.card_clicked(cfg, ev, ADMIN))
    assert "не знайдено" in str(r) and roles.get_setting(cfg, "admin_groups") == []
    ev["common"]["formInputs"] = {"groups": {"stringInputs": {"value": ["it@modern-expo.com"]}}}
    r = asyncio.run(nb.card_clicked(cfg, ev, ADMIN))
    assert roles.get_setting(cfg, "admin_groups") == ["it@modern-expo.com"]


def test_admin_any_text_in_dm_shows_settings_and_ident(cfg, monkeypatch):
    class Req:
        client = type("C", (), {"host": "127.0.0.1"})()
        headers = {"authorization": "Bearer t"}

        async def json(self):
            return {"type": "MESSAGE", "user": {"type": "HUMAN", "email": ADMIN},
                    "space": {"name": "spaces/AAA", "spaceType": "DIRECT_MESSAGE"}, "message": {"text": "привіт"}}
    monkeypatch.setattr(nb, "verify_chat_token", lambda t, a: True)
    monkeypatch.setattr(nb, "pa_allowed", lambda c, e: True)
    body = asyncio.run(nb.chat(Req())).body.decode()
    assert "set_show" in body and "ss_check" in body
