# Stage EA: the netdiag bot as a Workspace add-on. Adapter shapes (fixtures from live add-on events, chat-alert-bot
# 2026-11-25), the /addon trust boundary, and per-app routing of async sends (a DM belongs to exactly one app).
import asyncio
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import netdiag_addon as addon  # noqa: E402
import netdiag_bot as nb  # noqa: E402
import netdiag_selfservice as ss  # noqa: E402

FX = os.path.join(os.path.dirname(__file__), "fixtures")
URL = "https://netdiag-api.modern-expo.ua/addon"
SA = "service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com"
ADMIN = "tester@modern-expo.com"
NGINX2 = "172.17.61.166"


def fx(name):
    with open(os.path.join(FX, f"addon_{name}.json")) as f:
        return json.load(f)


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    c = {"netdiag_db": str(tmp_path / "nd.db"), "netdiag_allowed_domain": "modern-expo.com",
         "netdiag_allowed_group": "noc@modern-expo.com", "netdiag_allowed_users": [],
         "netdiag_selfservice_enabled": True, "netdiag_trusted_proxies": [NGINX2], "netdiag_chat_audience": "x",
         "netdiag_rate_per_minute": 6, "netdiag_selfservice_base_url": "https://netdiag.modern-expo.ua",
         "netdiag_addon_enabled": True, "netdiag_addon_audience": URL, "netdiag_addon_sa_email": SA}
    monkeypatch.setattr(nb, "in_group", lambda cf, e, g: e == ADMIN)
    monkeypatch.setattr(nb, "conf", lambda: dict(c))
    return c


class Req:
    def __init__(self, body, token="tok", peer=NGINX2):
        self.client = type("C", (), {"host": peer})()
        self.headers = {"authorization": f"Bearer {token}"} if token else {}
        self._b = body

    async def json(self):
        return self._b


def run(coro):
    return asyncio.run(coro)


def body_of(r):
    return json.loads(r.body)


def all_actions(o, out=None):
    out = [] if out is None else out
    if isinstance(o, dict):
        if "function" in o:
            out.append(o)
        for v in o.values():
            all_actions(v, out)
    elif isinstance(o, list):
        for v in o:
            all_actions(v, out)
    return out


def test_to_classic_shapes():
    m = addon.to_classic(fx("messagePayload"))
    assert m["type"] == "MESSAGE" and m["user"]["email"] == ADMIN and m["space"]["type"] == "DM"
    a = addon.to_classic(fx("addedToSpacePayload"))
    assert a["type"] == "ADDED_TO_SPACE"
    c = addon.to_classic(fx("buttonClickedPayload_click"))
    assert c["type"] == "CARD_CLICKED" and c["common"]["invokedFunction"] and "_fn" not in c["common"]["parameters"]
    d = addon.to_classic(fx("buttonClickedPayload_SUBMIT_DIALOG"))
    assert d["isDialogEvent"] and d["dialogEventType"] == "SUBMIT_DIALOG"
    assert addon.to_classic({"chat": {"somethingElse": {}}}) is None


def test_from_classic_mappings():
    card = {"cardsV2": [{"cardId": "x", "card": {"sections": [{"widgets": [{"buttonList": {"buttons": [
        {"text": "b", "onClick": {"action": {"function": "run_diag", "parameters": [{"key": "ip", "value": "1.2.3.4"}]}}}]}}]}]}}]}
    upd = addon.from_classic({"actionResponse": {"type": "UPDATE_MESSAGE"}, **card}, URL)
    act = all_actions(upd)[0]
    assert "updateMessageAction" in upd["hostAppDataAction"]["chatDataAction"]
    assert act["function"] == URL and act["parameters"][0] == {"key": "_fn", "value": "run_diag"}
    new = addon.from_classic({"text": "hi"}, URL)
    assert new["hostAppDataAction"]["chatDataAction"]["createMessageAction"]["message"]["text"] == "hi"
    dlg = addon.from_classic(nb.ui.dlg_diag(), URL)
    assert "pushCard" in dlg["action"]["navigations"][0]
    err = addon.from_classic(nb.ui.dialog_error("bad ip"), URL)
    assert err == {"action": {"notification": {"text": "bad ip"}}}                # dialog stays open
    ok = addon.from_classic(nb.ui.dialog_close(), URL)
    assert ok["action"]["navigations"] == [{"endNavigation": {"action": "CLOSE_DIALOG"}}]
    assert addon.from_classic({}, URL) == {}


def test_addon_endpoint_end_to_end_admin_home(cfg, monkeypatch):
    monkeypatch.setattr(nb, "verify_google_token", lambda t, aud, em, what: (aud, em) == (URL, SA) and t == "tok")
    r = run(nb.addon_event(Req(fx("messagePayload"))))
    out = body_of(r)
    msg = out["hostAppDataAction"]["chatDataAction"]["createMessageAction"]["message"]
    acts = all_actions(msg)
    assert acts and all(a["function"] == URL for a in acts)
    assert {"key": "_fn", "value": "dlg_diag"} in [p for a in acts for p in a["parameters"]]
    assert ss.get_dm(cfg, ADMIN) == ("spaces/sTESTDM", "addon")                 # DM remembered as add-on


def test_addon_endpoint_trust(cfg, monkeypatch):
    monkeypatch.setattr(nb, "verify_google_token", lambda t, aud, em, what: False)
    assert run(nb.addon_event(Req(fx("messagePayload")))).status_code == 401
    assert run(nb.addon_event(Req(fx("messagePayload"), token=None))).status_code == 401
    assert run(nb.addon_event(Req(fx("messagePayload"), peer="10.0.0.1"))).status_code == 403
    cfg["netdiag_addon_enabled"] = False
    assert run(nb.addon_event(Req(fx("messagePayload")))).status_code == 404


def test_addon_user_without_role_denied(cfg, monkeypatch):
    monkeypatch.setattr(nb, "verify_google_token", lambda *a: True)
    cfg["netdiag_selfservice_enabled"] = False
    ev = fx("messagePayload")
    ev["chat"]["user"]["email"] = "stranger@modern-expo.com"
    out = body_of(run(nb.addon_event(Req(ev))))
    assert "немає доступу" in json.dumps(out, ensure_ascii=False)


def test_rest_sends_use_app_identity(cfg, monkeypatch):
    sent = []

    class S:
        def __init__(self, app): self.app = app
        def post(self, url, params=None, json=None, timeout=None):
            sent.append((self.app, json))
            return type("R", (), {"status_code": 200, "text": ""})()
    monkeypatch.setattr(nb, "_chat", lambda c: S(nb.APP.get()))
    body = {"cardsV2": [{"cardId": "x", "card": {"sections": [{"widgets": [{"buttonList": {"buttons": [
        {"text": "b", "onClick": {"action": {"function": "show_home"}}}]}}]}]}}]}

    def send(app):
        nb.use_app(app)
        return nb.chat_post(cfg, "spaces/A", body)
    import contextvars
    contextvars.copy_context().run(send, "addon")
    contextvars.copy_context().run(send, "classic")
    (a1, m1), (a2, m2) = sent
    assert a1 == "addon" and all_actions(m1)[0]["function"] == URL
    assert a2 == "classic" and all_actions(m2)[0]["function"] == "show_home"


def test_token_and_ai_job_remember_app(cfg):
    tok = ss.mint(cfg, ADMIN, "check", "spaces/A", "", "", "addon")[0]
    assert ss.redeem(cfg, tok, "172.17.104.10")["app"] == "addon"
    import netdiag_ai
    job, _, _ = netdiag_ai.enqueue(cfg, "aa:bb:cc:dd:ee:ff", "172.17.104.10", "spaces/A", "", ADMIN, app="addon")
    got, _ = netdiag_ai.claim(cfg)
    assert got["app"] == "addon"
