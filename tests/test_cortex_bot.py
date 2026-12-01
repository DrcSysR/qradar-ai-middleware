import json
"""cortex_bot v2: list/detail cards, close flow (kill-switch, validation, audit), investigate.
Run: python -m pytest tests/test_cortex_bot.py   (no network: Cortex/QRadar/Vertex are mocked)."""
import asyncio
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cortex_bot as cb  # noqa: E402

INC = {"incident_id": "613", "severity": "medium", "description": "Scan Detection", "creation_time": 1795080992000,
       "hosts": ["172.17.106.42:172.17.106.42"], "users": [], "alert_count": 1, "status": "new",
       "incident_sources": ["PAN NGFW"], "xdr_url": "https://x.xdr/incident-view?caseId=61"}
ALERT = {"name": "SCAN: Host Sweep", "category": "Scan", "severity": "medium", "action_pretty": "Detected", "host_name": "h1"}


def cfg(**kw):
    c = dict(cb.DEFAULTS)
    c["cortexbot_audit_db"] = os.path.join(tempfile.mkdtemp(), "a.db")
    c.update(kw)
    return c


def all_buttons(cards):
    out = []
    def walk(x):
        if isinstance(x, dict):
            if "onClick" in x and "text" in x:
                out.append(x)
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(cards)
    return out


def test_case_list_has_three_buttons_per_item(monkeypatch):
    monkeypatch.setattr(cb, "cortex_incidents", lambda c, h: [dict(INC, incident_id=str(i)) for i in range(10)])
    monkeypatch.setattr(cb, "db_safe", lambda *a, **k: [])
    cards, title = cb.case_list_card(cfg(), 0, "u@x.y", "all")
    fns = [b["onClick"]["action"]["function"] for b in all_buttons(cards)]
    assert fns.count("d_case") == 6 and fns.count("i_case") == 6 and fns.count("c_case") == 6
    assert "r_review" in fns and "10" in title          # "Ще" button + total count
    cards2, _ = cb.case_list_card(cfg(), 6, "u@x.y", "all")
    assert [b["text"] for b in all_buttons(cards2)].count("Деталі") == 4


def test_case_detail_structure(monkeypatch):
    monkeypatch.setattr(cb, "cortex_case", lambda c, i: {"inc": INC, "alerts": [ALERT], "net": [{"network_remote_ip": "1.2.3.4", "network_remote_port": 53}], "files": []})
    monkeypatch.setattr(cb, "db_safe", lambda *a, **k: [("suspicious", "щось", "перевірити")])
    cards, _ = cb.case_detail_card(cfg(), "613")
    heads = [s.get("header") for s in cards[0]["card"]["sections"]]
    assert heads[0] == "Огляд" and any("Автоматичний" in (h or "") for h in heads) and any("Алерти" in (h or "") for h in heads)
    assert any(b.get("onClick", {}).get("openLink") for b in all_buttons(cards))


def test_close_card_respects_killswitch():
    off = cb.close_card("case", "613", cfg())
    assert not [b for b in all_buttons(off) if b["onClick"]["action"].get("function") == "x_case"]
    on = cb.close_card("case", "613", cfg(cortexbot_write_enabled=True))
    assert len([b for b in all_buttons(on) if b["onClick"]["action"].get("function") == "x_case"]) == len(cb.CORTEX_CLOSE)


def test_close_case_blocked_when_disabled(monkeypatch):
    called = []
    monkeypatch.setattr(cb, "cortex_call", lambda *a, **k: called.append(1))
    assert "вимкнено" in cb.do_close_case(cfg(), "a@b.c", "613", "resolved_other")
    assert not called


def test_close_case_ok_and_audited(monkeypatch):
    c = cfg(cortexbot_write_enabled=True)
    calls = []
    monkeypatch.setattr(cb, "cortex_case", lambda c_, i: {"inc": {"status": "new"}})
    monkeypatch.setattr(cb, "cortex_call", lambda cf, path, data, admin=False, timeout=60: calls.append((path, data, admin)))
    out = cb.do_close_case(c, "u@modern-expo.com", "613", "resolved_false_positive")
    assert out.startswith("✅") and calls[0][2] is True and calls[0][1]["update_data"]["status"] == "resolved_false_positive"
    import sqlite3
    rows = sqlite3.connect(c["cortexbot_audit_db"]).execute("SELECT user, action, target, result FROM cortex_bot_audit").fetchall()
    assert rows == [("u@modern-expo.com", "close_case", "613", "ok")]


def test_close_case_already_resolved_is_noop(monkeypatch):
    monkeypatch.setattr(cb, "cortex_case", lambda c_, i: {"inc": {"status": "resolved_other"}})
    monkeypatch.setattr(cb, "cortex_call", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not write")))
    assert "уже має статус" in cb.do_close_case(cfg(cortexbot_write_enabled=True), "u@x.y", "613", "resolved_other")


def test_close_rejects_bad_params():
    c = cfg(cortexbot_write_enabled=True)
    assert "Некоректні" in cb.do_close_case(c, "u", "613", "drop table")
    assert "Некоректні" in cb.do_close_case(c, "u", "6;13", "resolved_other")
    assert "Некоректні" in cb.do_close_offense(c, "u", "5", "999")


def test_close_offense_409_and_ok(monkeypatch):
    class R:
        def __init__(s, code): s.status_code = code
    seq = [R(409), R(200), R(200)]
    monkeypatch.setattr(cb.requests, "post", lambda *a, **k: seq.pop(0))
    c = cfg(cortexbot_write_enabled=True, qradar_url="https://q", qradar_token="t")
    assert "уже закрито" in cb.do_close_offense(c, "u", "5", "1")
    assert cb.do_close_offense(c, "u", "5", "1").startswith("✅")


def test_investigate_case_formats_and_is_readonly(monkeypatch):
    monkeypatch.setattr(cb, "cortex_case", lambda c, i: {"inc": INC, "alerts": [ALERT], "net": [], "files": []})
    monkeypatch.setattr(cb, "vertex_verdict", lambda c, s, p: {"verdict": "benign", "summary": "шум", "next_step": "нічого"})
    monkeypatch.setattr(cb, "cortex_call", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not write")))
    cards, title = cb.investigate_case(cfg(), "613")
    blob = json.dumps(cards, ensure_ascii=False)
    assert "Дорозслідування" in blob and "нічого не закрито" in blob and "Що перевірити" in blob and "Деталі" in blob
    monkeypatch.setattr(cb, "vertex_verdict", lambda c, s, p: None)
    cards, title = cb.investigate_case(cfg(), "613")
    assert cards is None and "не дала відповіді" in title


def test_bullets_split_sentences():
    out = cb.bullets("Перше речення. Друге речення; третє.")
    assert out.count("•") == 3 and "<br>" in out


def test_handle_event_routes(monkeypatch):
    spawned = []
    monkeypatch.setattr(cb, "spawn", lambda coro: (spawned.append(coro.cr_code.co_name), coro.close()))
    monkeypatch.setattr(cb, "rate_ok", lambda c, e: True)
    ev = lambda fn, **p: {"type": "CARD_CLICKED", "common": {"invokedFunction": fn, "parameters": p}, "space": {"name": "spaces/AAA"}, "message": {"thread": {}}}
    r = asyncio.run(cb.handle_event(cfg(), ev("c_case", id="613"), "u@x.y"))
    assert "cardsV2" in r and not spawned                       # confirmation card is synchronous, no API call
    r = asyncio.run(cb.handle_event(cfg(), ev("i_off", id="77"), "u@x.y"))
    assert spawned == ["run_action"] and "Готую" in r["text"]
    assert asyncio.run(cb.handle_event(cfg(), ev("c_case", id="x'"), "u@x.y")) == {}
    assert asyncio.run(cb.handle_event(cfg(), ev("nope"), "u@x.y")) == {}


def test_my_offenses_filter_and_mapping(monkeypatch):
    seen = {}
    monkeypatch.setattr(cb, "qradar_user", lambda c, e: {"me@x.y": "sergii.legerko"}.get(e, ""))
    monkeypatch.setattr(cb, "qradar_assigned", lambda c, u: seen.setdefault("u", u) and [{"id": 5, "description": "d", "magnitude": 3, "assigned_to": u}])
    cards, title = cb.offense_list_card(cfg(), 0, "me@x.y", "mine")
    assert seen["u"] == "sergii.legerko" and "призначені" in title
    cards, title = cb.offense_list_card(cfg(), 0, "other@x.y", "mine")
    assert "не знайшов" in title                      # no silent fallback to all offenses


def test_assigned_rejects_odd_usernames(monkeypatch):
    monkeypatch.setattr(cb.requests, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no request")))
    assert cb.qradar_assigned(cfg(), 'x" or 1=1') == []


def test_my_cases_filtered_by_assignee_and_mapped(monkeypatch):
    seen = {}
    def fake(c, hours, statuses=("new",)):
        seen["args"] = (hours, statuses)
        return [dict(INC, incident_id="1", assigned_user_mail="Sergii@modern-expo.com"), dict(INC, incident_id="2", assigned_user_mail=None),
                dict(INC, incident_id="3", assigned_user_mail="other@modern-expo.com")]
    monkeypatch.setattr(cb, "cortex_incidents", fake)
    monkeypatch.setattr(cb, "db_safe", lambda *a, **k: [])
    c = cfg(cortexbot_cortex_mail_map={"chat@x.y": "sergii@modern-expo.com"})
    cards, title = cb.case_list_card(c, 0, "chat@x.y", "mine")
    assert seen["args"] == (None, ("new", "under_investigation")) and "— 1" in title
    assert [b["onClick"]["action"]["parameters"][0]["value"] for b in all_buttons(cards) if b["text"] == "Деталі"] == ["1"]
    cards, title = cb.case_list_card(cfg(), 0, "nobody@x.y", "mine")
    assert "— 0" in title


def test_click_replies_go_into_thread(monkeypatch):
    posted = []
    monkeypatch.setattr(cb, "chat_post", lambda c, sp, text, th="", cards=None: posted.append((sp, th, text, bool(cards))) or True)
    ev = {"type": "CARD_CLICKED", "common": {"invokedFunction": "c_case", "parameters": {"id": "613"}},
          "space": {"name": "spaces/AAA"}, "message": {"thread": {"name": "spaces/AAA/threads/T1"}}}
    r = asyncio.run(cb.handle_event(cfg(), ev, "u@x.y"))
    assert r == {} and posted[0][:2] == ("spaces/AAA", "spaces/AAA/threads/T1") and posted[0][3]
    monkeypatch.setattr(cb, "chat_post", lambda *a, **k: False)          # API failure -> sync fallback, nothing lost
    assert "cardsV2" in asyncio.run(cb.handle_event(cfg(), ev, "u@x.y"))


def test_deleted_card_groups_returned_and_gone(monkeypatch):
    rows = [("teh102", "172.17.100.232,192.168.56.1,10.0.0.5", 20, "2026-11-29 08:00:27", "2026-12-01 07:55:00", "same_id:abc"),
            ("ME159", "192.168.16.70", 16, "2026-11-20 08:00:08", "2026-11-30 15:07:00", "new_id:def"),
            ("old01", "", 40, "2026-11-25 08:00:00", None, None)]
    monkeypatch.setattr(cb, "db_safe", lambda sql, args=(): rows)
    cards, title = cb.deleted_card(cfg())
    assert "видалено 3" in title and "повернулись 2" in title
    sec = cards[0]["card"]["sections"]
    heads = [x.get("header", "") for x in sec]
    assert any(h.startswith("↩️ Повернулись") and h.endswith("— 2") for h in heads)
    assert any(h.startswith("🗑 Видалено і не повернулись") and h.endswith("— 1") for h in heads)
    flat = json.dumps(cards, ensure_ascii=False)
    assert "same_id" not in flat and "new_id" not in flat          # internal ids must not leak into the text
    assert "старий запис відновлено" in flat and "новий запис (переустановка)" in flat
    assert "29.11 08:00 UTC" in flat and "172.17.100.232, 192.168.56.1 +1" in flat


def test_deleted_card_empty(monkeypatch):
    monkeypatch.setattr(cb, "db_safe", lambda sql, args=(): [])
    cards, title = cb.deleted_card(cfg())
    assert cards and "не видалялось" in json.dumps(cards, ensure_ascii=False)


def test_deleted_is_card_action_not_text_report():
    assert "r_deleted" in cb.ACTION_FNS and "r_deleted" not in cb.REPORTS


def test_report_last_strips_service_lines_and_flags_age(tmp_path, monkeypatch):
    f = tmp_path / "last.txt"
    f.write_text("# надіслано 2026-11-19 09:44:43, частин: 2\n\nперший рядок\n\n----- наступне повідомлення -----\n\n" + "x" * 900 + "\n",
                 encoding="utf-8")
    old = os.path.getmtime(f) - 13 * 86400
    os.utime(f, (old, old))
    monkeypatch.setattr(cb, "LAST_REPORT", str(f))
    out = cb.report_last(cfg())
    assert out.startswith("*Останній звіт 09:30 — від ")
    assert "13 дн" in out and "більше не формується" in out
    assert "# надіслано" not in out and "наступне повідомлення" not in out
    assert max(len(l) for l in out.split("\n")) <= 600
