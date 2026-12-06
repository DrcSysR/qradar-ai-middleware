"""Workspace add-on flavour of the netdiag Chat app (stage EA): a two-way adapter between add-on events and the
classic Chat dialect the bot's handlers speak. Ported from chat-alert-bot/src/addon.py (formats confirmed on live
add-on events 2026-11-25; fixtures in tests/fixtures/addon_*.json).

  in : chat.<x>Payload + commonEventObject -> {"type", "user", "space", "message", "common", "isDialogEvent", ...}
  out: createMessageAction / updateMessageAction (hostAppDataAction.chatDataAction),
       dialogs = action.navigations[pushCard]; close = endNavigation {action: CLOSE_DIALOG} + notification;
       a validation error keeps the dialog open and shows a notification.
Buttons: an add-on button needs the full endpoint URL in onClick.action.function, so the function NAME travels as
the parameter `_fn` (also for cards the bot posts over REST, see netdiag_bot._for_app).
"""

from __future__ import annotations

import copy

FN_PARAM = "_fn"


def to_classic(event: dict) -> dict | None:
    """Add-on event -> classic event dict. None = an event kind the bot ignores."""
    chat = event.get("chat") or {}
    common = event.get("commonEventObject") or {}
    out: dict = {"user": chat.get("user") or {}, "eventTime": chat.get("eventTime")}
    if "messagePayload" in chat:
        p = chat["messagePayload"]
        out.update(type="MESSAGE", space=p.get("space") or {}, message=p.get("message") or {})
    elif "addedToSpacePayload" in chat:
        out.update(type="ADDED_TO_SPACE", space=chat["addedToSpacePayload"].get("space") or {})
    elif "removedFromSpacePayload" in chat:
        out.update(type="REMOVED_FROM_SPACE", space=chat["removedFromSpacePayload"].get("space") or {})
    elif "buttonClickedPayload" in chat:
        p = chat["buttonClickedPayload"]
        params = dict(common.get("parameters") or {})
        fn = params.pop(FN_PARAM, "")
        out.update(type="CARD_CLICKED", space=p.get("space") or {}, message=p.get("message") or {},
                   isDialogEvent=bool(p.get("isDialogEvent")), dialogEventType=p.get("dialogEventType"),
                   common={"invokedFunction": fn, "parameters": params, "formInputs": common.get("formInputs") or {}})
    else:
        return None
    return out


def rewrite_actions(obj, url: str):
    """Deep copy where every action {"function": NAME} becomes {"function": <endpoint URL>, parameters += _fn=NAME}."""
    def walk(o):
        if isinstance(o, dict):
            o = {k: walk(v) for k, v in o.items()}
            fn = o.get("function")
            if isinstance(fn, str) and not fn.startswith("http"):
                o["function"] = url
                o["parameters"] = [{"key": FN_PARAM, "value": fn}] + list(o.get("parameters") or [])
            return o
        if isinstance(o, list):
            return [walk(x) for x in o]
        return o

    return walk(copy.deepcopy(obj))


def from_classic(resp: dict | None, url: str) -> dict:
    """Handler reply (classic dialect) -> add-on response."""
    if not isinstance(resp, dict) or not resp:
        return {}
    ar = resp.get("actionResponse") or {}
    kind = ar.get("type")
    message = {k: v for k, v in resp.items() if k != "actionResponse"}
    if kind == "DIALOG":
        da = ar.get("dialogAction") or {}
        body = (da.get("dialog") or {}).get("body")
        if body is not None:
            return {"action": {"navigations": [{"pushCard": rewrite_actions(body, url)}]}}
        st = da.get("actionStatus") or {}
        text = st.get("userFacingMessage") or ""
        if st.get("statusCode") not in (None, "", "OK"):          # validation error: keep the dialog, say why
            return {"action": {"notification": {"text": text or "Помилка"}}}
        out: dict = {"action": {"navigations": [{"endNavigation": {"action": "CLOSE_DIALOG"}}]}}
        if text:
            out["action"]["notification"] = {"text": text}
        return out
    action = "updateMessageAction" if kind == "UPDATE_MESSAGE" else "createMessageAction"
    if message.get("text") or message.get("cardsV2"):
        return {"hostAppDataAction": {"chatDataAction": {action: {"message": rewrite_actions(message, url)}}}}
    return {}
