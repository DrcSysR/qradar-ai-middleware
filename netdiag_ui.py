"""Інтерфейс netdiag-бота в Google Chat: меню-картка з кнопками і діалогові вікна.

Кнопки меню відкривають діалоги (`interaction: OPEN_DIALOG`):
  🔎 Діагностика IP   → поле IP/MAC                   → картка діагностики (NEW_MESSAGE)
  🌐 Інтернет         → IP + строк (список) / свої год → tmp-inet на pa-vm  → картка результату
  🧱 Зняти wan-block  → публічний IP                   → unregister wan-block → картка результату
Під карткою діагностики — «🔄 Перевірити ще раз» і «🌐 Інтернет…» (діалог з уже підставленим IP);
для Wi-Fi — «🧠 Розширена аналітика» (черга до llm01, `netdiag_ai.py`).

Діалог — сам по собі підтвердження: людина бачить поля і тисне «Застосувати». Помилки вводу
повертаються в той самий діалог (actionStatus INVALID_ARGUMENT + текст), він не закривається.
Усі значення з форм — недовірений ввід: валідація в `netdiag_pa.validate` / `netdiag.parse_ip`.
"""
from __future__ import annotations

import time

import netdiag
import netdiag_pa

INET_CHOICES = [("1 година", 1), ("4 години", 4), ("8 годин", 8), ("1 день", 24), ("3 дні", 72),
                ("7 днів", 168), ("14 днів", 336), ("30 днів", 720)]


def _icon(name: str) -> dict:
    return {"materialIcon": {"name": name}}


def _act(fn: str, params: dict | None = None, dialog: bool = False) -> dict:
    a = {"function": fn}
    if params:
        a["parameters"] = [{"key": k, "value": str(v)} for k, v in params.items()]
    if dialog:
        a["interaction"] = "OPEN_DIALOG"
    return {"action": a}


def button(text: str, fn: str, params: dict | None = None, dialog: bool = False, icon: str | None = None,
           filled: bool = False) -> dict:
    b = {"text": text, "onClick": _act(fn, params, dialog)}
    if icon:
        b["icon"] = _icon(icon)
    if filled:
        b["type"] = "FILLED"
    return b


# ============================================================================ памятка швидких команд
MEMO_DIAG = ("*Швидкі команди* (пишіть у чат; кнопки меню роблять те саме):\n"
             "• `діагностика 172.17.104.25` — або просто надішліть IP чи MAC\n")
MEMO_PA = ("• `інтернет 172.17.40.25 4г` (`8 год`, `2д`) — тимчасовий інтернет внутрішньому IP\n"
           "• `блок 1.2.3.4` — бан зовнішнього IP НАЗАВЖДИ (можна додати опис) · `блок 1.2.3.4 3г` — на 3 години\n"
           "• `розблокуй 1.2.3.4` — зняти блокування (і тимчасове, і постійне)\n"
           "• `блокування` — список блокувань, поставлених з бота · `журнал` — журнал дій на PA\n")
MEMO_TAIL = "• `памятка` — ця підказка · `меню` — кнопки"


def memo(pa: bool) -> str:
    return MEMO_DIAG + (MEMO_PA if pa else "") + MEMO_TAIL


# ============================================================================ меню
def home(email: str, pa: bool, settings: bool = False, unblock: bool = False) -> dict:
    buttons = [button("Діагностика IP", "dlg_diag", dialog=True, icon="search", filled=True)]
    if pa:
        buttons += [button("Інтернет (tmp-inet)", "dlg_inet", dialog=True, icon="public"),
                    button("Зняти wan-block", "dlg_unblock", dialog=True, icon="lock_open"),
                    button("Заблокувати IP", "dlg_block", dialog=True, icon="block"),
                    button("Заблоковані ботом", "pa_list", icon="list"),
                    button("Журнал дій", "pa_log", icon="history")]
    if settings:
        buttons += [button("Налаштування", "set_show", icon="settings"),
                    button("Перевірити як користувач", "ss_check", icon="network_check")]
        buttons.append(button("Інтернет на годину (як користувач)", "ss_inet", icon="public"))
        if unblock:
            buttons.append(button("Розблокувати домашню IP (як користувач)", "ss_unblock", icon="lock_open"))
    widgets = [
        {"textParagraph": {"text": "Оберіть дію кнопкою або напишіть команду. Просто IP у чат — одразу діагностика."}},
        {"buttonList": {"buttons": buttons}},
        {"textParagraph": {"text": memo(pa)}},
    ]
    if not pa:
        widgets.append({"textParagraph": {"text": netdiag._c("Дії на Palo Alto вам не доступні — лише діагностика.", netdiag.GREY)}})
    return {"fallbackText": "Меню діагностики мережі",
            "cardsV2": [{"cardId": "home", "card": {
                "header": {"title": "Діагностика мережі", "subtitle": "Wi-Fi · комутатори · NPS · Palo Alto",
                           "imageType": "CIRCLE",
                           "imageUrl": "https://fonts.gstatic.com/s/i/googlematerialicons/lan/v12/24px.svg"},
                "sections": [{"widgets": widgets}]}}]}


# ============================================================================ самообслуговування (E1)
USER_HOME_TEXT = ("Самообслуговування мережі. «Перевірити моє підключення» дасть посилання — відкрийте його "
                  "<b>на тому пристрої</b>, з яким проблема. Результат зʼявиться тут.")


def user_home(note: str = "", unblock: bool = False) -> dict:
    """Картка звичайного користувача."""
    btns = [button("Перевірити моє підключення", "ss_check", icon="network_check", filled=True),
            button("Повідомити IT", "dlg_notify", dialog=True, icon="support_agent")]
    btns.insert(1, button("Інтернет на годину", "ss_inet", icon="public"))
    if unblock:
        btns.append(button("Розблокувати домашню IP", "ss_unblock", icon="lock_open"))
    widgets = [{"textParagraph": {"text": USER_HOME_TEXT}}, {"buttonList": {"buttons": btns}}]
    if note:
        widgets.append({"textParagraph": {"text": netdiag._c(note, netdiag.GREY)}})
    return {"fallbackText": "Самообслуговування мережі",
            "cardsV2": [{"cardId": "user_home", "card": {
                "header": {"title": "Мережа: самообслуговування", "subtitle": "Modern-Expo IT",
                           "imageType": "CIRCLE",
                           "imageUrl": "https://fonts.gstatic.com/s/i/googlematerialicons/lan/v12/24px.svg"},
                "sections": [{"widgets": widgets}]}}]}


def ss_link_card(url: str, ttl_min: int) -> dict:
    return {"fallbackText": "Посилання для визначення пристрою",
            "cardsV2": [{"cardId": "ss_link", "card": {"sections": [{"widgets": [
                {"textParagraph": {"text": f"Відкрийте посилання <b>на тому пристрої</b>, з яким проблема (діє {ttl_min} хв, "
                                           "один раз). Результат прийде сюди."}},
                {"buttonList": {"buttons": [{"text": "Визначити цей пристрій", "icon": _icon("open_in_new"),
                                             "type": "FILLED", "onClick": {"openLink": {"url": url}}}]}}]}]}}]}


def ss_inet_link_card(url: str, ttl_min: int) -> dict:
    return {"fallbackText": "Посилання: інтернет на годину",
            "cardsV2": [{"cardId": "ss_inet", "card": {"sections": [{"widgets": [
                {"textParagraph": {"text": f"Відкрийте посилання <b>на тому компʼютері</b>, якому потрібен інтернет "
                                           f"(діє {ttl_min} хв, один раз). Доступ відкриється на годину для цього компʼютера."}},
                {"buttonList": {"buttons": [{"text": "Відкрити інтернет на годину", "icon": _icon("open_in_new"),
                                             "type": "FILLED", "onClick": {"openLink": {"url": url}}}]}}]}]}}]}


def ss_unblock_link_card(url: str, ttl_min: int) -> dict:
    return {"fallbackText": "Посилання для розблокування домашньої IP",
            "cardsV2": [{"cardId": "ss_unblock", "card": {"sections": [{"widgets": [
                {"textParagraph": {"text": f"Відкрийте посилання <b>вдома, на тому пристрої, де не працює доступ</b> "
                                           f"(без VPN; діє {ttl_min} хв, один раз). Результат прийде сюди."}},
                {"buttonList": {"buttons": [{"text": "Розблокувати мою IP", "icon": _icon("open_in_new"),
                                             "type": "FILLED", "onClick": {"openLink": {"url": url}}},
                                            back_button()]}}]}]}}]}


def check_card(code: str, medium: str, ip: str, kind_text: str, verdicts: dict) -> dict:
    head, advice = verdicts[code]
    w = [{"decoratedText": {"topLabel": f"Ваш пристрій: {netdiag._e(ip)} · {netdiag._e(kind_text)}"
                                        + (f" · {netdiag._e(medium)}" if medium and medium != "—" else ""),
                            "text": f"<b>{netdiag._e(head)}</b>", "wrapText": True}},
         {"textParagraph": {"text": netdiag._e(advice)}},
         {"buttonList": {"buttons": [button("Повідомити IT", "dlg_notify", dialog=True, icon="support_agent"),
                                     button("Перевірити ще раз", "ss_check", icon="refresh"), back_button()]}}]
    return {"fallbackText": head, "cardsV2": [{"cardId": "ss_check", "card": {
        "header": {"title": "Перевірка підключення"}, "sections": [{"widgets": w}]}}]}


def dlg_notify(ident: str) -> dict:
    w = [{"textParagraph": {"text": "Опишіть коротко, що не працює. Звернення побачить служба IT"
                                    + (f"; ваш пристрій: <b>{netdiag._e(ident)}</b>." if ident else
                                       ". Пристрій не визначено — за можливості спершу «Перевірити моє підключення».")}},
         {"textInput": {"name": "text", "label": "Що сталося", "type": "MULTIPLE_LINE"}}]
    return _dialog("Повідомити IT", w, "submit_notify", "Надіслати")


def dlg_cooldowns(actions: dict, cds: dict, human) -> dict:
    w = [{"textParagraph": {"text": "Як часто користувач може повторювати дію: число і одиниця <b>с / хв / год</b> "
                                    "(напр. «30 с», «10 хв», «1 год»). <b>0</b> — без затримки, <b>порожньо</b> — дію вимкнено. "
                                    "На адмінів не діє."}}]
    for k, title in actions.items():
        v = cds.get(k)
        w.append({"textInput": {"name": f"cd_{k}", "label": title, "type": "SINGLE_LINE",
                                "value": "" if v is None else human(v).replace("без затримки", "0")}})
    return _dialog("Затримки дій користувача", w, "submit_cooldowns", "Зберегти")


def settings_card(groups: list[str], breakglass: str, ss_cfg: bool, ss_db: bool, log_rows: list,
                  nets: dict | None = None, titles: dict | None = None, cooldowns: str = "") -> dict:
    gl = "\n".join(f"• {netdiag._e(g)}" + (" <i>(з конфігу, завжди)</i>" if g == breakglass else "") for g in groups) \
        or "—"
    if not ss_cfg:
        ss = "вимкнено в config.json (<code>netdiag_selfservice_enabled</code>) — роль «користувач» не видається"
    else:
        ss = "<b>увімкнено</b>" if ss_db else "<b>вимкнено</b> перемикачем нижче"
    widgets = [
        {"decoratedText": {"topLabel": "Групи адмінів", "text": gl, "wrapText": True}},
        {"decoratedText": {"topLabel": "Самообслуговування для домену", "text": ss, "wrapText": True}},
        {"buttonList": {"buttons": [
            button("Групи адмінів…", "dlg_admin_groups", dialog=True, icon="group"),
            button("Вимкнути самообслуговування" if ss_db else "Увімкнути самообслуговування", "set_ss",
                   {"v": "0" if ss_db else "1"}, icon="toggle_on" if ss_db else "toggle_off"),
            back_button()]}},
    ]
    if cooldowns:
        widgets.append({"decoratedText": {"topLabel": "Затримки дій користувача", "text": cooldowns, "wrapText": True,
                                          "button": button("Змінити", "dlg_cooldowns", dialog=True)}})
    for key, lst in (nets or {}).items():
        widgets.append({"decoratedText": {"topLabel": (titles or {}).get(key, key),
                                          "text": ", ".join(netdiag._e(n) for n in lst) or "—", "wrapText": True,
                                          "button": button("Змінити", "dlg_nets", {"k": key}, dialog=True)}})
    if log_rows:
        lines = []
        for r in log_rows[:8]:
            t = time.strftime("%d.%m %H:%M", time.localtime(r["ts"]))
            lines.append(f"{t} {netdiag._e(r['user'])}: {netdiag._e(r['k'])} = {netdiag._e(r['new'])[:120]}")
        widgets.append({"textParagraph": {"text": "<b>Останні зміни</b>\n" + "\n".join(lines)}})
    return {"fallbackText": "Налаштування бота",
            "cardsV2": [{"cardId": "settings", "card": {
                "header": {"title": "Налаштування", "subtitle": "ролі та самообслуговування"},
                "sections": [{"widgets": widgets}]}}]}


def dlg_admin_groups(groups: list[str], breakglass: str) -> dict:
    extra = [g for g in groups if g != breakglass]
    w = [{"textParagraph": {"text": f"Група <b>{netdiag._e(breakglass)}</b> з конфігу — адмін завжди, її тут не змінити. "
                                    "Додаткові групи — по одній на рядок, лише домен компанії."}},
         {"textInput": {"name": "groups", "label": "Додаткові групи адмінів", "type": "MULTIPLE_LINE",
                        "value": "\n".join(extra)}}]
    return _dialog("Групи адмінів", w, "submit_admin_groups", "Зберегти")


def dlg_nets(key: str, title: str, nets: list[str]) -> dict:
    w = [{"textParagraph": {"text": "Мережі IPv4 у форматі a.b.c.d/n, по одній на рядок. Зміна діє одразу і пишеться в журнал."}},
         {"textInput": {"name": "nets", "label": title, "type": "MULTIPLE_LINE", "value": "\n".join(nets)}}]
    return _dialog(title, w, "submit_nets", "Зберегти", {"k": key})


# ============================================================================ навігація «на місці» (як у боті тривог)
# Кнопки меню не створюють нових повідомлень у треді: картка, на якій натиснули, замінюється (UPDATE_MESSAGE), а на
# кожному підекрані є «◀ Меню». Діалоги закриваються, їхній результат теж замінює картку (chat_patch).
HOME_IDS = ("home", "user_home")


def back_button() -> dict:
    return button("◀ Меню", "show_home")


def _has_back(card: dict) -> bool:
    for sec in card.get("sections") or []:
        for w in sec.get("widgets") or []:
            for b in (w.get("buttonList") or {}).get("buttons") or []:
                if ((b.get("onClick") or {}).get("action") or {}).get("function") == "show_home":
                    return True
    return False


def screen(body: dict) -> dict:
    """Тіло повідомлення -> «екран»: голий текст стає карткою, до будь-якої картки (крім головної) — «◀ Меню»."""
    body = {k: v for k, v in body.items() if k != "actionResponse"}
    if not body.get("cardsV2"):
        txt = body.get("text") or ""
        return {"fallbackText": txt[:100], "cardsV2": [{"cardId": "note", "card": {"sections": [{"widgets": [
            {"textParagraph": {"text": txt}}, {"buttonList": {"buttons": [back_button()]}}]}]}}]}
    card = body["cardsV2"][0]["card"]
    if body["cardsV2"][0].get("cardId") not in HOME_IDS and not _has_back(card):
        card.setdefault("sections", []).append({"widgets": [{"buttonList": {"buttons": [back_button()]}}]})
    body.pop("text", None)
    return body


def as_screen(resp: dict) -> dict:
    """Відповідь на клік: NEW_MESSAGE/UPDATE_MESSAGE -> UPDATE_MESSAGE того ж повідомлення; діалоги й порожні — як є."""
    t = (resp.get("actionResponse") or {}).get("type")
    if t not in ("NEW_MESSAGE", "UPDATE_MESSAGE"):
        return resp
    return {"actionResponse": {"type": "UPDATE_MESSAGE"}, **screen(resp)}


def result_actions(ip: str | None, pa: bool, ai: dict | None = None) -> dict:
    """Секція з кнопками під карткою діагностики. ai = {"mac", "ip"} — лише для Wi-Fi: кнопка розширеної
    аналітики несе MAC, знайдений під час діагностики (аналіз іде за MAC, не за IP)."""
    btns = []
    if ai and ai.get("mac"):
        btns.append(button("Розширена аналітика", "dlg_ai", {k: v for k, v in ai.items() if v not in (None, "")},
                           dialog=True, icon="psychology", filled=True))
    if ip:
        btns.append(button("Перевірити ще раз", "run_diag", {"ip": ip}, icon="refresh"))
        if pa:
            btns.append(button("Інтернет…", "dlg_inet", {"ip": ip}, dialog=True, icon="public"))
    btns.append(back_button())
    return {"widgets": [{"buttonList": {"buttons": btns}}]}


# ============================================================================ діалоги
def _dialog(title: str, widgets: list, submit_fn: str, submit_text: str, params: dict | None = None) -> dict:
    widgets = widgets + [{"buttonList": {"buttons": [button(submit_text, submit_fn, params, icon="check", filled=True)]}}]
    return {"actionResponse": {"type": "DIALOG", "dialogAction": {"dialog": {"body": {
        "header": {"title": title}, "sections": [{"widgets": widgets}]}}}}}


def _ip_input(name: str, label: str, hint: str, value: str = "") -> dict:
    w = {"textInput": {"name": name, "label": label, "type": "SINGLE_LINE", "hintText": hint}}
    if value:
        w["textInput"]["value"] = value
    return w


def dlg_diag(prefill: str = "") -> dict:
    return _dialog("🔎 Діагностика підключення", [
        _ip_input("ip", "IP або MAC пристрою", "напр. 172.17.104.25 або aa:bb:cc:dd:ee:ff", prefill),
        {"textParagraph": {"text": netdiag._c("Wi-Fi: точка, сигнал, історія 15 хв · кабель: свіч, порт, 802.1X · NPS", netdiag.GREY)}},
    ], "submit_diag", "Діагностувати")


def dlg_inet(prefill_ip: str = "") -> dict:
    items = [{"text": t, "value": str(h), "selected": h == 4} for t, h in INET_CHOICES]
    return _dialog("🌐 Тимчасовий інтернет (tmp-inet)", [
        _ip_input("ip", "Внутрішній IP", "напр. 172.17.40.25", prefill_ip),
        {"selectionInput": {"name": "hours", "label": "Строк", "type": "DROPDOWN", "items": items}},
        _ip_input("custom_hours", "Або свій строк, год (необов'язково)", "напр. 36 — перекриває вибір зі списку"),
        {"textParagraph": {"text": netdiag._c("Тег спливе сам. Лише pa-vm. Дія журналюється.", netdiag.GREY)}},
    ], "submit_inet", "Застосувати")


def dlg_unblock(prefill_ip: str = "") -> dict:
    tags = ", ".join(netdiag_pa.DEFAULTS["netdiag_pa_unblock_tags"])
    return _dialog("🧱 Зняти блокування з зовнішнього IP", [
        _ip_input("ip", "Публічний IP", "напр. 160.238.125.164 (домашній IP співробітника)", prefill_ip),
        {"textParagraph": {"text": netdiag._c(f"Буде знято тег(и): {tags} на pa-vm. Дія журналюється.", netdiag.GREY)}},
    ], "submit_unblock", "Зняти блокування")


BLOCK_CHOICES = [("1 година", 1), ("4 години", 4), ("8 годин", 8), ("1 доба", 24), ("3 доби", 72), ("7 діб", 168), ("30 діб", 720)]


def dlg_block(prefill_ip: str = "") -> dict:
    tag = netdiag_pa.DEFAULTS["netdiag_pa_block_tag"]
    return _dialog("⛔ Заблокувати зовнішній IP", [
        _ip_input("ip", "Публічний IP", "напр. 45.9.148.10", prefill_ip),
        {"selectionInput": {"name": "hours", "label": "Строк", "type": "DROPDOWN", "items": [
            {"text": "Назавжди", "value": "0", "selected": True}] + [{"text": t, "value": str(h)} for t, h in BLOCK_CHOICES]}},
        {"textInput": {"name": "desc", "label": "Опис (необов'язково)", "type": "SINGLE_LINE",
                       "hintText": "навіщо блокуємо, напр. брутфорс SSH, тікет 123"}},
        {"textParagraph": {"text": netdiag._c(f"Тег {tag} на pa-vm: «Назавжди» — до ручного зняття, інакше спливе сам. Ім'я запису bot-ip-<IP>. Дія журналюється й дублюється у сповіщення.", netdiag.GREY)}},
    ], "submit_block", "Заблокувати")


def dlg_ai(mac: str, ip: str = "", extra: dict | None = None) -> dict:
    """Скарга перед розширеною аналітикою: фокусує висновок LLM. extra = контекст кнопки (m=wired, sw, ifn, ifi, bp)."""
    import netdiag_ai
    extra = extra or {}
    wired = extra.get("m") == "wired"
    keys = netdiag_ai.WIRED_COMPLAINTS if wired else netdiag_ai.WIFI_COMPLAINTS
    items = [{"text": netdiag_ai.COMPLAINTS[k][:1].upper() + netdiag_ai.COMPLAINTS[k][1:], "value": k, "selected": k == keys[0]}
             for k in keys]
    what = (f"кабель: свіч {extra.get('sw')}, порт {extra.get('ifn')} — події й syslog порту (LibreNMS), автоузгодження з карткою, кількість пристроїв на порту, "
            "інші порти свіча, DHCP, 802.1X/NPS, Palo Alto") if wired else \
        "Wi-Fi (пристрій і інші клієнти точки), DHCP, NPS, Palo Alto"
    return _dialog(f"🧠 Розширена аналітика {ip or mac}", [
        {"selectionInput": {"name": "complaint", "label": "На що скаржаться", "type": "RADIO_BUTTON", "items": items}},
        {"textInput": {"name": "details", "label": "Деталі (необов'язково)", "type": "MULTIPLE_LINE",
                       "hintText": "Який застосунок, де саме (кабінет/цех), коли почалось"}},
        {"textParagraph": {"text": netdiag._c(
            f"Аналіз за MAC {mac} за останню годину: {what}. Результат прийде окремим повідомленням у цей тред.", netdiag.GREY)}},
    ], "submit_ai", "Аналізувати", {"mac": mac, "ip": ip, **extra})


def dialog_error(msg: str) -> dict:
    return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {
        "statusCode": "INVALID_ARGUMENT", "userFacingMessage": msg[:250]}}}}


def dialog_close() -> dict:
    return {"actionResponse": {"type": "DIALOG", "dialogAction": {"actionStatus": {"statusCode": "OK"}}}}


def form_value(event: dict, name: str) -> str:
    fi = ((event.get("common") or {}).get("formInputs") or {}).get(name) or {}
    vals = ((fi.get("stringInputs") or {}).get("value")) or []
    return str(vals[0]).strip()[:64] if vals else ""


def form_text(event: dict, name: str, limit: int = 300) -> str:
    """Як form_value, але для довшого вільного тексту (деталі скарги)."""
    fi = ((event.get("common") or {}).get("formInputs") or {}).get(name) or {}
    vals = ((fi.get("stringInputs") or {}).get("value")) or []
    return " ".join(str(vals[0]).split())[:limit] if vals else ""
