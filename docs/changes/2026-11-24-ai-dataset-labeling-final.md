# 2026-11-24 — Розмітка датасету: підсумок (схема tier-2, generic_inj, вердикти, шум радара)

## Що змінено
- `tools/dataset_label.py`: нова схема міток `close|benign`, `close|malicious`, `tier2|doubtful`, `tier2|suspicious` (гіпотези з префіксом `HYPOTHESIS`; замість `close|insufficient_data` і `review|suspicious`, рішення користувача 2026-11-21). Узагальнене правило `generic_inj` (інжектор/ціль без точного запису в таблиці LK; чутлива ціль lsass/csrss → S). Ручні перевизначення (MANUAL) за вердиктами користувача.
- `human_label` не чіпали. Мітки — правила + судження (порадник Fable як суддя гіпотез), еталоном не є; для навчання «закривати» брати лише `close|*`.

## Підсумок прод-бази (`ai_dataset.db`, 2026-11-24 ~10:00)
close|benign 2314, close|malicious 4, tier2|doubtful 4168, tier2|suspicious 1 (2257914: 10 proxy-avoidance IP на порту 22224 з 172.17.107.227; VPN крім GlobalProtect немає, ймовірно розширення браузера), без мітки 3 (нові після останнього проходу).
Нічний прохід 01:05 24.11 не відбувся (фонове очікування вбито через брак пам'яті) — розмічено вручну о 08:30 (+1860, +65, +19 вручну в tier2|doubtful).

## Вердикти користувача (11-23/24)
Гостьова мережа без явних порушень → close|benign; wscript→cmd на sal60 = робота агента Claude → close|benign; MeAlertAgent.exe = власна розробка (WildFire MALWARE за хешем, detected-only) → close|benign; ADM06 = техпідтримка; 172.17.105.92 = телефон із робочим профілем; 34.120.95.3 = Google/Palo Alto. Правило пріоритету: одноразове не страшно, повторюване розслідувати; suspicious — з розширеною приміткою.

## Шум радара (зміни в QRadar, виконано з користувачем)
- Refset `ME-Legit-Injector-Paths` (ALN, 82 шляхи легітимних ініціаторів) + BB 148894 у NOT-списку правила 104689 «Thread Creation into a Process Different from the Initial One».
- Refset `ME-Legit-Injection-Pairs` (ALN, 9 пар `шлях|ціль`) + BB 148896 у правилі 102539 «Thread Creation into a System Process».
- `UC05-DNS Servers` +172.17.61.158 (наш DNS).
- Ефект: нові офенси за годину 1683/1734/1800 → 428/332 (≈−80%); хвіст — версійні шляхи WindowsApps/AppData (потрібні regex у BB). Темп виміряти повторно за кілька днів.
- Інцидент: `DELETE …?value=` видалив весь сет (відновлено); для видалення значення — `/sets/{name}/{value}`.

## Cortex
Список виключень (allow list) скорочено 29→6 (лишились підписані), нотатка в проекті Palo Alto.
