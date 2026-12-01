# 2026-12-01 — розмітка датасету: три правила-кандидати з фінального звіту

Зміна в `tools/dataset_label.py` (локальний інструмент розмітки, у проді не працює). Перевірено на знімку
`ai_dataset.db` від 01.12 (16 993 випадки, з них 5 640 без мітки після фіналу 27.11).

## Правила

1. **GPU-утиліти драйвера → csrss.exe = `close|benign`.** Стосується `igfxEM.exe` (`C:\Windows\System32`) і
   `NVDisplay.Container.exe` (DriverStore або `Program Files\NVIDIA Corporation`). Підстава — вердикт користувача
   23.11 по igfxEM на MST89 (хибне спрацювання). NVDisplay.Container на TEH71/TEH107 належить до того самого класу
   (кандидат із фінального звіту 27.11, користувач підтвердив 01.12). Правило діє лише для цих шляхів, тож той самий файл з іншого місця
   лишається sensitive-target (`S`).
2. **Сирі рядки Sysmon CreateRemoteThread** (лінза `multistage_temp_shared_chain`), яких немає в таблиці LK, тепер
   проходять те саме узагальнене правило `generic_inj`, що й рядки лінзи. Раніше вони отримували `X` («raw payload
   not parsed»), і випадок без мітки йшов на ручний розбір. Приклад: `opera.exe` з AppData → unknown дає `tier2|doubtful`.
3. **Випадок без жодного рядка доказів** у збереженому промпті (Detected a Successful Login From a Compromised Host,
   Process Launched from a Shared Folder тощо) отримує `tier2|doubtful` з причиною «no evidence rows». Раніше він
   так само вручну ставав doubtful, тільки через ручний розбір.

## Вплив на повному датасеті (переразмітка всіх 16 993 проти попередньої версії скрипта)

| Зміна | Випадків |
|---|---|
| без мітки → tier2\|doubtful | 36 |
| без мітки → close\|benign | 1 (explorer.exe із системного шляху) |
| tier2\|suspicious → close\|benign | 4 (igfxEM ×2, NVDisplay.Container ×2) |
| close\|benign → tier2\|doubtful | 1 (msiexec — хост коду, суворіше) |
| та сама мітка, інший текст причини | 38 |

Мітки, які вже записані в проді, не переписуються: запис іде лише для `claude_label IS NULL`. Поле
`human_label` не змінюється.

## Нічний прохід 02.12

Знімок `ai_dataset.db` від 02.12: 18 207 випадків, з них 6 854 без мітки (27.11–02.12).

| Етап | close\|benign | close\|malicious | tier2\|doubtful | tier2\|suspicious | Разом |
|---|---|---|---|---|---|
| Правила (`dataset_label.py` c24974d) | 1 774 | 5 | 4 949 | 101 | 6 829 |
| Після судді (порадник) | 1 799 | 5 | 5 040 | 10 | 6 854 |

Порадник розібрав усі 101 suspicious. Причина в мітці має префікс `advisor 2026-12-02:`, вердикти взято з попередніх рішень:

- **→ close\|benign, 22 випадки.**
  - wscript→cmd на sal60 (7): це агент Claude, вердикт користувача 23.11.
  - Біконі лише на 34.120.95.3 (15, зокрема 1 345 біконів з 192.168.50.47): адреса Google/Palo Alto, вердикт користувача 23.11.
- **→ tier2\|doubtful, 69 випадків.**
  - CloudFront 3.174.230.x з чотирьох джерел (31): хибна категорія призначення.
  - Категорія high-risk (22): близько 20 хостів, переважно GUEST, по 1–9 біконів на одні й ті самі IP (13.36.42.247, 15.224.160.82, 51.44.66.222, 188.114.96/97.x).
  - iCloud Private Relay (172.224.204.x).
  - wscript→unknown на sal60 (5).
  - POWERPNT→csrss на cns19: правило GPU на цю форму не поширено.
  - Поодинокі phishing/grayware/hacking/questionable.
- **Лишаються tier2\|suspicious, 10 випадків.**
  - Кластер порту 22224 (6): 172.17.100.153 і 172.17.97.183.
  - 172.17.64.109 → 148.72.x (2).
  - 172.17.105.46, категорія malware → 34.41.139.193.
  - Turla URL Host IOC: claude.exe на DVL48.

25 випадків, для форм яких немає правила (Cortex, UC-06-1, UC-01-1 тощо), розмічено окремо:

- 22 → `tier2|doubtful`. Серед них Azov (кейс 2109) і linux.wgeneric (кейс 1995): перевірки хешу та сервісу ще не завершені.
- 3 → `close|benign`: WildFire на власній debug-збірці DataViewer, MST28.

Прод після проходу:

| Мітка | Випадків |
|---|---|
| close\|benign | 5 517 |
| close\|malicious | 13 |
| tier2\|doubtful | 12 660 |
| tier2\|suspicious | 17 |
| без мітки | 3 (прийшли після знімка) |

`human_label` не змінювався.

**Кандидати в правила (не додано):**
- high-risk біконі на спільні IP;
- iCloud Private Relay;
- CloudFront 3.174.230.x;
- wscript→unknown на sal60.
