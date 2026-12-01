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
