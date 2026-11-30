# 2026-11-30 — бот qrcr: стан хмари Palo Alto (Нідерланди + загальний)

## Що зроблено

У меню cortex-bot додано секцію «Хмара Palo Alto» з кнопкою «Стан сервісів (Нідерланди + загальний)»
(функція `s_pan`). Вона показує картку з такими розділами:

- **Регіон: Netherlands**: статус усіх компонентів, у назві яких є «Netherlands» (зараз 16: Cortex XDR /
  XSIAM / XSOAR 8 / XPANSE / Cloud, Strata Logging, CIE, CUID, DNS Security, PAN-DB, MLAV, FileMgr тощо).
  Також показано відкриті інциденти та заплановані на найближчі `cortexbot_pan_maint_days` (7) днів
  обслуговування, які зачіпають ці компоненти.
- **Загальний стан (усі регіони)**: індикатор сторінки (none/minor/major/critical/maintenance), скільки
  компонентів не `operational` з усіх (до 15 рядків) і до 5 відкритих інцидентів.
- Кнопки **Оновити** (той самий `s_pan`), посилання на status.paloaltonetworks.com і **Меню**.

## Джерело

Сторінка статусів Palo Alto працює на Statuspage. Бот читає `https://status.paloaltonetworks.com/api/v2/summary.json`
(без авторизації, ~270 КБ, кеш у процесі 60 с). Фіди `history.rss` / `history.atom` відкинуто: у них лише
25 останніх подій (переважно релізи Prisma Cloud) і немає стану компонентів. Регіон визначається підрядком
у назві компонента (`cortexbot_pan_region`), а не текстом заголовка обслуговування. Тому обслуговування з
заголовком «…Europe, Germany…» потрапляє в розділ Нідерландів, якщо в ньому є NL-компонент.

## Ключі (config_schema)

`cortexbot_pan_status_url`, `cortexbot_pan_region` (= `Netherlands`), `cortexbot_pan_maint_days` (= 7).

## Межі

Це стан хмари Palo Alto загалом, а не доступність нашого тенанта Cortex. Бот показує картку на запит і
не надсилає сповіщень сам.
