# docs — qradar-ai-middleware

AI-тріаж офенсів QRadar: сервіс читає офенс, підбирає промпт і AQL під правило,
отримує від LLM JSON-вердикт і на його підставі закриває офенс, призначає аналітику
або знімає IP із блок-листа Palo Alto. Прод — `/opt/qradar-middleware` на mdlwr01.

- **[state.md](state.md)** — поточний стан: компоненти, механізми, файли, процедури,
  відомі проблеми. Починати звідси.
- **changes/** — хронологія завершених змін і аудитів (нове зверху).
- **handoff/** — сесійні хендоффи ISO/SOC для продовження роботи з іншого пристрою
  (не зміни мідлварі; останній — [2026-09-09: інциденти 4–9 вересня](handoff/2026-09-09-incidents-session.md)).

Керує: скіл `qradar-soc` + `CLAUDE.md` у корені репо.

| Дата | Запис |
|---|---|
| 2026-12-04 | [netdiag самообслуговування E3a: «Перевірити моє підключення», «Повідомити IT», затримки дій](changes/2026-12-04-netdiag-selfservice-e3a.md) |
- [2026-12-04 — netdiag: діагностика VM і VPN-адрес](changes/2026-12-04-netdiag-vm-vpn-diag.md)
- [2026-12-04 — netdiag самообслуговування E4a: розблокування домашньої IP](changes/2026-12-04-netdiag-selfservice-e4a.md)
- [2026-12-06 — netdiag: Google Form (wimip) → бот; «Інтернет на годину» (E4)](changes/2026-12-06-netdiag-form-e4.md)
- [2026-12-06 — netdiag → Workspace add-on (EA)](changes/2026-12-06-netdiag-addon-ea.md)
- [2026-12-06 — аудит безпеки бота netdiag (виправлення після конвертації)](changes/2026-12-06-netdiag-security-audit.md)
| 2026-12-04 | [netdiag: навігація «на місці» (як у боті тривог), кнопка «Закрити»](changes/2026-12-04-netdiag-inplace-navigation.md) |
| 2026-12-04 | [netdiag: одноразове посилання «визначити мій пристрій» (/i/<token>) і фільтр мереж — етап E2 самообслуговування](changes/2026-12-04-netdiag-selfservice-e2-ident.md) |
| 2026-12-04 | [netdiag: ролі користувач/адмін, налаштування в БД, картка користувача — етап E1 самообслуговування](changes/2026-12-04-netdiag-selfservice-e1-roles.md) |
| 2026-12-02 | [розмітка датасету: CloudFront, high-risk спільні IP, iCloud Relay, wscript→unknown на sal60 → doubtful](changes/2026-12-02-dataset-label-advisor-forms.md) |
| 2026-12-01 | [розмітка датасету: правила GPU→csrss, сирі CreateRemoteThread, випадки без доказів](changes/2026-12-01-dataset-label-rules.md) |
| 2026-11-30 | [бот qrcr: стан хмари Palo Alto (Нідерланди + загальний, кнопка «Оновити»)](changes/2026-11-30-cortex-bot-pan-cloud-status.md) |
| 2026-11-27 | [бот qrcr: конкретика (процес/шлях/ціль) у деталях офенса](changes/2026-11-27-cortex-bot-offense-evidence.md) |
| 2026-11-24 | [розмітка датасету: схема tier-2, generic_inj, вердикти, шум радара](changes/2026-11-24-ai-dataset-labeling-final.md) |
| 2026-11-16 | [netdiag: клієнти на точці окремо по 2.4 і 5 ГГц (кількість, канал, завантаження)](changes/2026-11-16-netdiag-band-clients.md) |
| 2026-11-14 | [Cortex XDR звіт: фільтр мережевих алертів pa-vm (141 → 12 за добу) — лише загрози з нашої мережі та незаблоковані атаки ззовні](changes/2026-11-14-cortex-scan-ngfw-filter.md) |
| 2026-11-13 | [Захист публічних ендпоінтів чат-ботів: кеш сертифікатів Google у netdiag, сповіщення про дії на PA, /api/ext/* панелі alarm — лише LAN](changes/2026-11-13-netdiag-endpoint-hardening.md) |
| 2026-11-12 | [netdiag: Google Chat-бот діагностики підключення пристрою за IP (Wi-Fi WLC 3504 / свіч-порт-802.1X / NPS)](changes/2026-11-12-netdiag-bot.md) |
| 2026-11-05 | [Cortex XDR: автоматичне видалення ендпоінтів, що мовчать 15 днів і більше (cortex_endpoint_cleanup.py, щодня 10:00)](changes/2026-11-05-cortex-endpoint-cleanup.md) |
| 2026-11-17 | [remote_thread_injection.aql: фільтри шуму з цілі unknown process (PanGpHip, 1С, OCS, RustDesk, Acrobat)](changes/2026-11-17-crt-aql-fp-filters.md) |
| 2026-11-18 | [QRadar: відновлено DSM/log source Cortex XDR (syslog-ng на api-gw + LSX), перевірено тестовою подією](changes/2026-11-18-cortex-dsm-qradar-restore.md) |
| 2026-11-19 | [Кейси Cortex «на перегляд» призначаються на відповідального (assigned_user_mail)](changes/2026-11-19-cortex-assign-review-cases.md) |
| 2026-11-19 | [Тріаж Cortex: розбір одного інциденту у функціях, логування лише з main()](changes/2026-11-19-triage-refactor-logging-lazy.md) |
| 2026-11-19 | [Кейси Cortex у спільній черзі з офенсами QRadar (за прапорцем, вимкнено)](changes/2026-11-19-cortex-in-shared-queue.md) |
| 2026-11-19 | [Cortex-бот: «Закрити» відкриває діалог замість нового повідомлення](changes/2026-11-19-cortex-bot-close-dialog.md) |
| 2026-11-20 | [Агрегація доказів перед підрізанням для tier-1 (evidence_agg.py), прапорець local_evidence_aggregate вимкнено](changes/2026-11-20-evidence-aggregation-local.md) |
| 2026-11-19 | [Cortex-бот: посилання на QRadar ведуть на qradar.modern.org](changes/2026-11-19-cortex-bot-qradar-ui-url.md) |
| 2026-11-19 | [Компактна відповідь локальної моделі (score+verdict), пояснення будує мідлвар; прапорець вимкнено, є офлайн A/B](changes/2026-11-19-compact-local-output.md) |
| 2026-11-19 | [Суддя Vertex (вимкнений) і план вечірньої розмітки датасету](changes/2026-11-19-ai-dataset-judge-and-labeling-plan.md) |
| 2026-11-19 | [Розмітка датасету, партія 1: мітки Claude (без Vertex), 1475 випадків](changes/2026-11-19-ai-dataset-labeling-batch1.md) |
| 2026-11-19 | [Google Chat-бот Cortex/QRadar v1 (лише читання, доступ — група soc@; ibm-qradar-283907, qrcr.modern-expo.ua)](changes/2026-11-19-cortex-chat-bot-v1.md) |
| 2026-11-19 | [Виправлення: Temp/Downloads-guard у фільтрах thread-injection, права ai_dataset.db](changes/2026-11-19-thread-injection-temp-guard-dataset-perms.md) |
| 2026-11-19 | [Датасет: нормалізована схема і лічильник унікальності (ai_unique/ai_log, радар + Cortex)](changes/2026-11-19-ai-dataset-normalized-unique.md) |
| 2026-11-19 | [Thread-injection: розвантаження tier-1 (−69% подій) + журнал навчальних прикладів ai_dataset.db](changes/2026-11-19-thread-injection-prefilter-and-ai-dataset.md) |
| 2026-11-19 | [Cortex-звіт у Chat шлеться частинами: виправлено HTTP 400 «text is too long» (звіт 18.11 не пішов)](changes/2026-11-19-cortex-report-chunked-send.md) |
| 2026-11-19 | [Звіт Cortex: зведення з відкритими офенсами QRadar по хосту (крок 1 єдиного потоку)](changes/2026-11-19-cortex-qradar-host-correlation.md) |
| 2026-11-19 | [Висновок моделі — у Notes кейсу Cortex, у звіті лише посилання; повтор при 429 для Chat](changes/2026-11-19-cortex-ai-verdict-to-case-notes.md) |
| 2026-11-18 | [QRadar: чистка 362 мертвих log source'ів (дублі й неіснуючі станції); прогалина Linux-джерел з 15.05](changes/2026-11-18-qradar-logsource-cleanup.md) |
| 2026-11-18 | [ПЛАН: оновлення QRadar 7.5.0 UP14 → 7.6.0.x (маршрут, бекапи, перевірки, відкат) + `tools/qradar_upgrade_check.py`](changes/2026-11-18-qradar-upgrade-76-plan.md) |
| 2026-11-18 | [Cortex: розбір моделлю (Vertex) інцидентів «на перегляд» у щоденному звіті — лише рекомендація](changes/2026-11-18-cortex-incident-ai-review.md) |
| 2026-11-17 | [Cortex MCP Server на mdlwr01 (read-only, Standard-ключ Viewer) для розбору інцидентів у Claude Code](changes/2026-11-17-cortex-mcp-server.md) |
| 2026-11-17 | [Cortex XDR: автотріаж інцидентів — закриття шуму pa-vm і mitigated, dry-run (cortex_incident_triage.py)](changes/2026-11-17-cortex-incident-triage.md) |
| 2026-10-26 | [лінза remote_thread_injection: агент Cortex XDR (137 FP «Confirmed Credential Access»), Bing Wallpaper, Intel DPTF, Opera, eDrawings, MasterD; 157 офенсів аналітика закрито](changes/2026-10-26-remote-thread-cortex-xdr-fp.md) |
| 2026-10-19 | [права на config.json (640 root:qmiddleware) і копії (600); autoupdate тримає їх щоцикл](changes/2026-10-19-b-prava-config-json.md) |
| 2026-10-19 | [Cortex XDR: дайджест бере алерти з API Cortex, не з QRadar; Falcon-дайджест вимкнено](changes/2026-10-19-cortex-xdr-api-scan.md) |
| 2026-10-06 | [два FIRST CHECK у брутфорс-лінзах: самоавтентифікація брокера RDS V-SRV01 (tssdis) і PAM fall-through на SSSD-Linux](changes/2026-10-06-first-check-rds-broker-pam-fallthrough.md) |
| 2026-09-29 | [недоступність Ariel (503 на рестарті консолі) більше не «AQL_ERROR»: офенс повертається в чергу, воркер зупиняє ран](changes/2026-09-29-ariel-503-ne-aql-error.md) |
| 2026-09-24 | [три AQL-префільтри (IOC browsing-FP, FW-denies multicast, DNS public resolvers): ~47% LLM-викликів → безкоштовний close_on_empty](changes/2026-09-24-b-aql-filtry-llm-byudzhet.md) |
| 2026-09-24 | [лінза «Login failure to an expired account»: 221 офенс IT-гігієни закриваються самі, external/service-account доходять до аналітика](changes/2026-09-24-linza-expired-account.md) |
| 2026-09-23 | [«напівнароджені» офенси після збою магістрату (offense_source=null, INOFFENSE 28523): поллер не бере, /process-one без AQL](changes/2026-09-23-c-poshkodzheni-ofensy-magistrat.md) |
| 2026-09-23 | [AQL у тілі POST: ransomware-лінза падала з 414 Request-URI Too Long → generic AQL → 0.8 на FP](changes/2026-09-23-b-aql-414-request-uri.md) |
| 2026-09-23 | [черга офенсів із пріоритетом за магнітудою: поллер → work_queue → worker → /process-one](changes/2026-09-23-cherha-za-mahnitudoyu.md) |
| 2026-11-02 | [/track: трекінг пристроїв по QRadar + мапи Zabbix](changes/2026-11-02-b-track-prystroiv.md) |
| 2026-11-02 | [фаза 2 поллера: переоцінка довгоживучих офенсів + розбір 22 mag-7 (усі FP)](changes/2026-11-02-pereotsinka-dovhozhyvuchykh-ofensiv.md) |
| 2026-09-03 | [NO_EVENTS: фолбек на генеричний AQL замість тиші](changes/2026-09-03-b-fallback-genericnyi-aql.md) |
| 2026-09-03 | [пайплайн розблоковував активні SSH-сканери: окремий поріг зняття блоку](changes/2026-09-03-porih-rozblokuvannya.md) |
| 2026-09-02 | [розбір черги аналітика: 29 офенсів, переоцінка через поточний пайплайн](changes/2026-09-02-b-cherga-analityka.md) |
| 2026-09-02 | [догінний прохід: офенси, яких поллер не бачить у принципі](changes/2026-09-02-dohinnyi-prokhid.md) |
| 2026-08-28 | [Vertex лише на ескалації: повтор tier-1 + видиме тіло помилки](changes/2026-08-28-b-vertex-lyshe-na-eskalatsiyi.md) |
| 2026-08-28 | [llm01: спільний KV-кеш зʼїдав tier-1 (83% відмов) + конкурентність поллера](changes/2026-08-28-llm01-kontekst-ta-konkurentnist.md) |
| 2026-08-27 | [квота рану поллера по юзкейсах](changes/2026-08-27-kvota-ranu-pollera.md) |
| 2026-08-27 | [юзкейс «Suspicious Activity Followed by Endpoint Administration Task»](changes/2026-08-27-endpoint-admin-task-usecase.md) |
| 2026-08-27 | [FP у черзі: claude.exe і «C2-беконінг» відеоспостереження](changes/2026-08-27-fp-claude-exe-ta-cctv-c2.md) |
| 2026-08-27 | [лід по DRT07 закрито — бенін](changes/2026-08-27-drt07-lead-zakryto.md) |
| 2026-08-26 | [UC-06-1: FIRST CHECK проти хибних multi-stage compromise](changes/2026-08-26-uc06-firstcheck-fp.md) |
| 2026-08-26 | [File Decode: FIRST CHECK, читання доказів і бенін-фільтр](changes/2026-08-26-file-decode-firstcheck.md) |
| 2026-08-27 | [Спільний хедер «як читати докази» для всіх юзкейсів](changes/2026-08-27-header-chytannya-dokaziv.md) |
| 2026-08-27 | [Пісочниця llm01: окремий чат-UI на мідлварі](changes/2026-08-27-pisochnytsya-llm01.md) |
| 2026-08-25 | [паралельний поллер + юзкейс ransomware/file-decode](changes/2026-08-25-b-propusk-poллера.md) |
| 2026-08-25 | [close_on_empty більше не залежить від max_aql_lenses_per_offense](changes/2026-08-25-a-close-on-empty-ne-zalezhyt-vid-konfigu.md) |
| 2026-08-24 | [стеля на розмах вікна AQL (max_aql_span_hours)](changes/2026-08-24-e-stelya-vikna-aql.md) |
| 2026-08-24 | [ресет стану офенсів + перша бойова валідація UC-05-1](changes/2026-08-24-d-reset-stanu-ofensiv.md) |
| 2026-08-24 | [UC-05-1: поріг обсягу для тунелювання + клас internal-unlisted](changes/2026-08-24-c-uc05-porih-obsyagu.md) |
| 2026-08-24 | [UC-05-1: AQL і промпт переписані під питання правила](changes/2026-08-24-b-uc05-aql-prompt.md) |
| 2026-08-24 | [тюнінг правил радара: UC-07-1 і allowlist UC-05-1](changes/2026-08-24-a-tyuning-uc07-uc05.md) |
| 2026-08-21 | [tier-2 ескалація теж бере всі лінзи](changes/2026-08-21-d-tier2-multi-lens.md) |
| 2026-08-21 | [мульти-лінзовий збір подій на композитах + блок SIP-сканера](changes/2026-08-21-c-multi-lens-kompozyty.md) |
| 2026-08-21 | [дедлайн полінгу AQL, прибирання Ariel-пошуків, конфігуровані вікна](changes/2026-08-21-b-aql-deadline-ariel-cleanup-vikna.md) |
| 2026-08-21 | [аудит потоку офенсів і тріаж 10 нерозібраних](changes/2026-08-21-a-audyt-potoku-ofensiv.md) |
