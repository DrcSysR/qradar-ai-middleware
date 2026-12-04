# 2026-12-04 — netdiag самообслуговування E4a: «Розблокувати домашню IP» (код; розгортання — окремо)

Preview і команди GCP: `gcp/netdiag-bot/docs/plans/2026-12-04-e4a-preview.md`. Сторінка Cloud Run: `gcp/netdiag-bot/whoami/`.

- Кнопка `ss_unblock` (картка користувача; в адмінському DM — «… (як користувач)») лише коли задані
  `netdiag_unblock_base_url` і `netdiag_unblock_subscription`. Посилання `…/u#<token>` (фрагмент, не в журналах).
- `unblock_poller` (старт разом з ai_worker): Pub/Sub REST pull через `netdiag_sa` (scope pubsub), ACK одразу,
  повідомлення старші за TTL токена відкидаються; нових залежностей немає.
- `user_unblock`: токен лише з дією `unblock`; роль; IP публічна, не `corp_external_nets` (інакше `corp`/`not_home`);
  `netdiag_pa.validate`; активний блок адміна в `pa_blocks` → відмова (помилка БД = відмова); затримка `unblock`
  на користувача і на IP; `netdiag_pa.execute` (журнал `pa_actions` + сповіщення адмінам). Результат — у картку чату.
- Токен `unblock` на внутрішній сторінці `/i/` → 403 «Не те посилання»; токен `check` у черзі розблокування → відмова.
- Тести: 11 нових (успіх + затримка на IP для іншого користувача, одноразовість, прив'язка до дії, відмови для
  корп./внутр./VPN/приватних IP, блок адміна, fail-closed, вимкнене самообслуговування, кнопка, фрагмент, Pub/Sub pull).
