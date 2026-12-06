# 2026-12-06 — netdiag → Workspace add-on (stage EA)

**Status:** branch `netdiag-addon`, not merged. Plan: `~/gitlab/gcp/netdiag-bot/docs/plans/2026-12-03-self-service.md` §7.

## Done
- GCP project `me-netdiag-addon` (№ 1056897485270, org 119745510053): Chat API, gsuiteaddons, Marketplace SDK enabled;
  SA `netdiag-bot@me-netdiag-addon` (no project roles; used only with scope chat.bot for async replies), key on mdlwr01
  `/opt/qradar-middleware/netdiag_addon_sa.json` (640 root:qmiddleware), key id 079f217e…, not kept anywhere else.
- Bot: `POST /addon` (trusted proxy → Google OIDC: aud = `netdiag_addon_audience`, email = `netdiag_addon_sa_email`,
  rejected tokens log the signer email) → `netdiag_addon.to_classic` → the same `handle_event` as `/chat` (roles, DM-only,
  rate limits unchanged) → `from_classic` (create/update message, pushCard, validation error keeps the dialog open).
- Two apps at once: contextvar `APP` + stored app in `ss_tokens`, `dm_spaces`, `ai_jobs` (ALTER TABLE migrations);
  `chat_post`/`chat_patch` pick the app's SA key and, for the add-on, rewrite buttons to the endpoint URL + `_fn`.
- Config (all default off/empty): `netdiag_addon_enabled`, `netdiag_addon_audience`, `netdiag_addon_sa_email`,
  `netdiag_addon_sa_key_file`.
- nginx2 (repo): `netdiag-api.modern-expo.ua` server — only `POST /addon`, wildcard `*.modern-expo.ua` cert, rest 404.
- Tests: `tests/test_netdiag_addon.py` (fixtures from live add-on events, chat-alert-bot 2026-11-25).

## Next
nginx2 apply → merge (flag off) → console: Chat API configuration as add-on (endpoint `https://netdiag-api.modern-expo.ua/addon`,
visibility = owner only), OAuth consent Internal → config keys + flag → first event confirms the signer email and user email →
admins move → Marketplace SDK listing (Private) → install for pilot → retire classic (disable only Chat API in
`me-network-diagnistics`; Cloud Run, Pub/Sub and `netdiag-bot@me-network-diagnistics` stay).
