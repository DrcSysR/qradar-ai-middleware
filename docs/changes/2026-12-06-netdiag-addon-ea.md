# 2026-12-06 — netdiag → Workspace add-on (stage EA)

**Status:** branch `netdiag-addon`, not merged. Plan: `~/gitlab/gcp/netdiag-bot/docs/plans/2026-12-03-self-service.md` §7.

## Done
- **In-place conversion in `me-network-diagnistics` (№ 862146426046)** — decision 06.12. The separate project
  `me-netdiag-addon` (№ 1056897485270), created first, was deleted 06.12 (SA key 079f217e… deleted first, key file on
  mdlwr01 shredded; project in DELETE_REQUESTED, 30-day undelete window). Reasons: the same app, users and DMs
  (no reinstall), Google's conversion has a test phase (Visibility + separate endpoint) and add-on tokens are signed
  by the project's own SA, which closes audit item 1 ([audit](2026-12-06-netdiag-security-audit.md)).
  Conversion is irreversible.
- Async replies: same SA key `netdiag_sa_key_file` for both flavours (`netdiag_addon_sa_key_file` = optional override).
- Bot: `POST /addon` (trusted proxy → Google OIDC: aud = `netdiag_addon_audience`, email = `netdiag_addon_sa_email`,
  rejected tokens log the signer email) → `netdiag_addon.to_classic` → the same `handle_event` as `/chat` (roles, DM-only,
  rate limits unchanged) → `from_classic` (create/update message, pushCard, validation error keeps the dialog open).
- Two apps at once: contextvar `APP` + stored app in `ss_tokens`, `dm_spaces`, `ai_jobs` (ALTER TABLE migrations);
  `chat_post`/`chat_patch` pick the app's SA key and, for the add-on, rewrite buttons to the endpoint URL + `_fn`.
- Config (all default off/empty): `netdiag_addon_enabled`, `netdiag_addon_audience`, `netdiag_addon_sa_email`,
  `netdiag_addon_sa_key_file` (empty = `netdiag_sa_key_file`).
- nginx2 (repo): `netdiag-api.modern-expo.ua` server — only `POST /addon`, wildcard `*.modern-expo.ua` cert, rest 404.
- Tests: `tests/test_netdiag_addon.py` (fixtures from live add-on events, chat-alert-bot 2026-11-25).

## Next
1. nginx2 apply (`netdiag-api.modern-expo.ua`, only `POST /addon`) → merge (flag off).
2. config.json: `netdiag_addon_audience=https://netdiag-api.modern-expo.ua/addon`, `netdiag_addon_sa_email`
   (from the Chat API "Convert to add-on" section or the first rejected-token log line), `netdiag_addon_enabled=true`.
3. Console `me-network-diagnistics` → Chat API → Configuration: Convert to Google Workspace add-on → turn on add-on
   settings for testing, Visibility = owner only, HTTP endpoint = the URL above → Save → test in the DM.
4. Final "Convert" (irreversible) → Card Interaction URL = `https://netdiag.modern-expo.ua/chat` for old cards →
   later retire `/chat` (audit item 1) → audit fixes 2–10.
