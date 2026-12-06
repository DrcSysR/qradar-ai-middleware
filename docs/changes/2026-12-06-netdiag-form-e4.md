# 2026-12-06 — netdiag: Google Form (wimip) → bot; «Інтернет на годину» (E4 core)

**Status:** branch `netdiag-form-e4`, not merged. Plan: `~/gitlab/gcp/netdiag-bot/docs/plans/2026-12-03-self-service.md`.

## Decisions (user, 2026-12-06)
- The Google Form stays; its submit script talks to the bot instead of the wimip Web App (which is retired).
- The IP is taken from the form as typed (as in wimip). The form collects verified emails, domain only.
- The form ↔ endpoint path must be safe from the outside: no new inbound path to our network, no shared secret.
- `wimip.modern-expo.com` stays: public DNS → Cloud Run (`netdiag-wimip`), which redirects to the form
  pre-filled with the client IP; a blocked IP cannot reach nginx2, it can reach Google.

## Path
Form submit (installable trigger) → `POST https://netdiag-whoami-…run.app/form` with
`Authorization: Bearer ScriptApp.getIdentityToken()` → Cloud Run checks it with Google tokeninfo
(signature/expiry/issuer) + `aud == FORM_AUD` + `email ∈ FORM_CALLERS` → Pub/Sub `netdiag-unblock`
`{form:{email,action,ip}}` → bot poller (outbound pull) → `form_message`.

## Bot
- `unblock_core` / `inet_core`: shared checks for the chat links and the form (classify, corp, admin block,
  validate, cooldown per user and per IP, `netdiag_pa.execute`).
- Form: `netdiag_form_enabled` (default false: logged as `form_off`, nothing done); DB switch
  `selfservice_enabled` also stops it; **never admin** (cooldowns always apply even for admin emails);
  email must be `@netdiag_allowed_domain`; `ss_log.detail = "form"`; PA notification says
  «через: форма (IP введено вручну)».
- `inet`: only `INTERNAL` (not VPN, denied, external), 1 h, cooldown `inet` (1 h) per user and per IP.
- Chat: «Інтернет на годину» → `/i/<token>` (action `inet`), the IP is the one that opens the link (R4).

## Not yet (rest of E4)
«Завершити зараз», reminder 5 min before the end, syslog to QRadar, 90-day log + Sheet export.

## Result to the form user in the bot DM (2026-12-06, branch `netdiag-form-dm`)
- If the respondent has a DM with the bot, the bot posts the result there: «IP … розблоковано» / «Доступ надано … на 1 годину
  (до HH:MM)», «Дію записано; наступний такий запит — через X», or a short refusal / «можна повторити о HH:MM».
  No hosts, services, tags or internal reasons (validation errors → generic text). Without a DM — nothing (as before).
- Chat API with app auth cannot find a DM by email (`findDirectMessage` with `users/<email>` → 403 "email aliases"),
  so the bot remembers `email → DM space` from the user's own Chat events (`dm_spaces` in netdiag.db; only users with a role;
  REMOVED_FROM_SPACE deletes it). A user who has not written to the bot since the deploy gets no DM until they do.
