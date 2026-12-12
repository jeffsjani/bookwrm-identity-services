# HAPI ID B4B-P1: Sandbox verified-email alias contract

This contract is limited to the `eliteplus-sso-sandbox` OIDC client and the independently verified Base44 sandbox account `6b1c99158bcd9da0d7ef576b` (`jeffjani@gmail.com`). The feature is default-off. This implementation does not configure keys, enable the feature, send an OTP, create an alias, or activate SSO.

## HAPI proof challenge

After the user has explicitly consented to linking the verified Base44 sandbox account and sharing its verified email alias with this one client, the signed-in HAPI browser posts to:

```http
POST /account/sandbox-verified-email/proof-challenges
Cookie: __Host-hapi_sid=<HAPI session>; __Host-hapi_csrf=<session CSRF token>
x-hapi-csrf: <optional session CSRF token header>
Content-Type: application/json

{"consent":true}
```

The request requires a recent HAPI email-authenticated session for `eliteplus-sso-sandbox`; HAPI resolves its tenant and application from the active H1 client registration. The HAPI subject, HAPI session UUID, tenant, application, client, expected Base44 user ID/email, nonce, key ID, and challenge expiry are stored server-side. The session UUID is never accepted from browser input or sent to Base44. The response has this shape:

```json
{
  "v": 1,
  "kid": "<sandbox-key-id>",
  "iss": "<configured-Base44-issuer>",
  "aud": "urn:hapi:identity:verified-email-alias:eliteplus-sso-sandbox",
  "hapi_subject": "<immutable-HAPI-OIDC-sub>",
  "tenant_id": "<server-resolved-tenant-UUID>",
  "application_id": "<server-resolved-application-UUID>",
  "client_id": "eliteplus-sso-sandbox",
  "base44_account_id": "6b1c99158bcd9da0d7ef576b",
  "email": "jeffjani@gmail.com",
  "challenge_id": "<UUID>",
  "nonce": "<32-byte-random-base64url-value>",
  "challenge_expires_at": 1798000300
}
```

The challenge expires after five minutes. Base44 must obtain `base44_account_id` and `email` from its server-authenticated account context; it must not accept either value from the browser. Base44 must also verify that its current authenticated account is exactly the user ID and email returned by HAPI.

## Base44 proof

Base44 creates integer Unix-second values `iat` and `exp` when it signs. `exp` must be later than `iat`, no more than 120 seconds after `iat`, and no later than `challenge_expires_at`. HAPI accepts at most 30 seconds of clock skew, requires an unexpired proof and challenge, and consumes each challenge once.

HAPI opens the Base44 route as a popup with `challenge=<base64url(UTF-8(JSON challenge response))>` in the query string. After its consent and server-side account check, Base44 returns the proof to the opener with this exact message shape and target origin:

```js
window.opener.postMessage({
  type: "HAPI_B4B_VERIFIED_EMAIL_PROOF",
  claims: signedClaims,
  signature: lowercaseHexHmac
}, HAPI_B4B_ALLOWED_ORIGIN);
```

HAPI accepts the message only when `event.origin` exactly equals the configured Base44 origin and `event.source` is the popup window HAPI opened. The HAPI browser then posts the received proof body to:

```http
POST /account/sandbox-verified-email/proof
Cookie: __Host-hapi_sid=<same HAPI session>; __Host-hapi_csrf=<session CSRF token>
x-hapi-csrf: <optional session CSRF token header>
Content-Type: application/json
```

is:

```json
{
  "claims": {
    "v": 1,
    "kid": "<kid returned by HAPI>",
    "iss": "<configured-Base44-issuer>",
    "aud": "urn:hapi:identity:verified-email-alias:eliteplus-sso-sandbox",
    "hapi_subject": "<hapi_subject returned by HAPI>",
    "tenant_id": "<tenant_id returned by HAPI>",
    "application_id": "<application_id returned by HAPI>",
    "client_id": "eliteplus-sso-sandbox",
    "base44_account_id": "6b1c99158bcd9da0d7ef576b",
    "email": "jeffjani@gmail.com",
    "challenge_id": "<challenge_id returned by HAPI>",
    "nonce": "<nonce returned by HAPI>",
    "iat": 1798000000,
    "exp": 1798000060
  },
  "signature": "<64 lowercase hexadecimal characters>"
}
```

`signature` is HMAC-SHA256 over the following UTF-8 bytes, with newline characters (`0x0a`) between lines and no trailing newline:

```text
HAPI-B4B-SANDBOX-VERIFIED-EMAIL-V1
{kid}
{iss}
{aud}
{hapi_subject}
{tenant_id}
{application_id}
{client_id}
{base44_account_id}
{email}
{challenge_id}
{nonce}
{iat}
{exp}
```

The shared key is a fresh 32-byte cryptographically random value, represented as canonical unpadded base64url. Both systems decode it to the same 32 raw key bytes before HMAC. The `kid` and key are B4B-specific and must not match either B3 bridge key or key ID. The expected issuer and key are configured independently on HAPI and Base44; the key is not part of this PR.

Success response: `{"bound":true}`. Any signature, issuer, audience, key ID, account, subject, tenant, application, client, nonce, time, or replay mismatch fails closed. Proof consumption and binding persistence are one PostgreSQL transaction.

## HAPI mailbox verification

After the Base44 account is bound, the same authenticated HAPI session starts mailbox verification:

```http
POST /account/sandbox-verified-email/email
Cookie: __Host-hapi_sid=<HAPI session>; __Host-hapi_csrf=<session CSRF token>
x-hapi-csrf: <optional session CSRF token header>
Content-Type: application/json

{}
```

HAPI sends its normal OTP to the fixed, configured `jeffjani@gmail.com` address using the isolated `SANDBOX_ALIAS` H2 purpose. HAPI binds the pending challenge to the same server-side HAPI subject, application, client, and session UUID that completed the ownership proof. The response is `{ "challengeId": "<UUID>", "expiresIn": 600, "resendAfter": 60 }`. Submit the received code to `POST /account/sandbox-verified-email/email/verify` with `{"challengeId":"<UUID>","code":"<OTP>"}` using the same HAPI session and CSRF cookie. HAPI consumes the `SANDBOX_ALIAS` evidence once and stores its verification ID with the alias; a different session, replayed code, or `EMAIL_CHANGE` evidence is rejected. The HAPI primary email is never changed.

`POST /account/sandbox-verified-email/revoke` with the same HAPI session and CSRF cookie (or header) revokes the sandbox binding and clears the alias. OIDC claim resolution checks the active binding on every issuance and UserInfo request. When the B4B flag is on, a recent HAPI email login for this exact client establishes the required session and CSRF cookies even if general persistent sessions remain off; other clients are unchanged.

## OIDC claims

Only `eliteplus-sso-sandbox`, with the feature enabled and the `email` scope requested, receives the verified alternate email in the standard OIDC claims. Base44 must consume standard `email` and `email_verified`; it must not rely on custom claims. HAPI may include the following additive diagnostics:

```json
{
  "email_alias": "jeffjani@gmail.com",
  "email_alias_verified": true
}
```

The ID Token and UserInfo both use the same client-aware resolver. For the authorized sandbox client, standard `email` is `jeffjani@gmail.com` and `email_verified` is `true` only while the account binding and H2 mailbox evidence remain active and matched. The canonical HAPI registry email is never changed; `sub` remains the immutable HAPI OIDC subject. Every other client retains its existing primary-email claims. UserInfo resolves the alias live, so revocation removes it from subsequent responses.

## Runtime activation prerequisites

The HAPI browser entry is `https://id.hapiinc.com/account/sandbox-verified-email`. The user first signs into HAPI through the normal `eliteplus-sso-sandbox` OIDC login using `jeff@hapiinc.com`; while the B4B flag is enabled, that exact-client callback establishes the first-party HAPI session and CSRF cookies without enabling global persistent sessions. The user then opens the HAPI entry from the authenticated Base44 app in the same browser. Because the Base44 app is not published, the HAPI repository cannot add or verify that Base44 navigation link; Base44 must expose a “Connect HAPI ID verified email” link to this exact HAPI URL.

The HAPI page asks for explicit owner consent, obtains the challenge with a same-origin request, and opens `${HAPI_B4B_BASE44_ORIGIN}/sandbox-verified-email?challenge=<base64url-JSON>`. The Base44 popup must authenticate its own server-derived account as `jeffjani@gmail.com` and obtain consent. For automatic handoff, HAPI accepts `postMessage` only from that exact Base44 origin and the exact popup window. The message is `{ "type": "HAPI_B4B_VERIFIED_EMAIL_PROOF", "claims": <signed claims>, "signature": <lowercase hex HMAC> }`; Base44 calls `window.opener.postMessage(message, HAPI_B4B_ALLOWED_ORIGIN)` when the opener is available. Automatic handoff requires the popup response to preserve opener access with a compatible Cross-Origin-Opener-Policy (`same-origin-allow-popups` or no restrictive COOP).

If automatic handoff does not complete, click **Copy proof JSON** in Base44. In the same authenticated HAPI page, expand **Paste signed Base44 proof**, paste that exact envelope, and click **Verify copied proof** immediately (the signed proof usually lasts about a minute). Do not share the proof. HAPI clears the paste field and forwards only `claims` and `signature` to the same authenticated `/proof` API. If it has expired, close the Base44 window and choose **Continue to Base44 verification** again to obtain a fresh challenge. No lifetime or replay rules change.

After `/proof` accepts either handoff, HAPI guides the user through `/email` and `/email/verify` in the same session, and exposes revocation from the same page. A new Base44 authorization/token flow is required after completion for a new ID Token; UserInfo resolves the alias live.

The flag is `HAPI_B4B_SANDBOX_VERIFIED_EMAIL_ENABLED` and defaults to off. Enabling it requires HAPI email authentication/H2, the existing sandbox lease and H1 registration, an active HAPI mailbox delivery provider, the fresh B4B key ID and secret, `HAPI_B4B_BASE44_ISSUER`, `HAPI_B4B_BASE44_USER_ID`, `HAPI_B4B_BASE44_EMAIL`, and the HTTPS origin-only `HAPI_B4B_BASE44_ORIGIN`. The existing production H2 pilot allowlist must also permit the exact sandbox application and `jeffjani@gmail.com`. None of these runtime settings are set by this implementation.

Base44's expected names map as follows: `HAPI_B4B_HMAC_KEY` ↔ HAPI `HAPI_B4B_SANDBOX_PROOF_SECRET` (same raw 32-byte key encoded as canonical unpadded base64url); `HAPI_B4B_KID` ↔ HAPI `HAPI_B4B_SANDBOX_PROOF_KEY_ID`; `HAPI_B4B_ISSUER` ↔ HAPI `HAPI_B4B_BASE44_ISSUER`; and Base44 `HAPI_B4B_ALLOWED_ORIGIN` must equal the HAPI browser origin (`https://id.hapiinc.com` in production). HAPI `HAPI_B4B_BASE44_ORIGIN` is a separate non-secret Base44 application origin used to open the consent route and validate `event.origin`. Proof audience is the fixed `urn:hapi:identity:verified-email-alias:eliteplus-sso-sandbox`. HAPI uses the Base44 configured issuer as exact `iss`; signatures are lowercase hex HMAC-SHA256 over the canonical UTF-8 field sequence above.