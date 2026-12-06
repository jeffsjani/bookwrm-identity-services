# HAPI ID Package 3B — Connected Applications

## Result

The connected-applications page and member-scoped read-only API are implemented behind
`HAPI_CONNECTED_APPLICATIONS_ENABLED=false` by default. They also require the existing
`HAPI_MEMBER_PORTAL_ENABLED` and `HAPI_PERSISTENT_SESSIONS_ENABLED` gates.

Authoritative enumeration is **PARTIAL**. The service can enumerate completed, currently
recorded application-account links, but the application registry cannot establish a member's
relationship to registered-only applications, pending Elite+ proofs are not member-enumerable,
and revoked application links are not retained. It does not claim those states are absent.

## Existing relationship sources

| Source | Meaning | What it cannot prove |
| --- | --- | --- |
| `applications` / `oidc_clients` | Registered products and relying-party clients; application and tenant status describe product availability. | A member connection. |
| `identity_subjects.application_id` | Creation provenance for an identity subject. | Current application membership or authentication authority. |
| `application_account_links` | Canonical member-to-application account binding, keyed by immutable HAPI subject and application. Active rows are written through trusted continuity/ownership-proof flows or explicit legacy migration; suspended rows are retained. | Pending or revoked relationship history. |
| `application_account_link_audit` | Audit of link creation/reconciliation attempts. | A complete current-state history or member-readable revoked state. |
| `identity_account_links` | Legacy Bookwrm mapping mirrored into the canonical link table. | Elite+ membership or entitlement. |
| Application ownership-proof transactions | Short-lived Redis records bound to HAPI subject, session and application during a link ceremony. | A complete member relationship inventory; the records expire or are consumed and are not a pending-proof listing API. |

No Elite+ `pending_proof` table, migration, or repository exists in this service. The Elite+
database was not queried, and no production data was inspected or changed.

## Member contract

`GET /account/connected-apps/data` requires a live HAPI session cookie. The member subject is
taken exclusively from that session; caller-supplied subject identifiers are ignored. The query
matches `application_account_links.identity_subject_id` and excludes inactive HAPI subjects.
The query uses the existing `(identity_subject_id, application_id)` unique index, and reads at
most 101 rows to return up to 100 connections with an explicit `hasMore` indicator.
No email matching, external account identifier, credential, token, OIDC client configuration,
or internal proof material is returned.

Successful response:

```json
{
  "applications": [
    {
      "name": "Example application",
      "status": "verified",
      "connectedAt": "2026-12-01T10:00:00.000Z"
    }
  ],
  "hasMore": false,
  "completeness": {
    "enumeratedStatuses": ["verified", "suspended"],
    "registeredApplications": "not_member_connections",
    "pendingProofs": "not_enumerated",
    "revokedConnections": "not_retained"
  }
}
```

`verified` means the member's stored link and its application and tenant are all active.
`suspended` means the link, application, or tenant is suspended. Neither state represents an
application session or Commerce entitlement. Registered applications without a member link are
not listed. Pending proofs and revoked links cannot be enumerated from current sources and are
explicitly marked as unavailable in the response contract and UI.

The only available member action is viewing the link list; there is no supported disconnect or
revoke operation for application-account links. The UI offers no unsupported mutation actions.
The page route is `GET /account/connected-apps`, linked from the existing `/account` portal when
the feature is enabled. Both routes return no-store responses and require a current active HAPI
subject.

## Activation and verification

`HAPI_CONNECTED_APPLICATIONS_ENABLED` is default-off. No client is activated and no production
configuration is changed by this package.

Synthetic test coverage verifies subject isolation, ignored subject query parameters, active and
suspended status mapping, authentication, default-off behavior, absence of external account
identifiers, and safe HTML escaping. The PostgreSQL integration suite uses a disposable database
configured through `HAPI_CONNECTED_APPLICATIONS_TEST_DATABASE_URL`; it verifies the real schema,
cross-member exclusion, suspension sources, non-enumerable revoked rows, the subject index, and
the 100-record result cap. Browser coverage checks responsive layouts and WCAG 2.2 AA automated
accessibility for mobile and desktop. Browser screenshots are synthetic previews and must not be
interpreted as production member data.

## Synthetic screenshots

- [Desktop connected applications](./Connected-Applications-Desktop.png)
- [Mobile connected applications — 390px](./Connected-Applications-Mobile-390.png)
- [Narrow mobile connected applications — 320px](./Connected-Applications-Mobile-320.png)
- [Verified connection](./Connected-Applications-Verified.png)
- [Suspended connection](./Connected-Applications-Suspended.png)
- [No completed connections recorded](./Connected-Applications-Empty.png)

## Package 4 readiness

- **4A — Verified HAPI ID ↔ Elite+ account binding:** next. Define the authoritative Elite+
  account identifier and verify a signed/otherwise trusted ownership proof, with member consent,
  session binding, one-time proof use, conflict handling and audit. Never bind by email.
- **4B — Secure member-scoped Elite+ data API:** depends on 4A. Specify the minimum data fields,
  session-derived ownership checks, authorization, privacy, audit and rate limits before exposure.
- **4C — iOS/Android Companion access:** depends on 4B. Define native authorization-code/PKCE,
  token storage, session/device lifecycle, minimal scopes and revocation behavior.

**Next approval requested:** approve Package 4A's Elite+ binding contract and synthetic
implementation in an isolated test environment. Keep all production data, feature gates and
clients untouched.
