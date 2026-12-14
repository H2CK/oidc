# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Fixed

- Honor locally verified Nextcloud email addresses when determining the `email_verified` claim ([#791](https://github.com/H2CK/oidc/pull/791)).
- Normalize client boolean column nullability and the `dcr` default, match operation-lock ID metadata to SQLite's implicit integer-primary-key behavior, make the access-token index optional across supported databases using a 191-character prefix on MySQL/MariaDB, and add missing indices in the listener ([#793](https://github.com/H2CK/oidc/pull/793)).

### Changed

- Update Vue to 3.5.47 and `@nextcloud/vue` to 9.15.0 ([#786](https://github.com/H2CK/oidc/pull/786), [#788](https://github.com/H2CK/oidc/pull/788)).
- Update `@babel/core` and `@babel/preset-env` to 8.1.5 ([#787](https://github.com/H2CK/oidc/pull/787), [#785](https://github.com/H2CK/oidc/pull/785)).
- Updated translations.

## [2.6.5] - 2026-12-09

### Fixed

- Correct spelling mistakes in user-facing strings ([#776](https://github.com/H2CK/oidc/pull/776)).

### Changed

- Store scope lists as `TEXT` instead of `VARCHAR(512)` and raise the scope length limit from 512 to 4096 characters. The database migration updates allowed client scopes, access and refresh token scopes, consent scopes, device-code scopes, and group scopes. Over-long values are rejected with a length error instead of being truncated or reported as invalid characters; `occ oidc:create` validates `--allowed_scopes` and `--tex_allowed_scopes`, and settings and dynamic registration APIs apply the same limit ([#782](https://github.com/H2CK/oidc/issues/782), [#783](https://github.com/H2CK/oidc/pull/783)).
- Update `http-proxy-middleware` to 4.2.2 ([#777](https://github.com/H2CK/oidc/pull/777)).
- Update `@babel/core` to 8.1.4 ([#778](https://github.com/H2CK/oidc/pull/778)).
- Update `@babel/preset-env` to 8.1.4 ([#779](https://github.com/H2CK/oidc/pull/779)).
- Update ESLint to 10.16.0 ([#780](https://github.com/H2CK/oidc/pull/780)).
- Update transitive dependencies `cross-spawn` to 7.1.2, `dompurify` to 3.5.1, and `terser` to 5.51.4 ([#781](https://github.com/H2CK/oidc/pull/781)).
- Updated translations.

## [2.6.4] - 2026-11-30

### Fixed

- Select the current dynamic registration token deterministically when creation timestamps match, reject superseded tokens without an expiry, and remove stale and orphaned registration-token rows during cleanup and client deletion ([#773](https://github.com/H2CK/oidc/pull/773)).
- Improve JWT access-token signing and audience validation for token generation and validation events ([#774](https://github.com/H2CK/oidc/pull/774), [#775](https://github.com/H2CK/oidc/pull/775)).

### Changed

- Refine user information restriction handling and related tests ([#772](https://github.com/H2CK/oidc/pull/772)).
- Updated dependencies ([#764](https://github.com/H2CK/oidc/pull/764), [#765](https://github.com/H2CK/oidc/pull/765), [#766](https://github.com/H2CK/oidc/pull/766), [#768](https://github.com/H2CK/oidc/pull/768), [#770](https://github.com/H2CK/oidc/pull/770), [#771](https://github.com/H2CK/oidc/pull/771)).
- Updated translations.

## [2.6.3] - 2026-11-16

### Fixed

- Add critical extensions to generated CA certificates so self-signed certificate chains validate correctly during test execution in workflows.

### Changed

- Updated dependencies ([#759](https://github.com/H2CK/oidc/pull/759), [#760](https://github.com/H2CK/oidc/pull/760), [#761](https://github.com/H2CK/oidc/pull/761), [#762](https://github.com/H2CK/oidc/pull/762), [#763](https://github.com/H2CK/oidc/pull/763)).
- Updated translations.

## [2.6.2] - 2026-11-03

### Changed

- Updated dependencies ([#755](https://github.com/H2CK/oidc/pull/755), [#756](https://github.com/H2CK/oidc/pull/756), [#757](https://github.com/H2CK/oidc/pull/757), [#758](https://github.com/H2CK/oidc/pull/758)).
- Updated translations.

## [2.6.1] - 2026-10-26

### Added

- Allow registering clients without redirect URIs when they do not use redirect-based flows ([#753](https://github.com/H2CK/oidc/pull/753)).

### Changed

- Updated ESLint from 10.12.0 to 10.13.0 ([#754](https://github.com/H2CK/oidc/pull/754)).
- Updated translations.

## [2.6.0] - 2026-10-20

### Fixed

- Require explicit consent for dynamically registered clients even when general user consent is disabled; keep consent revocation and permission updates available to users ([#750](https://github.com/H2CK/oidc/pull/750)).
- Enforce group scope ceilings for `profile`, `email`, and `roles`; only `openid` is implicitly allowed for users in limited groups ([#750](https://github.com/H2CK/oidc/pull/750)).

### Added

- Add an administrator setting for WebFinger local `acct:` disclosure, disabled by default while preserving issuer discovery ([#750](https://github.com/H2CK/oidc/pull/750)).
- Extend `TokenGenerationRequestEvent` with expected-audience validation and effective client, scope, audience, and resource metadata. Legacy calls without an explicit expected audience remain compatible but emit a deprecation notice ([#750](https://github.com/H2CK/oidc/pull/750)).

### Changed

- Updated Vue and Vue compiler dependencies ([#748](https://github.com/H2CK/oidc/pull/748), [#749](https://github.com/H2CK/oidc/pull/749)).
- Updated translations.

## [2.5.2] - 2026-10-06

### Fixed

- Do not force reauthentication when `max_age` is omitted and the active session has no known authentication time ([#743](https://github.com/H2CK/oidc/issues/743)).

## [2.5.1] - 2026-10-05

### Fixed

- Record active login time separately from token issuance; enforce max_age and require real login evidence for resumed authorization.
- Preserve refresh scope across narrowed access-token requests and always replace consumed rotating credentials.
- Expire authorization codes after 600 seconds independently of access-token configuration, and prevent foreign-client code replays from revoking token families.
- Accept matching form client_id alongside Basic authentication while rejecting conflicting credentials.
- Normalize JWT access-token typ to at+jwt; gate ID tokens and UserInfo on openid.
- Support IPv4/IPv6 native loopback ports; persist and enforce dynamic grant_types and response_types.
- Return a code-free verification_uri by default, preserve device consent permissions, and enforce device group restrictions before approval.
- Restrict WebFinger to known local resources and preserve the requested subject; stop publishing clients' scope inventories.
- Preserve front-channel logout metadata in admin initial state; display browser logout errors as HTML.
- Display consent redirect origin and approval expiration, add working scope editing and localized revocation confirmation, and use the supported CSRF token API.
- Support full verification-link pasting and explain device errors; preserve UTF-8 names and nonces.
- Add ESLint 10 flat configuration, pin ESLint/config versions, remove the obsolete ESLint plugin dependency, update the agent guide, and normalize text line endings.
- Reject revoked JWT access tokens in the ID-token validation fallback; validate ID token identity, issuer, audience, required claims and registered algorithm. Require local issuance proof for HS256 ID tokens.
- Authorize and consent to explicit identity claims through their scopes; enforce requested subject and essential authentication context.
- Bind consent forms to separate, expiring, single-use requests and invalidate approved device codes on consent revocation or scope removal.
- Enforce administrator-approved resource audiences and application/flow-specific DCR redirect policies.
- Keep consumed refresh-token generations for the lifetime of their family and clean expired grants without refresh capability even with refresh_expire_time=never.
- Bound authorization handoff storage and atomically enforce the 100-client DCR quota using portable counts.
- Convert first-day-of-week strings to integers, omit the inaccurate updated_at claim and remove custom-claim values from debug logs.

### Added

- Nullable auth_time fields, per-refresh scope and registered grant/response metadata.
- Backend standards/security regression tests and additional dependency-free frontend tests.

### Changed

- Security and standards hardening for OIDC/OAuth authorization, refresh, and device flows ([#741](https://github.com/H2CK/oidc/pull/741)).
- Updated dependencies ([#742](https://github.com/H2CK/oidc/pull/742)).

### Upgrade notes

- Consent pages opened before the upgrade must be restarted; old single-use consent IDs are no longer accepted.
- Administrators must explicitly approve `resource` audiences before they are accepted, even for existing client registrations.
- Existing device consent approvals and refresh/grant state created under the old behavior should be re-tested after upgrade, because consent revocation, scope changes and replay protection are now re-checked at redemption time.
- Device authorization now returns the short `verification_uri` without a `user_code` by default, in line with RFC 8628. If an existing client still relies on the old behavior, re-enable it explicitly with `device_code_in_verification_uri=true`; otherwise use `verification_uri_complete` for QR or direct-approval links.
- HS256 ID tokens issued before this fix do not have valid issuance proof and will no longer pass the validation fallback; reissue them from a trusted provider or client application.

## [2.5.0] - 2026-10-05

### Fixed

- Added standards-compliant POST authorization handling, ignored unknown OAuth parameters, and rejected repeated singleton parameters ([#737](https://github.com/H2CK/oidc/pull/737)).
- Bound authorization codes to the concrete redirect URI and separated authorization-code credentials from rotating refresh tokens ([#737](https://github.com/H2CK/oidc/pull/737)).
- Hardened response-type, PKCE, scope, consent, UserInfo, introspection, browser form-post, and client-authentication handling ([#737](https://github.com/H2CK/oidc/pull/737)).
- Rejected every wildcard form for dynamically registered redirect URIs while retaining wildcard support for static clients ([#737](https://github.com/H2CK/oidc/pull/737)).
- Store and rotate refresh tokens issued by TokenGenerationRequestEvent, retaining the trusted event grant's refresh lifecycle ([#737](https://github.com/H2CK/oidc/pull/737)).
- Preserve case-sensitive scopes during authorization and refresh ([#737](https://github.com/H2CK/oidc/pull/737)).
- Complete the authorization POST handoff with single-use transactions and duplicate-parameter validation across query and body ([#737](https://github.com/H2CK/oidc/pull/737)).
- Migrate static redirect URI spelling variants to explicit registrations and report unsafe legacy entries for manual correction ([#737](https://github.com/H2CK/oidc/pull/737)).
- Limit consumed refresh-token retention to seven days and remove expired token families and orphan refresh rows without relying on foreign-key cascades ([#737](https://github.com/H2CK/oidc/pull/737)).
- Record reviewed scopes separately from granted scopes, avoid repeated partial-consent prompts, and return denial errors using the requested authorization response mode ([#737](https://github.com/H2CK/oidc/pull/737)).
- Support prompt=consent and account selection via Nextcloud reauthentication; return consent_required/interaction_required for silent requests that need interaction ([#737](https://github.com/H2CK/oidc/pull/737)).
- Correct authorization error codes, omitted PKCE method handling and state presence; include RFC 9207 issuer identification in authorization responses ([#737](https://github.com/H2CK/oidc/pull/737)).
- Signal authentication and token failures to Nextcloud brute-force protection at token, UserInfo, introspection and revocation endpoints ([#737](https://github.com/H2CK/oidc/pull/737)).
- Generate JWTs before consuming grants and persist rotation atomically, so failed issuance can be retried ([#737](https://github.com/H2CK/oidc/pull/737)).
- Do not count normal UserInfo token failures or inactive introspection results as brute-force attempts. Introspection throttles only failed client authentication ([#737](https://github.com/H2CK/oidc/pull/737)).
- Honour administrator-disabled consent even when a relying party requests prompt=consent ([#737](https://github.com/H2CK/oidc/pull/737)).
- Apply explicit authenticated-user rate limits to device-code verification, approval and denial, and record invalid code attempts in brute-force protection ([#737](https://github.com/H2CK/oidc/pull/737)).
- Restore consent buttons on pageshow, display revocation feedback through NcNoteCard, and prevent stale loads from restoring removed consent rows ([#737](https://github.com/H2CK/oidc/pull/737)).
- Reject revocation of a token owned by another client with invalid_grant, while keeping unknown-token revocation idempotent ([#737](https://github.com/H2CK/oidc/pull/737)).
- Reject duplicate refresh requests without revoking the token family for a bounded five-second window; never redeem a consumed refresh token twice. A zero-second configuration restores strict replay revocation ([#737](https://github.com/H2CK/oidc/pull/737)).
- Reject disabled or deleted users in authorization, token issuance, UserInfo, introspection and event validation/generation. Remove their grants, codes, consents and approved device requests on UserDeletedEvent ([#737](https://github.com/H2CK/oidc/pull/737)).
- Generate independent random jti values for each ID/access JWT. Introspection reports bearer issuance time, issuer and the persisted JWT identifier (or an opaque-token fingerprint) ([#737](https://github.com/H2CK/oidc/pull/737)).
- Remove the shadowed /genKeys route; retain /api/v2/genKeys ([#735](https://github.com/H2CK/oidc/pull/735)).

### Added

- RFC 7009 access/refresh token revocation endpoint, discovery metadata and CORS handling ([#737](https://github.com/H2CK/oidc/pull/737)).
- Regression tests for authorization parsing, consent, event refresh redemption, refresh retention, migration, revocation and failed issuance ([#737](https://github.com/H2CK/oidc/pull/737)).

### Changed

- Refactored redirect flow ([#735](https://github.com/H2CK/oidc/pull/735)).
- Updated dependencies ([#736](https://github.com/H2CK/oidc/pull/736), [#738](https://github.com/H2CK/oidc/pull/738), [#739](https://github.com/H2CK/oidc/pull/739), [#740](https://github.com/H2CK/oidc/pull/740)).
- Updated translations

### Upgrade notes

- Event refresh tokens issued before event_generated was recorded cannot be identified reliably after upgrading. Without a corresponding consent they still fail with invalid_grant / "Consent has been revoked". Issue a new trusted event grant; do not infer the flag from missing consent.

## [2.4.1] - 2026-09-30

### Added

- Added a shared group membership check service ([#732](https://github.com/H2CK/oidc/pull/732))

### Changed

- Extended OAuth 2.0 conformance and updated the implementation and tests ([#730](https://github.com/H2CK/oidc/pull/730))
- Standardized error response creation ([#731](https://github.com/H2CK/oidc/pull/731))
- Updated dependencies ([#726](https://github.com/H2CK/oidc/pull/726), [#727](https://github.com/H2CK/oidc/pull/727), [#728](https://github.com/H2CK/oidc/pull/728), [#733](https://github.com/H2CK/oidc/pull/733), [#734](https://github.com/H2CK/oidc/pull/734))
- Updated translations

## [2.4.0] - 2026-09-25

### Added

- Group scope limits: cap the scopes members of a group may be issued, for every client including dynamically registered ones (admin settings and `occ oidc:group-scopes:*`) ([#723](https://github.com/H2CK/oidc/pull/723))

### Changed

- Tokens requested via `TokenGenerationRequestEvent` now honour the client's allowed scopes and group restriction, like the authorization endpoint
- Updated dependencies ([#719](https://github.com/H2CK/oidc/pull/719), [#720](https://github.com/H2CK/oidc/pull/720), [#722](https://github.com/H2CK/oidc/pull/722))

## [2.3.1] - 2026-09-18

### Added

- Added `device_code_in_verification_uri` to include the user code in `verification_uri` for device clients that build their QR code from it. Enabled by default. ([#716](https://github.com/H2CK/oidc/pull/716))

### Fixed

- Fixed device authorization grant recovery and QR handling ([#716](https://github.com/H2CK/oidc/pull/716))
- Fixed access-token cleanup when refresh-token expiration is set to `never` ([#715](https://github.com/H2CK/oidc/pull/715))
- Use the configured default for `token_type` when the parameter is omitted during DCR ([#718](https://github.com/H2CK/oidc/pull/718))
- Fixed the device authorization poll throttle moving its own window out of reach.
- Stopped applying the poll throttle to a device code the user has already approved.
- A device code is no longer left unusable when the tokens it was consumed for could not be issued.

## [2.3.0] - 2026-09-15

### Added

- Added support for OAuth 2.0 Device Authorization Grant (RFC 8628) ([#707](https://github.com/H2CK/oidc/pull/707))
- Update dependencies ([#713](https://github.com/H2CK/oidc/pull/713))

### Changed

- Updated translations

## [2.2.2] - 2026-09-09

### Fixed

- Fixed MySQL/MariaDB incompatibility when storing boolean client fields ([#709](https://github.com/H2CK/oidc/pull/709))

### Changed

- Updated dependencies ([#712](https://github.com/H2CK/oidc/pull/712))

## [2.2.1] - 2026-09-08

### Fixed

- Fixed a regression where access tokens could be deleted during token validation ([#711](https://github.com/H2CK/oidc/pull/711))
- Updated translations

## [2.2.0] - 2026-09-03

### Added

- Added support for OpenID Connect Back-Channel Logout 1.0 ([#697](https://github.com/H2CK/oidc/pull/697))
- Added support for OpenID Connect Front-Channel Logout 1.0 and Session Management 1.0 ([#701](https://github.com/H2CK/oidc/pull/701))

### Changed

- Updated dependencies ([#699](https://github.com/H2CK/oidc/pull/699), [#702](https://github.com/H2CK/oidc/pull/702), [#703](https://github.com/H2CK/oidc/pull/703), [#705](https://github.com/H2CK/oidc/pull/705), [#706](https://github.com/H2CK/oidc/pull/706))
- Updated documentation
- Updated translations

## [2.1.3] - 2026-09-02

### Changed

- Updated release metadata

## [2.1.2] - 2026-09-02

### Fixed

- Fixed migration compatibility with Nextcloud 32

## [2.1.1] - 2026-09-01

### Changed

- Fixed migration: make tex_enabled nullable so 2.1.0 installs on Nextcloud 32 ([#696](https://github.com/H2CK/oidc/pull/696))
- Updated translations

## [2.1.0] - 2026-08-31

### Added

- Support for RFC 8693 Token Exchange ([#689](https://github.com/H2CK/oidc/pull/689))

### Changed

- Updated dependencies
- Updated translations

## [2.0.9] - 2026-08-20

### Changed

- Refactored client secret basic authentication to bypass Nextcloud Core interception ([#688](https://github.com/H2CK/oidc/pull/688))

## [2.0.8] - 2026-08-19

### Changed

- Fixed client secret basic authentication ([#685](https://github.com/H2CK/oidc/pull/685))
- Updated dependencies
- Updated translations

## [2.0.7] - 2026-08-15

### Changed

- Fixed refresh token expiration when set to "never" ([#683](https://github.com/H2CK/oidc/pull/683))
- Fixed Nextcloud ref fallback for OIDC conformance workflow
- Updated dependencies
- Updated translations

## [2.0.6] - 2026-08-14

### Changed

- Extended logout functionality for RP-Initiated Logout ([#682](https://github.com/H2CK/oidc/pull/682))
- Updated GitHub Actions ([#681](https://github.com/H2CK/oidc/pull/681))
- Added support for Nextcloud 35
- Updated dependencies
- Updated translations

## [2.0.5] - 2026-08-10

### Changed

- Stopped relying on the `preferred_username` claim for user identification in OIDC flows, improving compatibility and avoiding incorrect fallback behavior ([#679](https://github.com/H2CK/oidc/pull/679)).
- Extended the conformance suite with a dynamic client registration test for broader coverage ([#676](https://github.com/H2CK/oidc/pull/676)).
- Updated dependencies
- Updated translations

## [2.0.4] - 2026-07-28

### Changed

- Revoke user consent now invalidates already-issued access tokens and prevents refresh-token grants after consent revocation (fixes [#674](https://github.com/H2CK/oidc/issues/674)).
- Fixed client deletion cleanup so associated `oidc_user_consents` rows are removed and do not remain orphaned.
- Fixed a regression in the client edit flow where saving changes could crash with an undefined client list entry when updating the flow type.
- Added regression tests covering consent revocation, refresh token behavior, client deletion consent cleanup, and the client edit flow.
- Updated dependencies
- Updated translations

## [2.0.3] - 2026-07-02

### Changed

- Fixed package metadata: Removed NC31 from supported versions
- Updated translations

## [2.0.2] - 2026-06-30

### Changed

- Added form_post response mode support ([#668](https://github.com/H2CK/oidc/pull/668))
- Updated dependencies
- Updated translations

## [2.0.1] - 2026-06-29

### Changed

- Fixed db table name issue with NC32 ([#666](https://github.com/H2CK/oidc/pull/666))

## [2.0.0] - 2026-06-29

### Added

- Added OpenID Connect conformance workflow, badge, report generation, and certification test plans for basic, config, hybrid, and implicit profiles ([#656](https://github.com/H2CK/oidc/pull/656), [#660](https://github.com/H2CK/oidc/pull/660))
- Added support for the OpenID Connect `claims` request parameter for ID token and userinfo claim selection
- Added legacy admin setting to always include scope-based claims in authorization code flow ID tokens without an explicit `claims.id_token` request
- Added custom claims to JWT access tokens
- Added custom claim functions for user language, locale, first day of week, and timezone preferences ([#664](https://github.com/H2CK/oidc/pull/664))
- Added authorization code persistence to reject code reuse during token exchange
- Added additional unit and integration coverage for code, implicit, PKCE, listener, controller, CLI, and background job flows
- Added AI agent development and release guidance

### Changed

- Changed authorization code flow ID tokens to include profile, email, and custom claims only when explicitly requested through `claims.id_token`
- Improved OIDC conformance handling for `prompt`, `max_age`, request objects, nonce, hybrid, implicit, refresh token, scope/profile, userinfo, and code reuse scenarios ([#656](https://github.com/H2CK/oidc/pull/656), [#660](https://github.com/H2CK/oidc/pull/660))
- Fixed token introspection expiry calculation for refreshed tokens ([#663](https://github.com/H2CK/oidc/pull/663))
- Fixed claim handling in code flow ([#658](https://github.com/H2CK/oidc/pull/658))
- Replaced deprecated user value access
- Updated dependencies ([#655](https://github.com/H2CK/oidc/pull/655), [#657](https://github.com/H2CK/oidc/pull/657), [#658](https://github.com/H2CK/oidc/pull/658), [#659](https://github.com/H2CK/oidc/pull/659), [#661](https://github.com/H2CK/oidc/pull/661), [#662](https://github.com/H2CK/oidc/pull/662))
- Updated translations

## [1.17.0] - 2026-05-29

### Added

- Extended claims in JWT access token ([#653](https://github.com/H2CK/oidc/pull/653))

### Changed

- Added support for Nextcloud 34
- Updated dependencies ([#646](https://github.com/H2CK/oidc/pull/646), [#647](https://github.com/H2CK/oidc/pull/647), [#649](https://github.com/H2CK/oidc/pull/649), [#650](https://github.com/H2CK/oidc/pull/650))
- Updated translations

## [1.16.6] - 2026-05-07

### Changed

- Fixed url encoding for url to avatar ([#644](https://github.com/H2CK/oidc/issues/644))
- Updated dependencies
- Updated translations

## [1.16.5] - 2026-04-13

### Changed

- Updated dependencies
- Updated translations

## [1.16.4] - 2026-04-09

### Changed

- Changes log level for jwt validation based on events ([#625](https://github.com/H2CK/oidc/issues/625))
- Added support for RFC 6749 VSCHAR characters in client_id and client_secret ([#638](https://github.com/H2CK/oidc/pull/638))
- Updated dependencies
- Updated translations

## [1.16.3] - 2026-03-27

### Changed

- Reduced session dependency by passing oidc parameters within redirect url ([#628](https://github.com/H2CK/oidc/issues/628)) and also for consent flow
- Updated dependencies
- Updated translations

## [1.16.2] - 2026-03-07

### Changed

- Fix problem if state is missing at authorization endpoint, no fallback to session
- Updated dependencies
- Updated translations

## [1.16.1] - 2026-03-06

### Changed

- Fix problem in flow when new consent is requested
- Updated dependencies
- Updated translations

## [1.16.0] - 2026-03-05

### Changed

- Refactoring of admin settings UI
- Added possibility to configure custom claims to UI
- Introduced settings API v2
- Fix partitial session fallback [#620](https://github.com/H2CK/oidc/issues/620)
- Make use of CredentialManager for storing private key
- Updated dependencies
- Updated translations

## [1.15.0] - 2026-01-26

### Changed

- Added function for group admin to custom claims [#614](https://github.com/H2CK/oidc/issues/614)
- Updated dependencies
- Updated translations

## [1.14.7] - 2026-01-12

### Changed

- Fixed fragment in redirect uri [#611](https://github.com/H2CK/oidc/issues/611)
- Updated dependencies
- Updated translations

## [1.14.6] - 2026-01-02

### Changed

- Support for Nextcloud 33
- Updated dependencies
- Updated translations

## [1.14.5] - 2025-12-15

### Changed

- Fixed query in redirect uri [#607](https://github.com/H2CK/oidc/issues/607)
- Updated dependencies
- Updated translations

## [1.14.4] - 2025-12-12

### Added

- Added support to select GID or displayname as content for claims groups and roles differently

### Changed

- Updated dependencies
- Updated translations

## [1.14.3] - 2025-12-05

### Changed

- Fixed Basic authentication at token endpoint with PKCE

## [1.14.2] - 2025-12-04

### Added

- Added support for custom claims - Administration currently only via CLI

### Changed

- Updated dependencies
- Updated translations

## [1.13.1] - 2025-11-17

### Changed

- Fixed schema only urls [#595](https://github.com/H2CK/oidc/issues/595)
- Updated dependencies
- Updated translations

## [1.13.0] - 2025-11-06

### Added

- RFC 9728 resource_url support

### Changed

- Updated dependencies
- Updated translations

## [1.12.1] - 2025-11-03

### Changed

- Fixed UI and translation issues
- Fixed DB migration steps
- Updated dependencies
- Updated translations

## [1.12.0] - 2025-11-03

### Added

- **OIDC Compliance: offline_access Scope Support (OpenID Connect Core 1.0 Section 11)**
  - Refresh tokens now require the `offline_access` scope to be requested
  - Discovery endpoint now advertises `offline_access` in `scopes_supported`
  - Enhanced consent screen displays offline_access permission with user-friendly description
  - Admin setting: "Refresh Token Behavior" toggle for legacy compatibility
    - Default (OIDC Compliant): Requires `offline_access` scope for refresh tokens
    - Legacy mode: Always provides refresh tokens (for non-compliant clients)
  - Automatic migration: Adds `offline_access` to all existing clients' allowed scopes
  - Comprehensive logging of refresh token issuance decisions
- Redirect uri wildcard support
  - End of path wildcard support (`.../*`)
  - Port wildcard for localhost (e.g. `http://localhost:*`)
  - Subdomain wildcard support (e.g. `https://*.example.com/callback`) - Must be activated via `occ config:app:set oidc allow_subdomain_wildcards --value "true"` Deactivation is possible with value `false`.

### Changed

- **Breaking Change for Non-Compliant Clients**: Clients must now explicitly request the `offline_access` scope to receive refresh tokens. This brings the OIDC provider into full compliance with OpenID Connect Core 1.0 specification. OIDC-compliant clients are unaffected. For clients that cannot be updated, enable "Legacy mode" in admin settings.

### Migration Guide

- **For OIDC-Compliant Clients**: No action required if you're already requesting `offline_access` scope
- **For Custom Clients**: Add `offline_access` to your authorization request scope parameter:
  - Before: `scope=openid profile email`
  - After: `scope=openid profile email offline_access`
- **For Non-Compliant Clients**: If updating the client is not possible, enable "Legacy mode" in Settings > OIDC > Refresh Token Behavior

## [1.11.0] - 2025-11-01

### Added

- Token Introspection (RFC 7662) (thanks to @cbcoutinho)
  - IntrospectionController: Complete introspection endpoint implementation
  - Client authentication: Supports both client_secret_basic and client_secret_post
  - Token validation: Checks token existence, expiration, and user validity
  - Metadata response: Returns active, scope, client_id, exp, iat, sub, aud
  - Secure defaults: Returns {active: false} for invalid/expired tokens without leaking info
- Client Configuration Management (RFC 7592) (thanks to @cbcoutinho)
  - RegistrationTokenService: Manages registration access tokens for client configuration endpoints
  - Registration access tokens: Cryptographically secure tokens (64 chars, ~380 bits entropy) for client management
  - Token lifecycle: Support for token generation, validation, rotation with grace period
  - Security: Tokens stored hashed, time-based expiration support
  - Future-ready: Enables client self-service for reading/updating their own configuration
- Dynamic Client Registration Enhancements (thanks to @cbcoutinho)
  - JWT token type: New token_type parameter accepting opaque or jwt
  - Enhanced scope validation: Allows OAuth-standard characters: :, ., /
  - Input validation: Proper normalization and error responses
  - Namespaced scopes: Support for patterns like read:messages, api:admin, org.example.scope
  - Registration tokens: Clients receive registration_access_token and registration_client_uri on creation
- User Consent Management (thanks to @cbcoutinho)
  - AuthorizedApps component: New settings panel showing all authorized applications
  - List endpoint (GET /api/consents): Retrieve all active consent grants for current user
  - Revoke endpoint (DELETE /api/consents/{clientId}): Self-service consent revocation
  - Displays client name, ID, granted scopes, and authorization date
  - Integrated into personal settings page

### Changed

- Updated dependencies
- Updated translations

## [1.10.0] - 2025-10-20

### Added

- Added PKCE support (thanks to @cbcoutinho)
- Updated dependencies
- Updated translations

## [1.9.0] - 2025-09-24

### Added

- Use clientId and clientSecret provided from external party during creation of a new client [#581](https://github.com/H2CK/oidc/issues/581)

### Changed

- Updated dependencies
- Updated translations

## [1.8.5] - 2025-09-19

### Changed

- Updated dependencies
- Updated translations

## [1.8.4] - 2025-09-02

### Changed

- Updated dependencies
- Updated translations

## [1.8.3] - 2025-07-24

### Changed

- Updated dependencies
- Updated translations

## [1.8.2] - 2025-07-21

### Changed

- Fixed icon in app list
- Fixed personal settings including issue [#577](https://github.com/H2CK/oidc/issues/577)
- Support for Nextcloud 32
- Updated dependencies
- Updated translations

## [1.8.1] - 2025-07-03

### Changed

- Updated translations

## [1.8.0] - 2025-07-01

### Changed

- Rework of admin settings - Settings are now in own section
- Added possibility to limit scopes per client
- Added possibility to define regex for selection of mail used within id token and userinfo endpoint
- Restrict information passed in ID token and provided at userinfo endpoint
- Allow users to restrict the provided information to external services on their own
- Updated dependencies
- Updated translations

## [1.7.2] - 2025-06-10

### Changed

- Fixed CORS handling
- Updated dependencies
- Updated translations

## [1.7.1] - 2025-05-21

### Changed

- Removed metadat in discovery endpoint for userinfo_signing_alg_values_supported
- Replace avatar data url with url provided by Nextcloud /avatar/userid/size
- Updated dependencies
- Updated translations

## [1.7.0] - 2025-05-06

### Changed

- Added possibility to use display name of groups in groups/roles claim (instead of group ID)
- Allow use of non-http/https redirect urls when creating a client
- Removed support for Nextcloud 28 and 29
- Switch to Vue 3
- Refactoring of code
- Added unnit tests
- Refactoring of documentation
- Updated dependencies
- Updated translations

## [1.6.1] - 2025-04-16

### Changed

- Added quota claim to discovery endpoint
- Changed security checks in user backend
- Updated dependencies
- Updated translations

## [1.6.0] - 2025-04-11

### Changed

- Added possibility to use RFC9068 conforming Access Tokens (configuration per client)
- Extended generation of tokens via event (provide scopes & resource)
- Updated dependencies
- Updated translations

## [1.5.0] - 2025-03-09

### Changed

- Add setting to choose the refresh token expiration time (thanks to @julien-nc)
- Updated dependencies
- Updated translations

## [1.4.0] - 2025-02-16

### Changed

- Enhancement to support event based generation and validation of id tokens (thanks to @julien-nc)
- Updated dependencies
- Updated translations

## [1.3.0] - 2025-01-26

### Changed

- Handle access token generation and validation requests via events (thanks to @julien-nc)
- Return user group array from the /userinfo endpoint and guard groups and roles claim behind authorized scope (thanks to @jannisko)
- Added support for Nextcloud 31
- Updated dependencies
- Updated translations

## [1.2.0] - 2024-12-25

### Changed

- Added support to provide claims family_name, given_name and middle_name JWT and userinfo endpoint (thanks to @ThoFrank)
- Added trimming of whitespaces to redirect and logout URIs on creation (thanks to @jannisko)
- Updated dependencies
- Updated translations

## [1.1.0] - 2024-12-11

### Changed

- Added support to provide quota in JWT
- Updated dependencies
- Updated translations

## [1.0.0] - 2024-10-22

### Changed

- Added CLI commands to manage clients (thanks to @opsocket)
- Updated dependencies
- Updated translations

## [0.9.4] - 2024-09-11

### Changed

- Fixed bug for lost session data in case of client authentication uses BasicAuth
- Updated dependencies
- Updated translations

## [0.9.3] - 2024-08-29

### Changed

- Added support for Nextcloud 30
- Removed support for Nextcloud 27
- Updated dependencies
- Updated translations
- Code cleanup and replacement of deprecated Nextcloud functions

## [0.9.2] - 2024-07-25

### Changed

- Improved CORS handlinng for simple requests
- Updated dependencies
- Updated translations

## [0.9.1] - 2024-06-23

### Changed

- Updated dependencies
- Updated translations

## [0.9.0] - 2024-05-10

### Changed

- Removed support for Nextcloud < 27
- Added BruteForce and RateLimiting functionality
- Added dynamic client registration functionalilty
- Limited Basic Authentication to token endpoint only

## [0.8.1] - 2024-04-16

### Changed

- Added support for Nextcloud 29
- Updated dependencies
- Updated translations  

## [0.8.0] - 2024-03-28

### Changed

- Support Basic Authentication for fetching the token using a workaround with a pseudo user backend. (But still this causes an exception of Nextcloud server core in the logs)  

## [0.7.4] - 2024-03-19

### Changed

- Dependency updates
- Allow overwriting claim verified_email

## [0.7.3] - 2023-12-23

### Changed

- Dependency updates
- Fix for claim verified_email

## [0.7.2] - 2023-12-14

### Changed

- Nextcloud 28 support
- Nextcloud 23 & 24 support removed
- Translations update
- Dependency updates
- Execute pipeline test on latest version
- Added tests

## [0.7.1] - 2023-10-29

### Changed

- Translations update
- Dependency updates

## [0.7.0] - 2023-08-06

### Changed

- Added claims phone_number and address
- Added possibility to add claim picture with data url to id token or user info dependent in app settings.
- Dependency updates

## [0.6.2] - 2023-07-28

### Changed

- Fixed expire time problem (now returns integer)
- Dependency updates

## [0.6.1] - 2023-07-11

### Changed

- Added Nextcloud 27 support
- Dependency updates

## [0.6.0] - 2023-05-23

### Changed

- Added WebFinger support

## [0.5.1] - 2023-05-13

### Changed

- Fixed user info endpoint for GET.

## [0.5.0] - 2023-05-12

### Changed

- Support for POST requests to user info endpoint.
- Removed Nextcloud session for token endpoint

## [0.4.9] - 2023-04-11

### Changed

- Fixed MySQL problem with index.

## [0.4.8] - 2023-04-03

### Changed

- Added support for post_logout_redirect_uri attribut during logout.

## [0.4.7] - 2023-03-26

### Changed

- Fixed logout functionality when id_token_hint is received.

## [0.4.6] - 2023-03-23

### Changed

- Fixed NC26 Support.
- Fixed packaging to include vendor.

## [0.4.5] - 2023-03-23

### Changed

- Fixed packaging to include vendor.

## [0.4.4] - 2023-03-22

### Changed

- Fixed logout support when providing an id_token_hint.
- Added support for Nextcloud 26

## [0.4.3] - 2023-03-15

### Changed

- Added partial support for RP-initiated logout.

## [0.4.2] - 2023-02-08

### Changed

- Fixed type in settings controller.

## [0.4.1] - 2023-02-08

### Changed

- Fixed bug to display settings menu for flows.

## [0.4.0] - 2023-02-04

### Changed

- Added support for implicit flow.

## [0.3.1] - 2023-01-31

### Changed

- Added translations.

## [0.3.0] - 2023-01-28

### Changed

- Added ability to limit clients to specific user groups.

## [0.2.10] - 2023-01-20

### Changed

- Fixed bug for jti claim which must be a string and not number.

## [0.2.9] - 2023-01-13

### Changed

- Updated package dependencies.

## [0.2.8] - 2022-12-13

### Changed

- Updated package dependencies.

## [0.2.7] - 2022-12-04

### Changed

- Updated package dependencies. Requires now Node 16.

## [0.2.6] - 2022-10-21

### Changed

- fixed urls at discovery endpoint for nextcloud installations in subdirectory.

## [0.2.5] - 2022-10-15

### Changed

- Updated translations.

## [0.2.4] - 2022-10-11

### Changed

- Fixed problem with php interpreter which prohibits to use settings panel.

## [0.2.3] - 2022-10-11

### Changed

- Fixed problem in migration schema

## [0.2.2] - 2022-10-11

### Changed

- Added possibility edit multiple redirect urls in admin panel.

## [0.2.1] - 2022-10-09

### Changed

- Modification to use app when Nextcloud is installed in subdirectory

## [0.2.0] - 2022-10-07

### Changed

- Added possibility to store multiple redirect urls in backend

## [0.1.11] - 2022-09-27

### Changed

- Fixed redired after login to make use of configured webroot

## [0.1.10] - 2022-09-14

### Changed

- Fix for url-encoding if state is missing

## [0.1.9] - 2022-09-12

### Changed

- Dependency Updates
- Updated translations from Transifex
- Fix url-encoding for state variable
- Support Nextcloud 25

## [0.1.8] - 2022-09-07

### Changed

- Dependency Updates
- Switch translations to Transifex

## [0.1.7] - 2022-06-25

### Changed

- Fix compatability for NC 21 & 22

## [0.1.6] - 2022-06-23

### Changed

- Increased robustness for not OpenID Connect conforming clients
- Allow scope to be unset from client. Default scope: openid profile email roles
- Allow using redirect urls which contain parameters

## [0.1.5] - 2022-05-15

### Changed

- Fixed remaining integrity check problem

## [0.1.4] - 2022-05-12

### Changed

- Fixed integrity check problem

## [0.1.3] - 2022-05-11

### Changed

- Modified dependency to php module instead of command for openssl

## [0.1.2] - 2022-05-09

### Changed

- Bugfix for setting use correctly conforming to OpenID Connect Specification

## [0.1.1] - 2022-05-01

### Added

- Added Spanish, Finnish, Swedish, Dutch, French, Italian and Greek translation
Bugfix to run clean up job to delete expired tokens from db successfully

### Changed

- Bugfix to run clean up job to delete expired tokens from db successfully

## [0.1.0] - 2022-04-13

### Added

- Added support for public clients
- Added Portuguese translation
- Added Github Actions to build & test application on commit and build, sign and publish to App Store

### Changed

- Optimized selection of token expire time

## [0.0.2] - 2022-03-20

### Added

- n/a

### Changed

- Fixed setting up of database tables to support MySQL / MariaDB

## [0.0.1] - 2022-03-02

### Added

- Base OIDC functionality
  - Configuration of accepted client for whom JWT Tokens are provided
  - Creation of JWT Token with claims based on requested scope. (Currently supported scopes openid, profile, email, roles, groups)
  - Supported siging algorithms RS256 (default) and HS256
  - Group memberships are passed as roles or groups in JWT token (depends on scope).
  - Discovery endpoint provided

### Changed

- n/a
