# Security and hardening follow-up

## Token generation event metadata

- [x] Extend `TokenGenerationRequestEvent` with an optional expected audience and return the resolved client, effective scope, audience, and resource after successful issuance.
- [x] Keep current constructor calls temporarily compatible through 2.6.x while logging a deprecation warning when the expected-audience argument is omitted.
- [x] Reject issuance when a supplied expected audience does not match the audience resolved from the resource or client configuration.
- [x] Document the metadata contract and test audience mismatch, scope clamping, client selection, resource resolution, the 2.6.x warning, and 2.7.0 enforcement.
- [x] Reject the legacy constructor form starting with version 2.7.0; an explicitly provided `null` remains an intentional opt-out.

## Token validation event audience migration

- [x] Add an expected-audience argument and enforce it when provided.
- [x] Keep legacy calls compatible through 2.6.x while logging a deprecation warning.
- [x] Reject validation requests that omit the expected audience starting with 2.7.0.

## Hash bearer credentials at rest

- Replace plaintext persistence of OIDC access tokens and dynamic-client-registration tokens with cryptographic hashes, retaining the ability to validate presented tokens securely.
- Design a migration for existing live credentials. Consider a bounded compatibility period or forced rotation where safe lookup cannot be preserved without retaining plaintext.
- Review mapper lookups, token rotation/revocation, registration management, cleanup jobs, and logging so raw credentials are not exposed or logged.
- Add migration and regression tests, including verification that database rows and logs do not contain raw token values.

## Canonical issuer URL

- Centralize issuer construction instead of independently deriving it from request protocol and host in discovery, token generation/validation, UserInfo, introspection, and logout paths.
- Use a canonical Nextcloud instance URL that respects supported reverse-proxy and overwrite-URL configuration; do not let an untrusted request Host value change the issuer.
- Add tests that all protocol endpoints use the same issuer behind proxy configurations and reject or safely handle unexpected Host values.
