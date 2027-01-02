# Administrative token contract v1

Auth is the only issuer. Control Center uses a service credential only as a
transport identity (`svc:control-center`); it cannot be an operator or satisfy
MFA. Billing accepts only RS256 tokens with the configured Auth issuer and the
strict audience `billing`.

Required claims are `iss`, `aud`, `sub`, `iat`, `exp`, `jti`, `client_id`,
`token_kind=admin`, `scope`, `operator_id`, `roles`, `act={"sub":"svc:control-center"}`,
`grant_id`, `approval_ref`, `operation`, `resource`, `params_sha256`,
`amr` containing `webauthn`, and `acr=urn:pac:admin:webauthn`. `sub` and
`operator_id` are the same immutable user id. `params_sha256` is the lowercase
SHA-256 of the canonical JSON operation parameters. Tokens live at most five
minutes; the grant is one-use and is checked transactionally by Billing.

Role/session/grant revocation is fail-closed. A previously signed token is not
an exemption: Billing locks and verifies the durable grant before every
sensitive transition, and Auth revokes active sessions and grants atomically.
Missing, stale, replayed, mismatched, or service-only credentials are rejected.
