# Verification token records

The verification-token model stores only a SHA-256 token hash. Token records
expire for use after 30 minutes and remain in MongoDB until their `purgeAt`
retention date, seven days after expiration. The TTL index is intentionally
based on `purgeAt`, not `expiresAt`; TTL cleanup is asynchronous and is not used
to decide whether a token is valid.

Repository writes require a Mongoose session so callers can include token
changes in their surrounding transaction. Registration creates the pending
user and token together, then submits the verification email only after commit.
Email delivery is synchronous for now; reliable asynchronous delivery will use
BullMQ and the transactional outbox pattern in a later phase.

`POST /api/v1/auth/verify-email` accepts the raw token in the request body and
atomically consumes it while activating the matching pending account. It is a
POST operation (not a scanner-triggerable GET), validates the exact Base64URL
token format, and never returns the token or hash. Token issuance and account
activation update a shared user-side serialization field so concurrent
verification and issuance transactions cannot leave a verified account with a
new active token.

Registration returns a generic response for new and existing emails, but that
does not eliminate timing-based account enumeration. Password hashing on
duplicate submissions and synchronous SMTP delivery can cause response-time
differences. Email delivery is not durable until the planned outbox worker is
implemented.

`npm test` uses isolated databases named `authforge_verification_test`,
`authforge_verification_issuance_test`, and
`authforge_email_verification_api_test` (or the host in
`TEST_MONGODB_URI`). These database names are always explicitly selected, so
the tests do not drop an application or development database. Transaction
coverage requires a MongoDB replica set and is skipped on a standalone server.
The project currently uses Node's built-in test runner; Vitest and Supertest
are not installed.
