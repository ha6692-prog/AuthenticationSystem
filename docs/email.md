# Email service

Email configuration is read from the `SMTP_*`, `EMAIL_FROM_*`, and
`FRONTEND_URL` environment variables. Leave all `SMTP_*` values and
`EMAIL_FROM_ADDRESS` unset to start with email delivery disabled. If any SMTP
setting is provided, all SMTP settings and a valid sender address are required;
invalid configuration prevents startup.

At startup the backend validates the SMTP settings and checks SMTP connectivity.
A temporary connectivity failure is logged without credentials or email content,
and does not prevent the authentication backend from starting. Email send
operations still report failures to their callers. SMTP acceptance only means
the relay accepted a submission; it does not guarantee inbox delivery.

To safely exercise delivery, run `npm run test:email`. The script provisions a
temporary Ethereal test account and sends only to that account, never to an
address configured in `.env`. It prints the Ethereal preview link when available.
This requires outbound access to Ethereal and is not a production delivery test.

Registration and resend commit their pending account/token changes before
scheduling one best-effort email submission. SMTP does not delay the generic
HTTP acknowledgement. A process interruption after commit but before SMTP
submission can lose that message; users can recover through
`POST /api/v1/auth/resend-verification`. Durable delivery still requires the
planned outbox/worker design.

Forgot-password requests also commit the reset token before scheduling one
best-effort email submission. SMTP errors are sanitized and do not remove the
pending reset token or change the generic HTTP acknowledgement. A process
interruption between commit and SMTP submission can lose the message; reliable
asynchronous delivery will be implemented later with BullMQ and the
transactional outbox pattern. Repeated issuance is subject to the configured
cooldown, and an email delivery failure does not trigger an uncontrolled retry.

Verification resend and forgot-password endpoints use MongoDB fixed-window
counters shared by app instances. Forgot-password uses distinct HMAC scopes
and configurable email/IP limits. Identifiers are HMACed with
`AUTH_RATE_LIMIT_HMAC_SECRET`; configure a random secret of at least 32 bytes.
Both read the socket peer address rather than trusting arbitrary
`X-Forwarded-For` values. Database or secret configuration failures reject
requests rather than bypassing the limiter.

Moving SMTP off the synchronous response path reduces the most pronounced
registration and recovery timing differences, but does not prove identical
timing. Forgot-password requests for eligible accounts perform transactional
writes, while nonexistent or ineligible accounts do not; database lookup and
transaction paths can therefore have different latency. Identical generic
response bodies do not eliminate timing-based account enumeration.

The frontend reset page must not consume the token merely by opening the link
or change the password automatically. It should avoid leaking the token through
`Referer` headers, analytics, browser history, or third-party resources (for
example by applying a restrictive referrer policy and avoiding third-party
scripts on that page). The password reset token is intentionally carried in
the reset URL and must be submitted only through the subsequent reset flow.
