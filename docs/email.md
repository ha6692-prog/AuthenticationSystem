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

The resend endpoint uses MongoDB fixed-window counters shared by app instances.
Identifiers are HMACed with `AUTH_RATE_LIMIT_HMAC_SECRET`; configure a random
secret of at least 32 bytes. It reads the socket peer address rather than
trusting arbitrary `X-Forwarded-For` values. Database or secret configuration
failures reject resend requests rather than bypassing the limiter.

Moving SMTP off the synchronous response path reduces the most pronounced
registration timing difference, but does not prove identical timing: account
creation still performs transactional writes, while duplicate registration
does not. Identical generic responses do not eliminate timing-based account
enumeration.
