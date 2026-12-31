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
