import loadEmailConfig from '../../config/email.config.js';

const escapeHtml = (value) =>
  String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

const validateVerificationUrl = (value, frontendUrl) => {
  let url;
  let frontend;

  try {
    url = new URL(value);
    frontend = new URL(frontendUrl);
  } catch {
    throw new TypeError('Verification URL is invalid');
  }

  if (
    url.origin !== frontend.origin ||
    url.pathname !== '/verify-email' ||
    !url.searchParams.get('token') ||
    url.hash ||
    url.username ||
    url.password
  ) {
    throw new TypeError('Verification URL is not trusted');
  }

  return url.toString();
};

export const createVerificationEmail = ({
  verificationUrl,
  recipientName = 'there',
}) => {
  const config = loadEmailConfig();
  const trustedUrl = validateVerificationUrl(
    verificationUrl,
    config.frontendUrl,
  );
  const safeName = String(recipientName);
  const safeUrl = escapeHtml(trustedUrl);
  const subject = 'Verify your AuthForge email address';

  return Object.freeze({
    subject,
    text: `Hello ${safeName},\n\nPlease verify your email address by visiting:\n${trustedUrl}\n\nIf you did not create an AuthForge account, you can ignore this email.`,
    html: [
      '<!doctype html>',
      '<html><body>',
      `<p>Hello ${escapeHtml(safeName)},</p>`,
      '<p>Please verify your email address using the link below:</p>',
      `<p><a href="${safeUrl}">Verify your email address</a></p>`,
      '<p>If you did not create an AuthForge account, you can ignore this email.</p>',
      '</body></html>',
    ].join(''),
  });
};

export default createVerificationEmail;
