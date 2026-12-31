import passwordResetConfig from '../../config/passwordReset.config.js';
import { loadFrontendUrl } from '../../config/email.config.js';

const escapeHtml = (value) =>
  String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

const validatePasswordResetUrl = (value) => {
  let url;

  try {
    url = new URL(value);
  } catch {
    throw new TypeError('Password reset URL is invalid');
  }

  const expectedOrigin = new URL(loadFrontendUrl()).origin;
  const token = url.searchParams.get('token');
  if (
    url.origin !== expectedOrigin ||
    url.pathname !== '/reset-password' ||
    !token ||
    !/^[A-Za-z0-9_-]{43}$/.test(token) ||
    url.searchParams.getAll('token').length !== 1 ||
    [...url.searchParams.keys()].some((key) => key !== 'token') ||
    url.hash ||
    url.username ||
    url.password
  ) {
    throw new TypeError('Password reset URL is not trusted');
  }

  return url.toString();
};

export const passwordResetEmailTemplate = ({
  passwordResetUrl,
  recipientName = 'there',
}) => {
  const trustedUrl = validatePasswordResetUrl(passwordResetUrl);
  const safeName = escapeHtml(recipientName);
  const safeUrl = escapeHtml(trustedUrl);
  const expirationMinutes = passwordResetConfig.validityMinutes;

  return Object.freeze({
    subject: 'Reset your AuthForge password.',
    text: [
      `Hello ${String(recipientName)},`,
      '',
      'We received a request to reset your AuthForge password.',
      `Use this link within ${expirationMinutes} minutes:`,
      trustedUrl,
      '',
      'If you did not request a password reset, you can ignore this email.',
    ].join('\n'),
    html: [
      '<!doctype html>',
      '<html><body>',
      `<p>Hello ${safeName},</p>`,
      '<p>We received a request to reset your AuthForge password.</p>',
      `<p>This link expires in ${expirationMinutes} minutes:</p>`,
      `<p><a href="${safeUrl}">Reset your password</a></p>`,
      '<p>If you did not request a password reset, you can ignore this email.</p>',
      '</body></html>',
    ].join(''),
  });
};

export default passwordResetEmailTemplate;
