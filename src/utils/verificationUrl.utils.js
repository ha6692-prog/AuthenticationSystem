import loadEmailConfig from '../config/email.config.js';

export const buildVerificationUrl = (rawToken) => {
  if (
    typeof rawToken !== 'string' ||
    !/^[A-Za-z0-9_-]{43}$/.test(rawToken)
  ) {
    throw new TypeError('Verification token is invalid');
  }

  const { frontendUrl } = loadEmailConfig();
  const url = new URL(frontendUrl);
  const isLocalhost =
    url.hostname === 'localhost' || url.hostname === '127.0.0.1';

  if (
    url.protocol !== 'https:' &&
    !(
      process.env.NODE_ENV !== 'production' &&
      url.protocol === 'http:' &&
      isLocalhost
    )
  ) {
    throw new TypeError(
      'Verification URLs must use HTTPS outside localhost development',
    );
  }

  const verificationUrl = new URL('/verify-email', url);
  verificationUrl.searchParams.set('token', rawToken);

  return verificationUrl.toString();
};

export default buildVerificationUrl;
