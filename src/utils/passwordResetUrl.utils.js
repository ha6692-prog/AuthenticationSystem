import { loadFrontendUrl } from '../config/email.config.js';

export const buildPasswordResetUrl = (rawToken) => {
  if (
    typeof rawToken !== 'string' ||
    !/^[A-Za-z0-9_-]{43}$/.test(rawToken)
  ) {
    throw new TypeError('Password reset token is invalid');
  }

  const resetUrl = new URL('/reset-password', loadFrontendUrl());
  resetUrl.searchParams.set('token', rawToken);

  return resetUrl.toString();
};

export default buildPasswordResetUrl;
