const isProduction = process.env.NODE_ENV === 'production';

const secure = isProduction || process.env.COOKIE_SECURE === 'true';
const sameSite = process.env.COOKIE_SAME_SITE || 'lax';

if (!['strict', 'lax', 'none'].includes(sameSite)) {
  throw new Error('Invalid cookie SameSite configuration');
}

if (sameSite === 'none' && !secure) {
  throw new Error('SameSite=None requires secure cookies');
}

const cookieConfig = Object.freeze({
  refreshTokenName: process.env.COOKIE_REFRESH_NAME || 'refreshToken',
  httpOnly: true,
  secure,
  sameSite,
  path: '/api/v1/auth',
});

export default cookieConfig;
