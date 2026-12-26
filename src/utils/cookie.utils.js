import cookieConfig from '../config/cookie.config.js';

const getCookieOptions = () => ({
  httpOnly: cookieConfig.httpOnly,
  secure: cookieConfig.secure,
  sameSite: cookieConfig.sameSite,
  path: cookieConfig.path,
});

export const setRefreshTokenCookie = (res, refreshToken, expiresAt) => {
  const maxAge = new Date(expiresAt).getTime() - Date.now();

  if (!Number.isFinite(maxAge) || maxAge <= 0) {
    throw new Error('Invalid refresh token expiry');
  }

  res.cookie(cookieConfig.refreshTokenName, refreshToken, {
    ...getCookieOptions(),
    maxAge,
  });
};

export const getRefreshTokenCookie = (req) => {
  return req.cookies?.[cookieConfig.refreshTokenName] || null;
};

export const clearRefreshTokenCookie = (res) => {
  res.clearCookie(cookieConfig.refreshTokenName, getCookieOptions());
};
