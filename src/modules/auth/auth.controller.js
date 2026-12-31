import asyncHandler from '../../utils/asyncHandler.js';
import ApiResponse from '../../utils/ApiResponse.js';
import ApiError from '../../utils/ApiError.js';
import {
  setRefreshTokenCookie,
  getRefreshTokenCookie,
  clearRefreshTokenCookie,
} from '../../utils/cookie.utils.js';
import { loginUser, registerUser } from './auth.service.js';
import { verifyEmail } from './emailVerification.service.js';
import { resendVerificationEmail } from './resendVerification.service.js';
import { forgotPassword } from './forgotPassword.service.js';
import { refreshAuthentication } from './refresh.service.js';

export const register = asyncHandler(async (req, res) => {
  const userData = req.validated.body;

  await registerUser(userData);

  return res
    .status(202)
    .json(new ApiResponse(202, null, 'Registration request received'));
});

export const verifyEmailController = asyncHandler(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  await verifyEmail(req.validated.body.token);

  return res
    .status(200)
    .json(
      new ApiResponse(
        200,
        null,
        'Email verified successfully. You can now log in.',
      ),
    );
});

export const resendVerificationController = asyncHandler(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  await resendVerificationEmail(req.validated.body.email);

  return res
    .status(202)
    .json(
      new ApiResponse(
        202,
        null,
        'If your account is eligible, a verification email will be sent.',
      ),
    );
});

export const forgotPasswordController = asyncHandler(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  await forgotPassword(req.validated.body.email);

  return res
    .status(202)
    .json(
      new ApiResponse(
        202,
        null,
        'If an eligible account exists, password reset instructions will be sent.',
      ),
    );
});

export const login = asyncHandler(async (req, res) => {
  const credentials = req.validated.body;
  const metadata = {
    ipAddress: req.ip,
    userAgent: req.get('user-agent')?.slice(0, 1024) || null,
  };

  const result = await loginUser(credentials, metadata);

  setRefreshTokenCookie(
    res,
    result.refreshToken,
    result.refreshExpiresAt,
  );

  res.setHeader('Cache-Control', 'no-store');

  return res.status(200).json(
    new ApiResponse(
      200,
      {
        user: result.user,
        sessionId: result.sessionId,
        accessToken: result.accessToken,
      },
      'Login successful',
    ),
  );
});

export const refresh = asyncHandler(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');

  const refreshToken = getRefreshTokenCookie(req);

  if (!refreshToken) {
    throw new ApiError(
      401,
      'Refresh token is required',
      'REFRESH_TOKEN_REQUIRED',
    );
  }

  let result;

  try {
    result = await refreshAuthentication(refreshToken);
  } catch (error) {
    if (error.code === 'INVALID_REFRESH_TOKEN') {
      clearRefreshTokenCookie(res);
    }

    throw error;
  }

  setRefreshTokenCookie(
    res,
    result.refreshToken,
    result.refreshExpiresAt,
  );

  return res.status(200).json(
    new ApiResponse(
      200,
      {
        accessToken: result.accessToken,
        sessionId: result.sessionId,
      },
      'Authentication refreshed successfully',
    ),
  );
});
