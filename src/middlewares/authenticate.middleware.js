import mongoose from 'mongoose';

import ApiError from '../utils/ApiError.js';
import asyncHandler from '../utils/asyncHandler.js';
import { verifyAccessToken } from '../modules/auth/token.service.js';
import {
  findValidSession,
  updateSessionActivity,
} from '../modules/session/session.repository.js';
import { findUserForAuthentication } from '../modules/user/user.repository.js';

const authenticate = asyncHandler(async (req, _res, next) => {
  const authorization = req.get('authorization');
  const match = authorization?.match(/^Bearer\s+(\S+)$/i);

  if (!match) {
    throw new ApiError(
      401,
      'Authentication required',
      'AUTHENTICATION_REQUIRED',
    );
  }

  let payload;

  try {
    payload = await verifyAccessToken(match[1]);
  } catch (error) {
    if (error.code === 'ERR_JWT_EXPIRED') {
      throw new ApiError(
        401,
        'Access token expired',
        'ACCESS_TOKEN_EXPIRED',
      );
    }

    throw new ApiError(
      401,
      'Invalid access token',
      'INVALID_ACCESS_TOKEN',
    );
  }

  if (
    !mongoose.isObjectIdOrHexString(payload.sub) ||
    !mongoose.isObjectIdOrHexString(payload.sid)
  ) {
    throw new ApiError(
      401,
      'Invalid access token',
      'INVALID_ACCESS_TOKEN',
    );
  }

  const session = await findValidSession({
    sessionId: payload.sid,
    userId: payload.sub,
    securityVersion: payload.sv,
  });

  if (!session) {
    throw new ApiError(
      401,
      'Session is no longer valid',
      'INVALID_SESSION',
    );
  }

  const user = await findUserForAuthentication(payload.sub);

  if (!user || user.status !== 'active' || !user.emailVerifiedAt) {
    throw new ApiError(
      401,
      'Account is not available',
      'ACCOUNT_UNAVAILABLE',
    );
  }

  if (user.securityVersion !== payload.sv) {
    throw new ApiError(
      401,
      'Authentication is no longer valid',
      'SECURITY_VERSION_MISMATCH',
    );
  }

  const activityResult = await updateSessionActivity({
    sessionId: payload.sid,
    userId: payload.sub,
    securityVersion: payload.sv,
  });

  if (activityResult.matchedCount !== 1) {
    throw new ApiError(
      401,
      'Session is no longer valid',
      'INVALID_SESSION',
    );
  }

  req.auth = {
    userId: user._id.toString(),
    sessionId: session._id.toString(),
    securityVersion: user.securityVersion,
    tokenId: payload.jti,
  };

  req.user = {
    id: user._id.toString(),
    fullName: user.fullName,
    email: user.email,
    avatar: user.avatar,
    emailVerifiedAt: user.emailVerifiedAt,
  };

  next();
});

export default authenticate;
