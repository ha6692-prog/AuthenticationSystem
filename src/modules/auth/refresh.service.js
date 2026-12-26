import mongoose from 'mongoose';

import ApiError from '../../utils/ApiError.js';
import {
  generateAccessToken,
  generateRefreshToken,
  hashRefreshToken,
} from './token.service.js';
import {
  findRefreshTokenByHash,
  consumeRefreshToken,
  createRefreshToken,
  linkReplacementToken,
} from '../refreshToken/refreshToken.repository.js';
import {
  findSessionById,
  renewSessionActivity,
} from '../session/session.repository.js';
import { confirmUserForRefresh } from '../user/user.repository.js';

const invalidRefreshToken = () => {
  return new ApiError(
    401,
    'Refresh token is no longer valid',
    'INVALID_REFRESH_TOKEN',
  );
};

export const refreshAuthentication = async (rawRefreshToken) => {
  if (
    typeof rawRefreshToken !== 'string' ||
    rawRefreshToken.length === 0 ||
    rawRefreshToken.length > 1024
  ) {
    throw invalidRefreshToken();
  }

  const tokenHash = hashRefreshToken(rawRefreshToken);
  const dbSession = await mongoose.startSession();

  try {
    return await dbSession.withTransaction(async () => {
      const oldToken = await findRefreshTokenByHash(tokenHash, dbSession);

      if (
        !oldToken ||
        oldToken.status !== 'active' ||
        oldToken.expiresAt.getTime() <= Date.now()
      ) {
        throw invalidRefreshToken();
      }

      const existingSession = await findSessionById(
        oldToken.sessionId,
        dbSession,
      );

      if (
        !existingSession ||
        existingSession.familyId !== oldToken.familyId
      ) {
        throw invalidRefreshToken();
      }

      const user = await confirmUserForRefresh(
        existingSession.userId,
        existingSession.securityVersion,
        dbSession,
      );

      if (!user) {
        throw invalidRefreshToken();
      }

      const session = await renewSessionActivity(
        {
          sessionId: oldToken.sessionId,
          familyId: oldToken.familyId,
          securityVersion: existingSession.securityVersion,
        },
        dbSession,
      );

      if (!session) {
        throw invalidRefreshToken();
      }

      const consumedToken = await consumeRefreshToken(
        oldToken._id,
        dbSession,
      );

      if (!consumedToken) {
        throw invalidRefreshToken();
      }

      const refresh = generateRefreshToken();
      const refreshExpiresAt = new Date(
        Math.min(
          refresh.expiresAt.getTime(),
          session.expiresAt.getTime(),
        ),
      );

      const newToken = await createRefreshToken(
        {
          sessionId: session._id,
          familyId: oldToken.familyId,
          tokenHash: refresh.tokenHash,
          parentTokenId: oldToken._id,
          status: 'active',
          expiresAt: refreshExpiresAt,
          purgeAt: session.purgeAt,
        },
        dbSession,
      );

      const linkResult = await linkReplacementToken(
        oldToken._id,
        newToken._id,
        dbSession,
      );

      if (linkResult.matchedCount !== 1) {
        throw new Error('Refresh token relationship update failed');
      }

      const accessToken = await generateAccessToken({
        userId: user._id,
        sessionId: session._id,
        securityVersion: user.securityVersion,
      });

      return {
        sessionId: session._id.toString(),
        accessToken,
        refreshToken: refresh.token,
        refreshExpiresAt,
      };
    });
  } finally {
    await dbSession.endSession();
  }
};
