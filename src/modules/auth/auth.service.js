import { randomUUID } from 'node:crypto';
import mongoose from 'mongoose';
import logger from '../../config/logger.js';

import {
  findUserByEmail,
  findUserByEmailWithPasswordHash,
  createUser,
} from '../user/user.repository.js';
import {
  issueVerificationTokenInTransaction,
} from '../verificationToken/verificationToken.service.js';
import { createVerificationEmail } from '../../templates/email/verification.template.js';
import { sendEmail } from '../../services/email.service.js';
import {
  createSession,
  deleteSessionById,
} from '../session/session.repository.js';
import {
  createRefreshTokenRecord,
  deleteRefreshTokensBySessionId,
} from '../refreshToken/refreshToken.repository.js';
import ApiError from '../../utils/ApiError.js';
import { generateAccessToken, generateRefreshToken } from './token.service.js';
import {
  hashPassword,
  verifyPassword,
} from './password.service.js';
import sessionConfig from '../../config/session.config.js';

export const registerUser = async (userData) => {
  const { fullName, email, password } = userData;
  const normalizedEmail = email.trim().toLowerCase();

  const existingUser = await findUserByEmail(normalizedEmail);
  // Hash both new and duplicate submissions to reduce a simple timing signal.
  const passwordHash = await hashPassword(password);
  if (existingUser) {
    return;
  }

  const dbSession = await mongoose.startSession();
  let verificationIssuance;
  try {
    await dbSession.withTransaction(async () => {
      const user = await createUser(
        {
          fullName,
          email: normalizedEmail,
          passwordHash,
          status: 'pending',
          emailVerifiedAt: null,
          passwordChangedAt: new Date(),
        },
        dbSession,
      );
      verificationIssuance = await issueVerificationTokenInTransaction(
        user._id,
        dbSession,
      );
    });
  } catch (error) {
    if (error.code === 11000) {
      return;
    }

    throw error;
  } finally {
    await dbSession.endSession();
  }

  try {
    const email = createVerificationEmail({
      verificationUrl: verificationIssuance.verificationUrl,
      recipientName: fullName,
    });
    await sendEmail({
      to: verificationIssuance.email,
      ...email,
    });
  } catch (error) {
    // Account creation is already committed; email failures must not undo it.
    logger.warn(
      {
        errorName: error instanceof Error ? error.name : typeof error,
      },
      'Registration verification email delivery failed',
    );
  }
};

export const loginUser = async (credentials, metadata) => {
  const { email, password } = credentials;
  const user = await findUserByEmailWithPasswordHash(email);

  let passwordMatches = false;

  if (user?.passwordHash) {
    passwordMatches = await verifyPassword(password, user.passwordHash);
  } else {
    await hashPassword(password);
  }

  if (
    !user ||
    !passwordMatches ||
    user.status !== 'active' ||
    !user.emailVerifiedAt
  ) {
    throw new ApiError(401, 'Invalid email or password', 'INVALID_CREDENTIALS');
  }

  const now = new Date();
  const expiresAt = new Date(
    now.getTime() +
      sessionConfig.absoluteTTLDays * 24 * 60 * 60 * 1000,
  );
  const session = await createSession({
    userId: user._id,
    familyId: randomUUID(),
    ipAddress: metadata.ipAddress,
    userAgent: metadata.userAgent,
    securityVersion: user.securityVersion,
    authenticatedAt: now,
    lastActivityAt: now,
    idleExpiresAt: new Date(
      Math.min(
        now.getTime() +
          sessionConfig.idleTTLHours * 60 * 60 * 1000,
        expiresAt.getTime(),
      ),
    ),
    expiresAt,
    purgeAt: new Date(
      expiresAt.getTime() +
        sessionConfig.retentionDays * 24 * 60 * 60 * 1000,
    ),
  });

  try {
    const refresh = generateRefreshToken();
    const refreshExpiresAt = new Date(
      Math.min(refresh.expiresAt.getTime(), session.expiresAt.getTime()),
    );
    const accessToken = await generateAccessToken({
      userId: user._id,
      sessionId: session._id,
      securityVersion: user.securityVersion,
    });

    await createRefreshTokenRecord({
      sessionId: session._id,
      familyId: session.familyId,
      tokenHash: refresh.tokenHash,
      expiresAt: refreshExpiresAt,
      purgeAt: session.purgeAt,
    });

    user.lastLoginAt = now;
    await user.save();

    return {
      user: user.toJSON(),
      sessionId: String(session._id),
      accessToken,
      refreshToken: refresh.token,
      refreshExpiresAt,
    };
  } catch (error) {
    const cleanupErrors = [];

    try {
      await deleteRefreshTokensBySessionId(session._id);
    } catch (cleanupError) {
      cleanupErrors.push(cleanupError);
    }

    try {
      await deleteSessionById(session._id);
    } catch (cleanupError) {
      cleanupErrors.push(cleanupError);
    }

    if (cleanupErrors.length > 0) {
      throw new AggregateError(
        [error, ...cleanupErrors],
        'Login session setup failed and cleanup was incomplete',
      );
    }

    throw error;
  }
};
