import { createHash, randomBytes } from 'node:crypto';
import mongoose from 'mongoose';

import passwordResetConfig from '../../config/passwordReset.config.js';
import ApiError from '../../utils/ApiError.js';
import { buildPasswordResetUrl } from '../../utils/passwordResetUrl.utils.js';
import {
  claimUserForPasswordReset,
  findUserForPasswordReset,
} from '../user/user.repository.js';
import {
  createPasswordResetToken,
  revokeUserPasswordResetTokens,
} from './passwordResetToken.repository.js';

const MINUTE_MS = 60 * 1000;
const DAY_MS = 24 * 60 * MINUTE_MS;

const unavailableAccount = () =>
  new ApiError(
    400,
    'Password reset is not available for this account',
    'PASSWORD_RESET_NOT_AVAILABLE',
  );

export const generatePasswordResetToken = () => {
  const rawToken = randomBytes(passwordResetConfig.tokenSizeBytes).toString(
    'base64url',
  );

  return {
    rawToken,
    tokenHash: hashPasswordResetToken(rawToken),
  };
};

export const hashPasswordResetToken = (rawToken) => {
  if (
    typeof rawToken !== 'string' ||
    !/^[A-Za-z0-9_-]{43}$/.test(rawToken)
  ) {
    throw new TypeError('Password reset token is invalid');
  }

  return createHash('sha256').update(rawToken).digest('hex');
};

export const calculatePasswordResetTokenDates = (issuedAt = new Date()) => {
  const expiresAt = new Date(
    issuedAt.getTime() + passwordResetConfig.validityMinutes * MINUTE_MS,
  );
  const purgeAt = new Date(
    expiresAt.getTime() + passwordResetConfig.retentionDays * DAY_MS,
  );

  return { expiresAt, purgeAt };
};

export const issuePasswordResetToken = async (
  userId,
  { cooldownSeconds = passwordResetConfig.issuanceCooldownSeconds } = {},
) => {
  if (!mongoose.isValidObjectId(userId)) {
    throw unavailableAccount();
  }

  const dbSession = await mongoose.startSession();
  let issuance;

  try {
    await dbSession.withTransaction(async () => {
      const user = await findUserForPasswordReset(userId, dbSession);
      if (
        !user ||
        user.status !== 'active' ||
        !user.emailVerifiedAt ||
        !user.passwordHash
      ) {
        throw unavailableAccount();
      }

      const email = user.email.trim().toLowerCase();
      await revokeUserPasswordResetTokens(user._id, dbSession);

      const { rawToken, tokenHash } = generatePasswordResetToken();
      const { expiresAt, purgeAt } = calculatePasswordResetTokenDates();
      const passwordResetUrl = buildPasswordResetUrl(rawToken);

      await createPasswordResetToken(
        {
          userId: user._id,
          email,
          securityVersion: user.securityVersion,
          tokenHash,
          status: 'active',
          expiresAt,
          purgeAt,
        },
        dbSession,
      );

      // Make this the final database write so the cooldown begins close to commit.
      // If account credentials changed meanwhile, abort the token replacement.
      const coordinatedUser = await claimUserForPasswordReset(
        {
          userId: user._id,
          email,
          securityVersion: user.securityVersion,
          passwordHash: user.passwordHash,
          cooldownSeconds,
        },
        dbSession,
      );
      if (!coordinatedUser) {
        throw unavailableAccount();
      }

      // This object is returned only after withTransaction commits successfully.
      issuance = {
        rawToken,
        passwordResetUrl,
        email: coordinatedUser.email,
        expiresAt,
      };
    });
  } finally {
    await dbSession.endSession();
  }

  if (!issuance) {
    throw new Error('Password reset token transaction did not complete');
  }

  return Object.freeze(issuance);
};

export default {
  generatePasswordResetToken,
  hashPasswordResetToken,
  calculatePasswordResetTokenDates,
  issuePasswordResetToken,
};
