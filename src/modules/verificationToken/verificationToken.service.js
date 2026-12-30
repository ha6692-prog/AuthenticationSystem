import { createHash, randomBytes } from 'node:crypto';
import mongoose from 'mongoose';

import verificationConfig from '../../config/verification.config.js';
import ApiError from '../../utils/ApiError.js';
import { buildVerificationUrl } from '../../utils/verificationUrl.utils.js';
import {
  createVerificationToken,
  revokeUserVerificationTokens,
} from './verificationToken.repository.js';
import { claimPendingUserForVerification } from '../user/user.repository.js';

const MINUTE_MS = 60 * 1000;
const DAY_MS = 24 * 60 * MINUTE_MS;
const INVALID_ACCOUNT = () =>
  new ApiError(
    409,
    'Account is not eligible for email verification',
    'VERIFICATION_NOT_AVAILABLE',
  );

export const generateVerificationToken = () => {
  const rawToken = randomBytes(verificationConfig.tokenSizeBytes).toString(
    'base64url',
  );

  return {
    rawToken,
    tokenHash: hashVerificationToken(rawToken),
  };
};

export const hashVerificationToken = (rawToken) => {
  if (
    typeof rawToken !== 'string' ||
    !/^[A-Za-z0-9_-]{43}$/.test(rawToken)
  ) {
    throw new TypeError('Verification token is invalid');
  }

  return createHash('sha256').update(rawToken).digest('hex');
};

export const issueVerificationToken = async (userId) => {
  if (!mongoose.isValidObjectId(userId)) {
    throw INVALID_ACCOUNT();
  }

  const { rawToken, tokenHash } = generateVerificationToken();
  // Validate trusted URL configuration before the transaction can commit.
  const verificationUrl = buildVerificationUrl(rawToken);
  const dbSession = await mongoose.startSession();
  let issuance;

  try {
    await dbSession.withTransaction(async () => {
      const user = await claimPendingUserForVerification(
        userId,
        dbSession,
      );

      if (!user) {
        throw INVALID_ACCOUNT();
      }

      const email = user.email.trim().toLowerCase();
      const now = new Date();
      const expiresAt = new Date(
        now.getTime() + verificationConfig.validityMinutes * MINUTE_MS,
      );
      const purgeAt = new Date(
        expiresAt.getTime() +
          verificationConfig.retentionDays * DAY_MS,
      );

      await revokeUserVerificationTokens(user._id, dbSession);
      await createVerificationToken(
        {
          userId: user._id,
          email,
          tokenHash,
          status: 'active',
          expiresAt,
          purgeAt,
        },
        dbSession,
      );

      issuance = { email, expiresAt };
    });
  } finally {
    await dbSession.endSession();
  }

  // Return credentials only after withTransaction has successfully committed.
  return Object.freeze({
    rawToken,
    verificationUrl,
    expiresAt: issuance.expiresAt,
    email: issuance.email,
  });
};
