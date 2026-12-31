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

export const calculateVerificationTokenDates = (issuedAt = new Date()) => {
  const expiresAt = new Date(
    issuedAt.getTime() + verificationConfig.validityMinutes * MINUTE_MS,
  );
  const purgeAt = new Date(
    expiresAt.getTime() + verificationConfig.retentionDays * DAY_MS,
  );

  return { expiresAt, purgeAt };
};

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

export const issueVerificationTokenInTransaction = async (
  userId,
  dbSession,
  { cooldownSeconds = 0 } = {},
) => {
  if (!mongoose.isValidObjectId(userId)) {
    throw INVALID_ACCOUNT();
  }
  if (!dbSession?.inTransaction()) {
    throw new TypeError(
      'Verification token issuance requires an active transaction',
    );
  }

  const { rawToken, tokenHash } = generateVerificationToken();
  // URL creation is local and safe to repeat if MongoDB retries the transaction.
  const verificationUrl = buildVerificationUrl(rawToken);

  const user = await claimPendingUserForVerification(
    userId,
    dbSession,
    { cooldownSeconds },
  );
  if (!user) {
    throw INVALID_ACCOUNT();
  }

  const email = user.email.trim().toLowerCase();
  const { expiresAt, purgeAt } = calculateVerificationTokenDates();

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

  return {
    rawToken,
    verificationUrl,
    expiresAt,
    email,
  };
};

export const issueVerificationToken = async (userId) => {
  const dbSession = await mongoose.startSession();
  let issuance;

  try {
    await dbSession.withTransaction(async () => {
      issuance = await issueVerificationTokenInTransaction(
        userId,
        dbSession,
      );
    });
  } finally {
    await dbSession.endSession();
  }

  if (!issuance) {
    throw new Error('Verification token transaction did not complete');
  }

  // Standalone callers only receive the token after the transaction commits.
  return Object.freeze(issuance);
};
