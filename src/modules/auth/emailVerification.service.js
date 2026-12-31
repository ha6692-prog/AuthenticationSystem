import mongoose from 'mongoose';

import ApiError from '../../utils/ApiError.js';
import {
  consumeVerificationToken,
  findVerificationTokenByHash,
  revokeUserVerificationTokens,
} from '../verificationToken/verificationToken.repository.js';
import { hashVerificationToken } from '../verificationToken/verificationToken.service.js';
import {
  activateUserForVerification,
  findUserForVerification,
} from '../user/user.repository.js';

const invalidVerificationToken = () =>
  new ApiError(
    400,
    'Verification token is invalid or expired',
    'INVALID_VERIFICATION_TOKEN',
  );

export const verifyEmail = async (rawToken) => {
  if (
    typeof rawToken !== 'string' ||
    !/^[A-Za-z0-9_-]{43}$/.test(rawToken)
  ) {
    throw invalidVerificationToken();
  }
  const tokenHash = hashVerificationToken(rawToken);

  const dbSession = await mongoose.startSession();
  let verified = false;

  try {
    // Keep token use and account activation atomic; the callback has no external
    // side effects, so the driver can safely retry a transient transaction.
    await dbSession.withTransaction(async () => {
      const verificationToken = await findVerificationTokenByHash(
        tokenHash,
        dbSession,
      );

      if (
        !verificationToken ||
        verificationToken.status !== 'active' ||
        verificationToken.expiresAt <= new Date()
      ) {
        throw invalidVerificationToken();
      }

      const user = await findUserForVerification(
        verificationToken.userId,
        dbSession,
      );
      if (
        !user ||
        user.email !== verificationToken.email ||
        user.status !== 'pending' ||
        user.emailVerifiedAt !== null
      ) {
        throw invalidVerificationToken();
      }

      const consumedToken = await consumeVerificationToken(
        verificationToken._id,
        dbSession,
      );
      if (!consumedToken) {
        throw invalidVerificationToken();
      }

      const activatedUser = await activateUserForVerification(
        user._id,
        verificationToken.email,
        dbSession,
      );
      if (!activatedUser) {
        throw invalidVerificationToken();
      }

      await revokeUserVerificationTokens(user._id, dbSession);
      verified = true;
    });
  } finally {
    await dbSession.endSession();
  }

  if (!verified) {
    throw new Error('Email verification transaction did not complete');
  }

  return Object.freeze({ verified: true });
};

export default verifyEmail;
