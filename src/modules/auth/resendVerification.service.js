import mongoose from 'mongoose';

import verificationConfig from '../../config/verification.config.js';
import { findUserByEmail } from '../user/user.repository.js';
import {
  issueVerificationTokenInTransaction,
} from '../verificationToken/verificationToken.service.js';
import { scheduleVerificationEmail } from '../../services/verificationEmailDelivery.service.js';

export const resendVerificationEmail = async (email) => {
  const user = await findUserByEmail(email);
  if (!user || user.status !== 'pending' || user.emailVerifiedAt) {
    return;
  }

  const dbSession = await mongoose.startSession();
  let issuance;
  try {
    await dbSession.withTransaction(async () => {
      issuance = await issueVerificationTokenInTransaction(
        user._id,
        dbSession,
        { cooldownSeconds: verificationConfig.resendCooldownSeconds },
      );
    });
  } catch (error) {
    // Ineligible accounts and active cooldowns share the same public response.
    if (error.code === 'VERIFICATION_NOT_AVAILABLE') {
      return;
    }
    throw error;
  } finally {
    await dbSession.endSession();
  }

  if (!issuance) {
    return;
  }

  scheduleVerificationEmail({
    email: issuance.email,
    recipientName: user.fullName,
    verificationUrl: issuance.verificationUrl,
    operation: 'resend',
  });
};

export default resendVerificationEmail;
