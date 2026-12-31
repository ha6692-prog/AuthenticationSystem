import { findUserByEmailWithPasswordHash } from '../user/user.repository.js';
import { issuePasswordResetToken } from '../passwordResetToken/passwordResetToken.service.js';
import { schedulePasswordResetEmail } from '../../services/passwordResetEmailDelivery.service.js';

export const forgotPassword = async (email) => {
  const user = await findUserByEmailWithPasswordHash(email);
  if (
    !user ||
    user.status !== 'active' ||
    !user.emailVerifiedAt ||
    !user.passwordHash
  ) {
    return;
  }

  let issuance;
  try {
    issuance = await issuePasswordResetToken(user._id);
  } catch (error) {
    if (error.code === 'PASSWORD_RESET_NOT_AVAILABLE') {
      return;
    }
    throw error;
  }

  schedulePasswordResetEmail({
    email: issuance.email,
    recipientName: user.fullName,
    passwordResetUrl: issuance.passwordResetUrl,
  });
};

export default forgotPassword;
