import logger from '../config/logger.js';
import { sendEmail } from './email.service.js';
import { passwordResetEmailTemplate } from '../templates/email/passwordReset.template.js';

export const schedulePasswordResetEmail = ({
  email,
  recipientName,
  passwordResetUrl,
}) => {
  // Delivery runs once after the database commit and never delays the API reply.
  setImmediate(() => {
    void (async () => {
      const message = passwordResetEmailTemplate({
        passwordResetUrl,
        recipientName,
      });
      await sendEmail({ to: email, ...message });
    })().catch((error) => {
      logger.warn(
        {
          errorName: error instanceof Error ? error.name : typeof error,
        },
        'Password reset email delivery failed',
      );
    });
  });
};
