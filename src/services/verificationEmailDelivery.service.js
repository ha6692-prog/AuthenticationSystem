import logger from '../config/logger.js';
import { sendEmail } from './email.service.js';
import { createVerificationEmail } from '../templates/email/verification.template.js';

export const scheduleVerificationEmail = ({
  email,
  recipientName,
  verificationUrl,
  operation,
}) => {
  // Respond after commit without exposing SMTP latency; resend provides recovery.
  setImmediate(() => {
    void (async () => {
      const message = createVerificationEmail({
        verificationUrl,
        recipientName,
      });
      await sendEmail({ to: email, ...message });
    })().catch((error) => {
      logger.warn(
        {
          operation,
          errorName: error instanceof Error ? error.name : typeof error,
        },
        'Verification email delivery failed',
      );
    });
  });
};
