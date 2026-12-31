import 'dotenv/config';
import app from './app.js';
import connectDB from './db/index.js';
import logger from './config/logger.js';
import { initializeTokenService } from './modules/auth/token.service.js';
import {
  EmailConnectivityError,
  initializeEmailService,
  verifyEmailService,
} from './services/email.service.js';
import VerificationToken from './modules/verificationToken/verificationToken.model.js';
import RateLimit from './modules/rateLimit/rateLimit.model.js';
import PasswordResetToken from './modules/passwordResetToken/passwordResetToken.model.js';

const PORT = process.env.PORT || 8002;

const startServer = async () => {
  try {
    await connectDB();
    await VerificationToken.init();
    await RateLimit.init();
    await PasswordResetToken.init();
    await initializeTokenService();

    const emailService = initializeEmailService();
    if (emailService.enabled) {
      try {
        await verifyEmailService();
        logger.info('SMTP connectivity verified');
      } catch (error) {
        if (!(error instanceof EmailConnectivityError)) {
          throw error;
        }

        // A temporary SMTP outage must not prevent authentication from starting.
        logger.warn(
          'SMTP is temporarily unavailable; email delivery will retry on use',
        );
      }
    } else {
      logger.info('Email service is not configured; email delivery is disabled');
    }

    app.listen(PORT, () => {
      logger.info({ port: PORT }, 'AuthForge running');
    });
  } catch (error) {
    logger.fatal(
      {
        errorName: error instanceof Error ? error.name : typeof error,
      },
      error?.name === 'EmailConfigurationError'
        ? 'Invalid email configuration; server startup failed'
        : 'Server startup failed',
    );
    process.exit(1);
  }
};

startServer();
