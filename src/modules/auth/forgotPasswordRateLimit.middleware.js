import rateLimitConfig from '../../config/rateLimit.config.js';
import createHmacRateLimit from '../../middlewares/hmacRateLimit.middleware.js';

const forgotPasswordRateLimit = createHmacRateLimit({
  getCounters: (req) => [
    {
      scope: 'forgot-password-email',
      identifier: req.validated.body.email,
      limit: rateLimitConfig.forgotPasswordPerEmail,
    },
    {
      scope: 'forgot-password-ip',
      identifier: req.socket?.remoteAddress || 'unknown',
      limit: rateLimitConfig.forgotPasswordPerIp,
    },
  ],
  message: 'Too many password reset requests',
  code: 'FORGOT_PASSWORD_RATE_LIMITED',
  logMessage: 'Forgot password rate limiter unavailable',
});

export default forgotPasswordRateLimit;
