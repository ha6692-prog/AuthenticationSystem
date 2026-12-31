import rateLimitConfig from '../../config/rateLimit.config.js';
import createHmacRateLimit from '../../middlewares/hmacRateLimit.middleware.js';

const resendVerificationRateLimit = createHmacRateLimit({
  getCounters: (req) => [
    {
      scope: 'email',
      identifier: req.validated.body.email,
      limit: rateLimitConfig.resendPerEmail,
    },
    {
      scope: 'ip',
      identifier: req.socket?.remoteAddress || 'unknown',
      limit: rateLimitConfig.resendPerIp,
    },
  ],
  message: 'Too many verification email requests',
  code: 'RESEND_VERIFICATION_RATE_LIMITED',
  logMessage: 'Resend verification rate limiter unavailable',
});

export default resendVerificationRateLimit;
