const positiveInteger = (value, fallback) => {
  if (value === undefined || value === '') {
    return fallback;
  }

  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : Number.NaN;
};

const rateLimitConfig = Object.freeze({
  windowMilliseconds: positiveInteger(
    process.env.AUTH_RATE_LIMIT_WINDOW_MS,
    60 * 60 * 1000,
  ),
  resendPerEmail: positiveInteger(
    process.env.RESEND_RATE_LIMIT_PER_EMAIL,
    3,
  ),
  resendPerIp: positiveInteger(
    process.env.RESEND_RATE_LIMIT_PER_IP,
    10,
  ),
  forgotPasswordPerEmail: positiveInteger(
    process.env.FORGOT_PASSWORD_RATE_LIMIT_PER_EMAIL,
    3,
  ),
  forgotPasswordPerIp: positiveInteger(
    process.env.FORGOT_PASSWORD_RATE_LIMIT_PER_IP,
    10,
  ),
});

export default rateLimitConfig;
