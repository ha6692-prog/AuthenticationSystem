const positiveInteger = (name, rawValue, fallback) => {
  const value = rawValue === undefined || rawValue === ''
    ? fallback
    : Number(rawValue);

  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`${name} must be a positive integer`);
  }

  return value;
};

const passwordResetConfig = Object.freeze({
  validityMinutes: positiveInteger(
    'PASSWORD_RESET_TOKEN_VALIDITY_MINUTES',
    process.env.PASSWORD_RESET_TOKEN_VALIDITY_MINUTES,
    15,
  ),
  tokenSizeBytes: positiveInteger(
    'PASSWORD_RESET_TOKEN_SIZE_BYTES',
    process.env.PASSWORD_RESET_TOKEN_SIZE_BYTES,
    32,
  ),
  retentionDays: positiveInteger(
    'PASSWORD_RESET_TOKEN_RETENTION_DAYS',
    process.env.PASSWORD_RESET_TOKEN_RETENTION_DAYS,
    7,
  ),
  issuanceCooldownSeconds: positiveInteger(
    'PASSWORD_RESET_ISSUANCE_COOLDOWN_SECONDS',
    process.env.PASSWORD_RESET_ISSUANCE_COOLDOWN_SECONDS,
    60,
  ),
});

export default passwordResetConfig;
