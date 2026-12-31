const SMTP_VARIABLES = [
  'SMTP_HOST',
  'SMTP_PORT',
  'SMTP_SECURE',
  'SMTP_USER',
  'SMTP_PASSWORD',
  'EMAIL_FROM_ADDRESS',
];

export class EmailConfigurationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'EmailConfigurationError';
  }
}

const isEmailAddress = (address) =>
  /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address);

const validateFrontendUrl = (value, nodeEnv) => {
  let url;

  try {
    url = new URL(value);
  } catch {
    throw new EmailConfigurationError('FRONTEND_URL must be a valid URL');
  }

  const isLocalHttp =
    url.protocol === 'http:' &&
    (url.hostname === 'localhost' || url.hostname === '127.0.0.1');

  if (
    (url.protocol !== 'https:' &&
      !(nodeEnv !== 'production' && isLocalHttp)) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw new EmailConfigurationError(
      'FRONTEND_URL must use HTTPS, except for localhost development',
    );
  }

  return url.origin;
};

export const loadFrontendUrl = (env = process.env) =>
  validateFrontendUrl(
    env.FRONTEND_URL || 'http://localhost:5173',
    env.NODE_ENV,
  );

export const loadEmailConfig = (env = process.env) => {
  const hasSmtpConfiguration = SMTP_VARIABLES.some(
    (key) => env[key] !== undefined && env[key] !== '',
  );
  const frontendUrl = loadFrontendUrl(env);

  if (!hasSmtpConfiguration) {
    return Object.freeze({
      enabled: false,
      frontendUrl,
      fromName: env.EMAIL_FROM_NAME?.trim() || 'AuthForge',
    });
  }

  const missingVariables = SMTP_VARIABLES.filter(
    (key) => !env[key]?.trim(),
  );
  if (missingVariables.length > 0) {
    throw new EmailConfigurationError(
      `Missing required SMTP configuration: ${missingVariables.join(', ')}`,
    );
  }

  const port = Number(env.SMTP_PORT);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new EmailConfigurationError(
      'SMTP_PORT must be an integer between 1 and 65535',
    );
  }

  if (!['true', 'false'].includes(env.SMTP_SECURE.toLowerCase())) {
    throw new EmailConfigurationError(
      'SMTP_SECURE must be either true or false',
    );
  }

  const host = env.SMTP_HOST.trim();
  if (/\s|[/\\]/.test(host)) {
    throw new EmailConfigurationError('SMTP_HOST is invalid');
  }

  const fromAddress = env.EMAIL_FROM_ADDRESS.trim();
  if (!isEmailAddress(fromAddress)) {
    throw new EmailConfigurationError('EMAIL_FROM_ADDRESS is invalid');
  }

  const fromName = (env.EMAIL_FROM_NAME || 'AuthForge').trim();
  if (!fromName || /[\r\n]/.test(fromName)) {
    throw new EmailConfigurationError('EMAIL_FROM_NAME is invalid');
  }

  return Object.freeze({
    enabled: true,
    host,
    port,
    secure: env.SMTP_SECURE.toLowerCase() === 'true',
    user: env.SMTP_USER,
    password: env.SMTP_PASSWORD,
    fromName,
    fromAddress,
    frontendUrl,
  });
};

export default loadEmailConfig;
