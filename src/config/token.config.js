const tokenConfig = Object.freeze({
  algorithm: 'RS256',
  issuer: process.env.JWT_ISSUER || 'authforge',
  audience: process.env.JWT_AUDIENCE || 'authforge-api',
  keyId: process.env.JWT_KEY_ID || 'authforge-key-1',
  accessTokenTTL: process.env.ACCESS_TOKEN_TTL || '10m',
  refreshTokenTTLDays: Number(process.env.REFRESH_TOKEN_TTL_DAYS || 7),
  privateKeyPath: process.env.JWT_PRIVATE_KEY_PATH || 'keys/private.pem',
  publicKeyPath: process.env.JWT_PUBLIC_KEY_PATH || 'keys/public.pem',
});

export default tokenConfig;
