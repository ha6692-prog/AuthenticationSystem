import {
  SignJWT,
  jwtVerify,
  importPKCS8,
  importSPKI,
} from 'jose';
import {
  randomUUID,
  randomBytes,
  createHash,
} from 'node:crypto';
import { readFile } from 'node:fs/promises';

import tokenConfig from '../../config/token.config.js';

let privateKey;
let publicKey;

export const initializeTokenService = async () => {
  const [privatePEM, publicPEM] = await Promise.all([
    readFile(tokenConfig.privateKeyPath, 'utf8'),
    readFile(tokenConfig.publicKeyPath, 'utf8'),
  ]);

  privateKey = await importPKCS8(privatePEM, tokenConfig.algorithm);
  publicKey = await importSPKI(publicPEM, tokenConfig.algorithm);

  if (
    !Number.isSafeInteger(tokenConfig.refreshTokenTTLDays) ||
    tokenConfig.refreshTokenTTLDays <= 0
  ) {
    throw new Error('Invalid refresh token TTL');
  }

  const probe = await generateAccessToken({
    userId: 'startup-test',
    sessionId: 'startup-test',
    securityVersion: 0,
  });

  await verifyAccessToken(probe);
};

export const generateAccessToken = async ({
  userId,
  sessionId,
  securityVersion,
}) => {
  if (!privateKey) {
    throw new Error('Token service not initialized');
  }

  return await new SignJWT({
    sid: String(sessionId),
    sv: securityVersion,
  })
    .setProtectedHeader({
      alg: tokenConfig.algorithm,
      typ: 'at+jwt',
      kid: tokenConfig.keyId,
    })
    .setSubject(String(userId))
    .setIssuer(tokenConfig.issuer)
    .setAudience(tokenConfig.audience)
    .setJti(randomUUID())
    .setIssuedAt()
    .setExpirationTime(tokenConfig.accessTokenTTL)
    .sign(privateKey);
};

export const verifyAccessToken = async (token) => {
  if (!publicKey) {
    throw new Error('Token service not initialized');
  }

  const { payload, protectedHeader } = await jwtVerify(
    token,
    publicKey,
    {
      algorithms: [tokenConfig.algorithm],
      issuer: tokenConfig.issuer,
      audience: tokenConfig.audience,
      typ: 'at+jwt',
      requiredClaims: [
        'sub',
        'sid',
        'sv',
        'iat',
        'exp',
        'jti',
      ],
    },
  );

  if (
    protectedHeader.kid !== tokenConfig.keyId ||
    typeof payload.sid !== 'string' ||
    !Number.isSafeInteger(payload.sv) ||
    payload.sv < 0
  ) {
    throw new Error('Invalid token claims');
  }

  return payload;
};

export const hashRefreshToken = (token) => {
  return createHash('sha256').update(token).digest('hex');
};

export const generateRefreshToken = () => {
  const token = randomBytes(32).toString('base64url');
  const tokenHash = hashRefreshToken(token);
  const expiresAt = new Date(
    Date.now() +
      tokenConfig.refreshTokenTTLDays * 24 * 60 * 60 * 1000,
  );

  return {
    token,
    tokenHash,
    expiresAt,
  };
};
