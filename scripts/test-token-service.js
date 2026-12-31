import 'dotenv/config';

import assert from 'node:assert/strict';

import {
  initializeTokenService,
  generateAccessToken,
  verifyAccessToken,
  generateRefreshToken,
  hashRefreshToken,
} from '../src/modules/auth/token.service.js';

const testTokenService = async () => {
  await initializeTokenService();
  console.log('RSA key initialization: passed');

  const accessToken = await generateAccessToken({
    userId: 'test-user-101',
    sessionId: 'test-session-501',
    securityVersion: 0,
  });

  assert.equal(accessToken.split('.').length, 3);
  console.log('Access token generation: passed');

  const payload = await verifyAccessToken(accessToken);

  assert.equal(payload.sub, 'test-user-101');
  assert.equal(payload.sid, 'test-session-501');
  assert.equal(payload.sv, 0);
  console.log('Access token verification: passed');

  const [header, body, signature] = accessToken.split('.');
  const modifiedPayload = {
    ...JSON.parse(Buffer.from(body, 'base64url').toString()),
    sub: 'different-user',
  };
  const modifiedBody = Buffer.from(
    JSON.stringify(modifiedPayload),
  ).toString('base64url');
  const tamperedToken = `${header}.${modifiedBody}.${signature}`;

  await assert.rejects(() => verifyAccessToken(tamperedToken));
  console.log('Tampered token rejection: passed');

  const refresh1 = generateRefreshToken();
  const refresh2 = generateRefreshToken();

  assert.notEqual(refresh1.token, refresh2.token);
  console.log('Refresh token randomness: passed');

  assert.equal(hashRefreshToken(refresh1.token), refresh1.tokenHash);
  assert.notEqual(refresh1.token, refresh1.tokenHash);
  assert.equal(refresh1.tokenHash.length, 64);
  console.log('Refresh token hashing: passed');

  assert.ok(refresh1.expiresAt.getTime() > Date.now());
  console.log('Refresh token expiration: passed');

  console.log('\nAll token service tests passed');
};

testTokenService().catch((error) => {
  console.error('Test failed:', error.message);
  process.exitCode = 1;
});
