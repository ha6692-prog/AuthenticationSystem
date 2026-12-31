import assert from 'node:assert/strict';
import mongoose from 'mongoose';
import {
  after,
  afterEach,
  before,
  test,
} from 'node:test';

import rateLimitConfig from '../src/config/rateLimit.config.js';
import RateLimit from '../src/modules/rateLimit/rateLimit.model.js';
import { incrementFixedWindowCounter } from '../src/modules/rateLimit/rateLimit.repository.js';
import resendVerificationRateLimit from '../src/modules/auth/resendVerificationRateLimit.middleware.js';
import { resendVerificationSchema } from '../src/modules/auth/auth.validation.js';

const databaseName = 'authforge_rate_limit_test';
const testUri =
  process.env.TEST_MONGODB_URI || 'mongodb://127.0.0.1:27017';
const originalSecret = process.env.AUTH_RATE_LIMIT_HMAC_SECRET;

const callResendLimiter = async ({
  email,
  ip = '127.0.0.1',
  forwardedFor,
}) => {
  const headers = {};
  let error;
  const request = {
    validated: { body: { email } },
    socket: { remoteAddress: ip },
    headers: forwardedFor ? { 'x-forwarded-for': forwardedFor } : {},
  };
  const response = {
    setHeader(name, value) {
      headers[name] = value;
    },
  };

  await new Promise((resolve) => {
    resendVerificationRateLimit(request, response, (nextError) => {
      error = nextError;
      resolve();
    });
  });
  return { error, headers };
};

before(async () => {
  process.env.AUTH_RATE_LIMIT_HMAC_SECRET = 'test-only-secret-that-is-at-least-32-bytes';
  await mongoose.connect(testUri, {
    dbName: databaseName,
    serverSelectionTimeoutMS: 2_000,
  });
  // Tests only drop this dedicated rate-limit database.
  await mongoose.connection.dropDatabase();
  await RateLimit.init();
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  if (originalSecret === undefined) {
    delete process.env.AUTH_RATE_LIMIT_HMAC_SECRET;
  } else {
    process.env.AUTH_RATE_LIMIT_HMAC_SECRET = originalSecret;
  }
});

afterEach(async () => {
  await RateLimit.deleteMany({});
});

test('per-email policy returns HTTP 429 with Retry-After and stores only an HMAC identifier', async () => {
  const email = 'pending@example.test';
  const attempts = [];
  for (let index = 0; index <= rateLimitConfig.resendPerEmail; index += 1) {
    attempts.push(await callResendLimiter({ email }));
  }

  assert.ok(attempts.slice(0, -1).every(({ error }) => error === undefined));
  assert.equal(
    attempts.at(-1).error.code,
    'RESEND_VERIFICATION_RATE_LIMITED',
  );
  assert.ok(Number(attempts.at(-1).headers['Retry-After']) > 0);

  const stored = await RateLimit.findOne({ scope: 'email' }).lean();
  assert.match(stored.keyHash, /^[a-f0-9]{64}$/);
  assert.equal('email' in stored, false);
  assert.equal('ip' in stored, false);
  assert.equal(JSON.stringify(stored).includes(email), false);
});

test('normalization and ignored forwarded headers cannot bypass rate limits', async () => {
  const normalized = resendVerificationSchema.parse({
    email: '  Mixed.Case@Example.Test ',
  }).email;
  assert.equal(normalized, 'mixed.case@example.test');

  const perIpAttempts = [];
  for (let index = 0; index <= rateLimitConfig.resendPerIp; index += 1) {
    perIpAttempts.push(
      await callResendLimiter({
        email: `different-${index}@example.test`,
        ip: '192.0.2.44',
        forwardedFor: `198.51.100.${index + 1}`,
      }),
    );
  }

  assert.equal(
    perIpAttempts.at(-1).error.code,
    'RESEND_VERIFICATION_RATE_LIMITED',
  );
});

test('counter window expires deterministically without waiting for TTL cleanup', async () => {
  const windowMilliseconds = 60 * 60 * 1000;
  const keyHash = 'a'.repeat(64);
  const firstWindow = new Date('2026-12-31T10:00:00.000Z');
  const first = await incrementFixedWindowCounter({
    scope: 'email',
    keyHash,
    now: firstWindow,
    windowMilliseconds,
  });
  const next = await incrementFixedWindowCounter({
    scope: 'email',
    keyHash,
    now: new Date(firstWindow.getTime() + windowMilliseconds),
    windowMilliseconds,
  });

  assert.equal(first.count, 1);
  assert.equal(next.count, 1);
  assert.equal(
    next.resetAt.getTime() - first.resetAt.getTime(),
    windowMilliseconds,
  );
});

test('rate-limit storage failures fail closed with a sanitized service error', async () => {
  const originalUpdate = RateLimit.findOneAndUpdate;
  RateLimit.findOneAndUpdate = () => ({
    lean() {
      return Promise.reject(new Error('private storage detail'));
    },
  });

  try {
    const { error } = await callResendLimiter({
      email: 'unavailable@example.test',
    });
    assert.equal(error.statusCode, 503);
    assert.equal(error.code, 'RATE_LIMITER_UNAVAILABLE');
    assert.equal(error.message.includes('private storage detail'), false);
  } finally {
    RateLimit.findOneAndUpdate = originalUpdate;
  }
});
