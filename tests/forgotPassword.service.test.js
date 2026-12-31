import assert from 'node:assert/strict';
import { once } from 'node:events';
import mongoose from 'mongoose';
import {
  after,
  afterEach,
  before,
  test,
} from 'node:test';

import app from '../src/app.js';
import passwordResetConfig from '../src/config/passwordReset.config.js';
import rateLimitConfig from '../src/config/rateLimit.config.js';
import { initializeEmailService } from '../src/services/email.service.js';
import { passwordResetEmailTemplate } from '../src/templates/email/passwordReset.template.js';
import User from '../src/modules/user/user.model.js';
import Session from '../src/modules/session/session.model.js';
import RefreshToken from '../src/modules/refreshToken/refreshToken.model.js';
import PasswordResetToken from '../src/modules/passwordResetToken/passwordResetToken.model.js';
import RateLimit from '../src/modules/rateLimit/rateLimit.model.js';
import { hashPasswordResetToken } from '../src/modules/passwordResetToken/passwordResetToken.service.js';
import { buildPasswordResetUrl } from '../src/utils/passwordResetUrl.utils.js';

const databaseName = 'authforge_forgot_password_test';
const testUri =
  process.env.TEST_MONGODB_URI || 'mongodb://127.0.0.1:27017';
const originalEnvironment = Object.fromEntries(
  [
    'AUTH_RATE_LIMIT_HMAC_SECRET',
    'FRONTEND_URL',
    'NODE_ENV',
    'SMTP_HOST',
    'SMTP_PORT',
    'SMTP_SECURE',
    'SMTP_USER',
    'SMTP_PASSWORD',
    'EMAIL_FROM_ADDRESS',
  ].map((key) => [key, process.env[key]]),
);

let supportsTransactions = false;
let sentMessages = [];
let sendMailBehavior = async (message) => ({
  accepted: [message.to],
  rejected: [],
});

const createUser = (overrides = {}) =>
  User.create({
    fullName: 'Reset Test User',
    email: `forgot-${new mongoose.Types.ObjectId()}@example.test`,
    passwordHash: '$argon2id$synthetic-test-hash',
    status: 'active',
    emailVerifiedAt: new Date(),
    securityVersion: 4,
    ...overrides,
  });

const postForgotPassword = async (
  email,
  {
    origin = 'http://localhost:5173',
    body,
    forwardedFor,
  } = {},
) => {
  const server = app.listen(0);
  await once(server, 'listening');

  try {
    const response = await fetch(
      `http://127.0.0.1:${server.address().port}/api/v1/auth/forgot-password`,
      {
        method: 'POST',
        headers: {
          origin,
          'content-type': 'application/json',
          ...(forwardedFor ? { 'x-forwarded-for': forwardedFor } : {}),
        },
        body: JSON.stringify(body || { email }),
      },
    );
    return {
      status: response.status,
      headers: response.headers,
      body: await response.json(),
    };
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }
};

const genericResponse = {
  statusCode: 202,
  data: null,
  message: 'If an eligible account exists, password reset instructions will be sent.',
  success: true,
};

before(async () => {
  process.env.AUTH_RATE_LIMIT_HMAC_SECRET =
    'test-only-secret-that-is-at-least-32-bytes';
  process.env.FRONTEND_URL = 'http://localhost:5173';
  delete process.env.NODE_ENV;
  process.env.SMTP_HOST = 'smtp.example.test';
  process.env.SMTP_PORT = '587';
  process.env.SMTP_SECURE = 'false';
  process.env.SMTP_USER = 'test-user';
  process.env.SMTP_PASSWORD = 'test-password';
  process.env.EMAIL_FROM_ADDRESS = 'no-reply@example.test';

  await mongoose.connect(testUri, {
    dbName: databaseName,
    serverSelectionTimeoutMS: 2_000,
  });
  await mongoose.connection.dropDatabase();
  await Promise.all([
    User.init(),
    Session.init(),
    RefreshToken.init(),
    PasswordResetToken.init(),
    RateLimit.init(),
  ]);
  const hello = await mongoose.connection.db.admin().command({ hello: 1 });
  supportsTransactions = Boolean(hello.setName);

  initializeEmailService({
    transportFactory: () => ({
      verify: async () => true,
      sendMail: async (message) => {
        sentMessages.push(message);
        return await sendMailBehavior(message);
      },
    }),
  });
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  for (const [key, value] of Object.entries(originalEnvironment)) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
});

afterEach(async () => {
  sentMessages = [];
  sendMailBehavior = async (message) => ({
    accepted: [message.to],
    rejected: [],
  });
  await Promise.all([
    User.deleteMany({}),
    Session.deleteMany({}),
    RefreshToken.deleteMany({}),
    PasswordResetToken.deleteMany({}),
    RateLimit.deleteMany({}),
  ]);
});

test('forgot password schema normalizes email and rejects extra or malformed fields', async () => {
  const { forgotPasswordSchema } = await import(
    '../src/modules/auth/auth.validation.js'
  );

  assert.equal(
    forgotPasswordSchema.parse({ email: '  Mixed.Case@Example.Test ' }).email,
    'mixed.case@example.test',
  );
  assert.equal(
    forgotPasswordSchema.safeParse({
      email: 'a'.repeat(250) + '@example.test',
    }).success,
    false,
  );
  assert.equal(
    forgotPasswordSchema.safeParse({ email: 'not-an-email' }).success,
    false,
  );
  assert.equal(
    forgotPasswordSchema.safeParse({
      email: 'valid@example.test',
      redirectUrl: 'https://attacker.example',
    }).success,
    false,
  );
});

test('password reset email contains safe plain-text and escaped HTML content', () => {
  const rawToken = 'A'.repeat(43);
  const template = passwordResetEmailTemplate({
    passwordResetUrl: buildPasswordResetUrl(rawToken),
    recipientName: '<img src=x onerror="run()">',
  });

  assert.equal(template.subject, 'Reset your AuthForge password.');
  assert.match(template.text, new RegExp(`${rawToken}`));
  assert.match(
    template.text,
    new RegExp(`${passwordResetConfig.validityMinutes} minutes`),
  );
  assert.match(template.html, /&lt;img src=x onerror=&quot;run\(\)&quot;&gt;/);
  assert.match(template.html, /href="http:\/\/localhost:5173\/reset-password\?token=/);
  assert.throws(
    () =>
      passwordResetEmailTemplate({
        passwordResetUrl: 'https://attacker.example/reset-password?token=' + rawToken,
      }),
    /not trusted/,
  );
});

test('unknown account receives the same generic no-store acknowledgement', async () => {
  const response = await postForgotPassword('missing@example.test');

  assert.equal(response.status, 202);
  assert.deepEqual(response.body, genericResponse);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(sentMessages.length, 0);
});

test('ineligible accounts receive the same generic acknowledgement without token creation', async () => {
  const users = await Promise.all([
    createUser({ status: 'pending', emailVerifiedAt: null }),
    createUser({ status: 'suspended' }),
    createUser({ status: 'disabled' }),
    createUser({ emailVerifiedAt: null }),
    createUser({ passwordHash: null }),
  ]);

  for (const user of users) {
    const response = await postForgotPassword(user.email);
    assert.equal(response.status, 202);
    assert.deepEqual(response.body, genericResponse);
  }

  assert.equal(await PasswordResetToken.countDocuments({}), 0);
  assert.equal(sentMessages.length, 0);
});

test('forgot-password rate limits normalized email and socket IP and returns Retry-After', async () => {
  const email = `limit-${new mongoose.Types.ObjectId()}@example.test`;
  const attempts = [];

  for (let index = 0; index <= rateLimitConfig.forgotPasswordPerEmail; index += 1) {
    attempts.push(
      await postForgotPassword(index === 0 ? ` ${email.toUpperCase()} ` : email),
    );
  }

  assert.ok(attempts.slice(0, -1).every(({ status }) => status === 202));
  assert.equal(attempts.at(-1).status, 429);
  assert.ok(Number(attempts.at(-1).headers.get('retry-after')) > 0);
  const records = await RateLimit.find({}).lean();
  assert.ok(records.some(({ scope }) => scope === 'forgot-password-email'));
  assert.ok(records.some(({ scope }) => scope === 'forgot-password-ip'));
  assert.ok(records.every(({ keyHash }) => /^[a-f0-9]{64}$/.test(keyHash)));
  assert.equal(JSON.stringify(records).includes(email), false);
});

test('forgot-password IP limit ignores spoofed forwarded addresses', async () => {
  const attempts = [];

  for (let index = 0; index <= rateLimitConfig.forgotPasswordPerIp; index += 1) {
    attempts.push(
      await postForgotPassword(
        `different-${index}-${new mongoose.Types.ObjectId()}@example.test`,
        { forwardedFor: `198.51.100.${index + 1}` },
      ),
    );
  }

  assert.ok(attempts.slice(0, -1).every(({ status }) => status === 202));
  assert.equal(attempts.at(-1).status, 429);
});

test('untrusted origins and invalid body fields are rejected', async () => {
  const rejectedOrigin = await postForgotPassword('valid@example.test', {
    origin: 'https://attacker.example',
  });
  const invalidBody = await postForgotPassword(undefined, {
    body: {
      email: 'valid@example.test',
      userId: new mongoose.Types.ObjectId().toString(),
    },
  });

  assert.equal(rejectedOrigin.status, 403);
  assert.equal(invalidBody.status, 400);
  assert.equal(await RateLimit.countDocuments({}), 0);
});

test('rate-limit storage failures fail closed without exposing infrastructure details', async () => {
  const originalFindOneAndUpdate = RateLimit.findOneAndUpdate;
  RateLimit.findOneAndUpdate = () => ({
    lean: () => Promise.reject(new Error('private database detail')),
  });

  try {
    const response = await postForgotPassword('failed-limit@example.test');
    assert.equal(response.status, 503);
    assert.equal(
      JSON.stringify(response.body).includes('private database detail'),
      false,
    );
  } finally {
    RateLimit.findOneAndUpdate = originalFindOneAndUpdate;
  }
});

test('eligible request commits a bound hash-only token before email submission', async (context) => {
  if (!supportsTransactions) {
    context.skip('password reset issuance requires a MongoDB replica set');
    return;
  }

  const user = await createUser();
  const session = await Session.create({
    userId: user._id,
    familyId: `test-family-${new mongoose.Types.ObjectId()}`,
    securityVersion: user.securityVersion,
    idleExpiresAt: new Date(Date.now() + 60_000),
    expiresAt: new Date(Date.now() + 60_000),
    purgeAt: new Date(Date.now() + 86_400_000),
  });
  const refreshToken = await RefreshToken.create({
    sessionId: session._id,
    familyId: session.familyId,
    tokenHash: 'b'.repeat(64),
    expiresAt: new Date(Date.now() + 60_000),
    purgeAt: new Date(Date.now() + 86_400_000),
  });

  let startDelivery;
  let unblockDelivery;
  let finishDelivery;
  const deliveryStarted = new Promise((resolve) => {
    startDelivery = resolve;
  });
  const deliveryFinished = new Promise((resolve) => {
    finishDelivery = resolve;
  });
  const deliveryGate = new Promise((resolve) => {
    unblockDelivery = resolve;
  });
  let observedCommittedToken = false;
  sendMailBehavior = async (message) => {
    startDelivery(message);
    await deliveryGate;
    observedCommittedToken =
      (await PasswordResetToken.countDocuments({
        userId: user._id,
        status: 'active',
      })) === 1;
    finishDelivery();
    return { accepted: [message.to], rejected: [] };
  };

  const originalPasswordHash = user.passwordHash;
  const response = await postForgotPassword(user.email);
  assert.equal(response.status, 202);
  assert.deepEqual(response.body, genericResponse);
  assert.equal(response.headers.get('cache-control'), 'no-store');

  const emailMessage = await deliveryStarted;
  assert.equal(emailMessage.to, user.email);
  assert.match(emailMessage.text, /http:\/\/localhost:5173\/reset-password\?token=/);
  assert.match(emailMessage.html, /href="http:\/\/localhost:5173\/reset-password\?token=/);
  const rawToken = new URL(
    emailMessage.text.match(/https?:\/\/\S+/)[0],
  ).searchParams.get('token');
  const tokenRecord = await PasswordResetToken.findOne({
    userId: user._id,
    status: 'active',
  }).select('+tokenHash');
  assert.ok(tokenRecord);
  assert.equal(tokenRecord.email, user.email);
  assert.equal(tokenRecord.securityVersion, user.securityVersion);
  assert.equal(tokenRecord.tokenHash, hashPasswordResetToken(rawToken));
  assert.equal(tokenRecord.expiresAt.getTime() - Date.now() <= 15 * 60 * 1000, true);
  assert.equal(JSON.stringify(response.body).includes(rawToken), false);
  assert.equal(JSON.stringify(response.body).includes(tokenRecord.tokenHash), false);

  unblockDelivery();
  await deliveryFinished;
  assert.equal(observedCommittedToken, true);
  assert.equal((await User.findById(user._id).select('+passwordHash')).passwordHash, originalPasswordHash);
  assert.equal((await User.findById(user._id)).securityVersion, 4);
  assert.equal((await Session.findById(session._id)).status, 'active');
  assert.equal((await RefreshToken.findById(refreshToken._id)).status, 'active');
});

test('cooldown and concurrent requests keep responses generic and issue at most one active token', async (context) => {
  if (!supportsTransactions) {
    context.skip('password reset issuance requires a MongoDB replica set');
    return;
  }

  const user = await createUser();
  const responses = await Promise.all([
    postForgotPassword(user.email),
    postForgotPassword(user.email),
    postForgotPassword(user.email),
  ]);

  assert.ok(responses.every(({ status, body }) => status === 202 && JSON.stringify(body) === JSON.stringify(genericResponse)));
  assert.equal(
    await PasswordResetToken.countDocuments({
      userId: user._id,
      status: 'active',
    }),
    1,
  );
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(sentMessages.length, 1);
});

test('SMTP failure preserves the committed account and reset token without exposing delivery details', async (context) => {
  if (!supportsTransactions) {
    context.skip('password reset issuance requires a MongoDB replica set');
    return;
  }

  const user = await createUser();
  let attempted;
  const deliveryAttempted = new Promise((resolve) => {
    attempted = resolve;
  });
  sendMailBehavior = async (message) => {
    attempted(message);
    throw new Error('smtp-password private-token private-reset-url');
  };

  const response = await postForgotPassword(user.email);
  assert.equal(response.status, 202);
  assert.deepEqual(response.body, genericResponse);
  await deliveryAttempted;
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(await User.countDocuments({ _id: user._id }), 1);
  assert.equal(
    await PasswordResetToken.countDocuments({
      userId: user._id,
      status: 'active',
    }),
    1,
  );
  assert.equal(JSON.stringify(response.body).includes('private-token'), false);
  assert.equal(JSON.stringify(sentMessages).includes('smtp-password'), false);
});
