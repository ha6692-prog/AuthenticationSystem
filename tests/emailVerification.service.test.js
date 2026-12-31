import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import mongoose from 'mongoose';
import {
  after,
  afterEach,
  before,
  test,
} from 'node:test';

import app from '../src/app.js';
import verificationConfig from '../src/config/verification.config.js';
import { hashPassword } from '../src/modules/auth/password.service.js';
import { initializeTokenService } from '../src/modules/auth/token.service.js';
import { loginUser } from '../src/modules/auth/auth.service.js';
import { verifyEmail } from '../src/modules/auth/emailVerification.service.js';
import { verifyEmailSchema } from '../src/modules/auth/auth.validation.js';
import User from '../src/modules/user/user.model.js';
import {
  activateUserForVerification,
} from '../src/modules/user/user.repository.js';
import RefreshToken from '../src/modules/refreshToken/refreshToken.model.js';
import Session from '../src/modules/session/session.model.js';
import VerificationToken from '../src/modules/verificationToken/verificationToken.model.js';
import {
  createVerificationToken,
} from '../src/modules/verificationToken/verificationToken.repository.js';
import {
  generateVerificationToken,
  hashVerificationToken,
  issueVerificationToken,
} from '../src/modules/verificationToken/verificationToken.service.js';

const databaseName = 'authforge_email_verification_api_test';
const testUri =
  process.env.TEST_MONGODB_URI || 'mongodb://127.0.0.1:27017';
const originalFrontendUrl = process.env.FRONTEND_URL;
let supportsTransactions = false;

const withServer = async (callback) => {
  const server = createServer(app);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });

  try {
    const { port } = server.address();
    return await callback(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
    });
  }
};

const requireTransactionSupport = (context) => {
  if (!supportsTransactions) {
    context.skip('email verification transactions require a MongoDB replica set');
    return false;
  }
  return true;
};

const createPendingUser = async (overrides = {}) =>
  await User.create({
    fullName: 'Email Verification User',
    email: `verify-${new mongoose.Types.ObjectId()}@example.test`,
    ...overrides,
  });

const createIssuedFixture = async (userOverrides = {}) => {
  process.env.FRONTEND_URL = 'http://localhost:5173';
  const user = await createPendingUser(userOverrides);
  const issuance = await issueVerificationToken(user._id);
  return { user, ...issuance };
};

const assertInvalidToken = async (rawToken) => {
  await assert.rejects(
    () => verifyEmail(rawToken),
    (error) =>
      error.statusCode === 400 &&
      error.code === 'INVALID_VERIFICATION_TOKEN',
  );
};

const addActiveToken = async (user) => {
  const { rawToken, tokenHash } = generateVerificationToken();
  const expiresAt = new Date(
    Date.now() + verificationConfig.validityMinutes * 60 * 1000,
  );
  const dbSession = await mongoose.startSession();

  try {
    await dbSession.withTransaction(async () => {
      await createVerificationToken(
        {
          userId: user._id,
          email: user.email,
          tokenHash,
          status: 'active',
          expiresAt,
          purgeAt: new Date(
            expiresAt.getTime() +
              verificationConfig.retentionDays * 24 * 60 * 60 * 1000,
          ),
        },
        dbSession,
      );
    });
  } finally {
    await dbSession.endSession();
  }

  return rawToken;
};

before(async () => {
  process.env.FRONTEND_URL = 'http://localhost:5173';
  await mongoose.connect(testUri, {
    dbName: databaseName,
    serverSelectionTimeoutMS: 2_000,
  });
  // The explicit test-only database name prevents touching app/dev databases.
  await mongoose.connection.dropDatabase();
  await Promise.all([
    User.init(),
    VerificationToken.init(),
    Session.init(),
    RefreshToken.init(),
  ]);
  const hello = await mongoose.connection.db.admin().command({ hello: 1 });
  supportsTransactions = Boolean(hello.setName);
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  if (originalFrontendUrl === undefined) {
    delete process.env.FRONTEND_URL;
  } else {
    process.env.FRONTEND_URL = originalFrontendUrl;
  }
});

afterEach(async () => {
  await Promise.all([
    User.deleteMany({}),
    VerificationToken.deleteMany({}),
    Session.deleteMany({}),
    RefreshToken.deleteMany({}),
  ]);
});

test('verification schema accepts only the original 43-character Base64URL token', () => {
  const validToken = 'A'.repeat(43);
  assert.deepEqual(
    verifyEmailSchema.parse({ token: validToken }),
    { token: validToken },
  );

  for (const input of [
    {},
    { token: '' },
    { token: ' ' + validToken },
    { token: `${validToken} ` },
    { token: 'A'.repeat(42) },
    { token: 'A'.repeat(44) },
    { token: `${'A'.repeat(42)}*` },
    { token: validToken, extra: true },
  ]) {
    assert.equal(verifyEmailSchema.safeParse(input).success, false);
  }
});

test('successful verification consumes the token, activates the account, and revokes remaining tokens', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const { user, rawToken } = await createIssuedFixture();
  const secondActiveToken = await addActiveToken(user);
  const verificationStartedAt = new Date();

  assert.deepEqual(await verifyEmail(rawToken), { verified: true });

  const activatedUser = await User.findById(user._id);
  const records = await VerificationToken.find({ userId: user._id }).sort({
    createdAt: 1,
  });
  const consumed = records.find((record) => record.status === 'used');
  const otherToken = records.find((record) =>
    record.tokenHash === hashVerificationToken(secondActiveToken),
  );

  assert.equal(activatedUser.status, 'active');
  assert.ok(activatedUser.emailVerifiedAt instanceof Date);
  assert.ok(activatedUser.emailVerifiedAt >= verificationStartedAt);
  assert.equal(consumed.usedAt instanceof Date, true);
  assert.equal(otherToken.status, 'revoked');
  assert.equal(
    await VerificationToken.countDocuments({
      userId: user._id,
      status: 'active',
    }),
    0,
  );
  assert.equal(await Session.countDocuments({ userId: user._id }), 0);
});

test('rejects invalid, missing, expired, revoked, consumed, and mismatched tokens generically', async (context) => {
  await assertInvalidToken('');
  await assertInvalidToken('*'.repeat(43));

  if (!requireTransactionSupport(context)) return;

  for (const status of ['revoked', 'used']) {
    const fixture = await createIssuedFixture();
    const updates =
      status === 'used'
        ? { status, usedAt: new Date() }
        : { status, revokedAt: new Date() };
    await VerificationToken.updateOne(
      { userId: fixture.user._id },
      { $set: updates },
    );
    await assertInvalidToken(fixture.rawToken);
  }

  const expiredFixture = await createIssuedFixture();
  await VerificationToken.updateOne(
    { userId: expiredFixture.user._id },
    { $set: { expiresAt: new Date(Date.now() - 1_000) } },
  );
  await assertInvalidToken(expiredFixture.rawToken);

  const mismatchedFixture = await createIssuedFixture();
  await VerificationToken.updateOne(
    { userId: mismatchedFixture.user._id },
    { $set: { email: 'different@example.test' } },
  );
  await assertInvalidToken(mismatchedFixture.rawToken);

  const nonexistent = generateVerificationToken();
  await assertInvalidToken(nonexistent.rawToken);
});

test('rejects suspended, disabled, and already verified accounts', async (context) => {
  if (!requireTransactionSupport(context)) return;

  for (const userUpdates of [
    { status: 'suspended' },
    { status: 'disabled' },
    { status: 'active', emailVerifiedAt: new Date() },
  ]) {
    const fixture = await createIssuedFixture();
    await User.updateOne(
      { _id: fixture.user._id },
      { $set: userUpdates },
    );
    await assertInvalidToken(fixture.rawToken);
  }
});

test('only one concurrent request can verify the same token', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const fixture = await createIssuedFixture();
  const results = await Promise.allSettled([
    verifyEmail(fixture.rawToken),
    verifyEmail(fixture.rawToken),
  ]);

  assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1);
  const rejected = results.find((result) => result.status === 'rejected');
  assert.equal(rejected.reason.code, 'INVALID_VERIFICATION_TOKEN');
  assert.equal(
    await VerificationToken.countDocuments({
      userId: fixture.user._id,
      status: 'used',
    }),
    1,
  );
  assert.equal(
    (await User.findById(fixture.user._id)).status,
    'active',
  );
});

test('concurrent verification and replacement issuance leave a consistent account/token state', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const fixture = await createIssuedFixture();
  const outcomes = await Promise.allSettled([
    verifyEmail(fixture.rawToken),
    issueVerificationToken(fixture.user._id),
  ]);
  const user = await User.findById(fixture.user._id);
  const activeTokens = await VerificationToken.find({
    userId: fixture.user._id,
    status: 'active',
  });

  if (user.status === 'active') {
    assert.equal(user.emailVerifiedAt instanceof Date, true);
    assert.equal(activeTokens.length, 0);
  } else {
    assert.equal(user.status, 'pending');
    assert.equal(user.emailVerifiedAt, null);
    assert.equal(activeTokens.length, 1);
  }
  assert.ok(outcomes.some((outcome) => outcome.status === 'fulfilled'));
});

test('activation failure rolls token consumption back', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const fixture = await createIssuedFixture();
  const originalUpdate = User.findOneAndUpdate;
  User.findOneAndUpdate = function (filter, ...args) {
    if (filter.email === fixture.email && filter.status === 'pending') {
      return {
        select() {
          return this;
        },
        lean: async () => null,
      };
    }
    return originalUpdate.call(this, filter, ...args);
  };

  try {
    await assertInvalidToken(fixture.rawToken);
  } finally {
    User.findOneAndUpdate = originalUpdate;
  }

  assert.equal(
    (await VerificationToken.findOne({ userId: fixture.user._id })).status,
    'active',
  );
  assert.equal((await User.findById(fixture.user._id)).status, 'pending');
});

test('token consumption failure prevents account activation', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const fixture = await createIssuedFixture();
  const originalUpdate = VerificationToken.findOneAndUpdate;
  VerificationToken.findOneAndUpdate = async () => null;

  try {
    await assertInvalidToken(fixture.rawToken);
  } finally {
    VerificationToken.findOneAndUpdate = originalUpdate;
  }

  assert.equal(
    (await VerificationToken.findOne({ userId: fixture.user._id })).status,
    'active',
  );
  assert.equal((await User.findById(fixture.user._id)).status, 'pending');
});

test('verification endpoint validates origin and body, responds safely, and creates no session', async () => {
  await withServer(async (baseUrl) => {
    const invalidOrigin = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: 'POST',
      headers: {
        Origin: 'https://untrusted.example.test',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ token: 'A'.repeat(43) }),
    });
    assert.equal(invalidOrigin.status, 403);

    const malformed = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:5173',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ token: 'bad' }),
    });
    assert.equal(malformed.status, 400);
  });
});

test('verification API returns the required response without exposing token or creating a session', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const fixture = await createIssuedFixture();
  const sessionsBefore = await Session.countDocuments({});

  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: 'POST',
      headers: {
        Origin: 'http://localhost:5173',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ token: fixture.rawToken }),
    });
    const body = await response.json();

    assert.equal(response.status, 200);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.deepEqual(body, {
      statusCode: 200,
      data: null,
      message: 'Email verified successfully. You can now log in.',
      success: true,
    });
    assert.equal(JSON.stringify(body).includes(fixture.rawToken), false);
    assert.equal(
      JSON.stringify(body).includes(hashVerificationToken(fixture.rawToken)),
      false,
    );
  });

  assert.equal(await Session.countDocuments({}), sessionsBefore);
});

test('login is rejected before verification and succeeds after verification', async (context) => {
  if (!requireTransactionSupport(context)) return;

  await initializeTokenService();
  const password = 'correct horse battery staple';
  const user = await createPendingUser({
    passwordHash: await hashPassword(password),
  });
  const credentials = { email: user.email, password };
  const metadata = { ipAddress: '127.0.0.1', userAgent: 'test' };

  await assert.rejects(
    () => loginUser(credentials, metadata),
    (error) => error.statusCode === 401,
  );
  assert.equal(await Session.countDocuments({ userId: user._id }), 0);

  const fixture = await issueVerificationToken(user._id);
  await verifyEmail(fixture.rawToken);
  const login = await loginUser(credentials, metadata);

  assert.ok(login.accessToken);
  assert.ok(login.refreshToken);
  assert.equal(await Session.countDocuments({ userId: user._id }), 1);
});

test('activation repository requires a transaction session', async () => {
  await assert.rejects(
    () =>
      activateUserForVerification(
        new mongoose.Types.ObjectId(),
        'user@example.test',
      ),
    /active database transaction/,
  );
});
