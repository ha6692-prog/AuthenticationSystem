import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import mongoose from 'mongoose';
import {
  after,
  afterEach,
  before,
  test,
} from 'node:test';

import passwordResetConfig from '../src/config/passwordReset.config.js';
import User from '../src/modules/user/user.model.js';
import Session from '../src/modules/session/session.model.js';
import PasswordResetToken from '../src/modules/passwordResetToken/passwordResetToken.model.js';
import {
  calculatePasswordResetTokenDates,
  generatePasswordResetToken,
  hashPasswordResetToken,
  issuePasswordResetToken,
} from '../src/modules/passwordResetToken/passwordResetToken.service.js';
import { buildPasswordResetUrl } from '../src/utils/passwordResetUrl.utils.js';
import { createPasswordResetToken } from '../src/modules/passwordResetToken/passwordResetToken.repository.js';

const databaseName = 'authforge_password_reset_service_test';
const testUri =
  process.env.TEST_MONGODB_URI || 'mongodb://127.0.0.1:27017';
const frontendEnvironmentKeys = ['NODE_ENV', 'FRONTEND_URL'];
let supportsTransactions = false;

const withFrontendConfig = async ({ frontendUrl, nodeEnv }, callback) => {
  const previous = Object.fromEntries(
    frontendEnvironmentKeys.map((key) => [key, process.env[key]]),
  );
  process.env.FRONTEND_URL = frontendUrl;
  if (nodeEnv === undefined) {
    delete process.env.NODE_ENV;
  } else {
    process.env.NODE_ENV = nodeEnv;
  }

  try {
    return await callback();
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  }
};

const createUser = (overrides = {}) =>
  User.create({
    fullName: 'Password Reset User',
    email: `reset-${new mongoose.Types.ObjectId()}@example.test`,
    passwordHash: '$argon2id$synthetic-test-hash',
    status: 'active',
    emailVerifiedAt: new Date(),
    ...overrides,
  });

const requireTransactionSupport = (context) => {
  if (!supportsTransactions) {
    context.skip('password reset issuance requires a MongoDB replica set');
    return false;
  }
  return true;
};

const createExistingToken = async (user, value) => {
  const rawToken = Buffer.from(value).toString('base64url').padEnd(43, 'A').slice(0, 43);
  const tokenHash = createHash('sha256').update(rawToken).digest('hex');
  const expiresAt = new Date(Date.now() + 60_000);
  const dbSession = await mongoose.startSession();

  try {
    return await createPasswordResetToken(
      {
        userId: user._id,
        email: user.email,
        tokenHash,
        securityVersion: user.securityVersion,
        expiresAt,
        purgeAt: new Date(
          expiresAt.getTime() +
            passwordResetConfig.retentionDays * 24 * 60 * 60 * 1000,
        ),
      },
      dbSession,
    );
  } finally {
    await dbSession.endSession();
  }
};

before(async () => {
  await mongoose.connect(testUri, {
    dbName: databaseName,
    serverSelectionTimeoutMS: 2_000,
  });
  // Keep all destructive test setup confined to this named test database.
  await mongoose.connection.dropDatabase();
  await Promise.all([
    User.init(),
    PasswordResetToken.init(),
    Session.init(),
  ]);
  const hello = await mongoose.connection.db.admin().command({ hello: 1 });
  supportsTransactions = Boolean(hello.setName);
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
});

afterEach(async () => {
  await Promise.all([
    User.deleteMany({}),
    PasswordResetToken.deleteMany({}),
    Session.deleteMany({}),
  ]);
});

test('generates independent 256-bit Base64URL credentials and deterministic SHA-256 hashes', () => {
  const first = generatePasswordResetToken();
  const second = generatePasswordResetToken();

  assert.equal(passwordResetConfig.tokenSizeBytes, 32);
  assert.equal(Buffer.from(first.rawToken, 'base64url').length, 32);
  assert.match(first.rawToken, /^[A-Za-z0-9_-]{43}$/);
  assert.match(first.tokenHash, /^[a-f0-9]{64}$/);
  assert.notEqual(first.rawToken, second.rawToken);
  assert.equal(
    hashPasswordResetToken(first.rawToken),
    first.tokenHash,
  );
  assert.equal(
    hashPasswordResetToken(first.rawToken),
    hashPasswordResetToken(first.rawToken),
  );
  assert.throws(() => hashPasswordResetToken('malformed'));
});

test('calculates expiration and purge dates from configured policy', () => {
  const issuedAt = new Date('2026-12-31T10:00:00.000Z');
  const { expiresAt, purgeAt } =
    calculatePasswordResetTokenDates(issuedAt);

  assert.equal(
    expiresAt.getTime() - issuedAt.getTime(),
    passwordResetConfig.validityMinutes * 60 * 1000,
  );
  assert.equal(
    purgeAt.getTime() - expiresAt.getTime(),
    passwordResetConfig.retentionDays * 24 * 60 * 60 * 1000,
  );
});

test('builds a trusted reset URL and rejects unsafe frontend configuration', async () => {
  const generated = generatePasswordResetToken();

  await withFrontendConfig(
    { frontendUrl: 'http://localhost:5173/' },
    async () => {
      const url = new URL(buildPasswordResetUrl(generated.rawToken));
      assert.equal(url.origin, 'http://localhost:5173');
      assert.equal(url.pathname, '/reset-password');
      assert.equal(url.searchParams.get('token'), generated.rawToken);
      assert.deepEqual([...url.searchParams.keys()], ['token']);
    },
  );

  await withFrontendConfig(
    { frontendUrl: 'not a URL' },
    async () => {
      assert.throws(
        () => buildPasswordResetUrl(generated.rawToken),
        /FRONTEND_URL/,
      );
    },
  );

  await withFrontendConfig(
    {
      frontendUrl: 'http://localhost:5173',
      nodeEnv: 'production',
    },
    async () => {
      assert.throws(
        () => buildPasswordResetUrl(generated.rawToken),
        /HTTPS/,
      );
    },
  );
});

test('issues a reset token only for an active verified password account', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const user = await createUser({ securityVersion: 4 });
  const initialSessionCount = await Session.countDocuments({
    userId: user._id,
  });
  const issuance = await withFrontendConfig(
    { frontendUrl: 'https://authforge.example.test' },
    () => issuePasswordResetToken(user._id),
  );

  const record = await PasswordResetToken.collection.findOne({
    userId: user._id,
  });
  const updatedUser = await User.findById(user._id).select(
    '+passwordResetIssuanceVersion',
  );

  assert.equal(issuance.email, user.email);
  assert.equal(issuance.expiresAt.getTime(), record.expiresAt.getTime());
  assert.equal(
    new URL(issuance.passwordResetUrl).searchParams.get('token'),
    issuance.rawToken,
  );
  assert.equal(record.tokenHash, hashPasswordResetToken(issuance.rawToken));
  assert.equal('rawToken' in record, false);
  assert.equal(record.email, user.email);
  assert.equal(record.securityVersion, 4);
  assert.equal(updatedUser.securityVersion, 4);
  assert.equal(updatedUser.passwordResetIssuanceVersion, 1);
  assert.equal(
    await Session.countDocuments({ userId: user._id }),
    initialSessionCount,
  );
});

test('rejects missing, pending, suspended, disabled, unverified, and passwordless accounts', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const missingId = new mongoose.Types.ObjectId();
  await assert.rejects(
    () => issuePasswordResetToken(missingId),
    (error) => error.code === 'PASSWORD_RESET_NOT_AVAILABLE',
  );

  for (const overrides of [
    { status: 'pending', emailVerifiedAt: null },
    { status: 'suspended' },
    { status: 'disabled' },
    { emailVerifiedAt: null },
    { passwordHash: null },
  ]) {
    const user = await createUser(overrides);
    await assert.rejects(
      () => issuePasswordResetToken(user._id),
      (error) => error.code === 'PASSWORD_RESET_NOT_AVAILABLE',
    );
    assert.equal(await PasswordResetToken.countDocuments({ userId: user._id }), 0);
  }
});

test('replaces previous active token transactionally and leaves security version and sessions unchanged', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const user = await createUser({ securityVersion: 9 });
  const previous = await createExistingToken(user, 'synthetic-old-token');
  const issuance = await withFrontendConfig(
    { frontendUrl: 'https://authforge.example.test' },
    () => issuePasswordResetToken(user._id),
  );

  const records = await PasswordResetToken.find({ userId: user._id }).sort({
    createdAt: 1,
  });
  const oldRecord = await PasswordResetToken.findById(previous._id);
  const active = records.filter((record) => record.status === 'active');

  assert.equal(oldRecord.status, 'revoked');
  assert.ok(oldRecord.revokedAt instanceof Date);
  assert.equal(active.length, 1);
  assert.equal(active[0].email, user.email);
  assert.equal(active[0].securityVersion, 9);
  assert.equal(
    active[0].tokenHash,
    hashPasswordResetToken(issuance.rawToken),
  );
  assert.equal((await User.findById(user._id)).securityVersion, 9);
  assert.equal(await Session.countDocuments({ userId: user._id }), 0);
});

test('concurrent issuance respects cooldown and leaves one active reset token', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const user = await createUser();
  const outcomes = await withFrontendConfig(
    { frontendUrl: 'https://authforge.example.test' },
    () =>
      Promise.allSettled(
        Array.from({ length: 5 }, () =>
          issuePasswordResetToken(user._id),
        ),
      ),
  );

  assert.equal(
    outcomes.filter((outcome) => outcome.status === 'fulfilled').length,
    1,
  );
  assert.ok(
    outcomes
      .filter((outcome) => outcome.status === 'rejected')
      .every(
        (outcome) =>
          outcome.reason.code === 'PASSWORD_RESET_NOT_AVAILABLE',
      ),
  );
  assert.equal(
    await PasswordResetToken.countDocuments({
      userId: user._id,
      status: 'active',
    }),
    1,
  );
});

test('cooldown rejection preserves the valid active token', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const user = await createUser();
  const firstIssuance = await withFrontendConfig(
    { frontendUrl: 'https://authforge.example.test' },
    () => issuePasswordResetToken(user._id),
  );
  const previous = await PasswordResetToken.findOne({
    userId: user._id,
    status: 'active',
  });

  await assert.rejects(
    () =>
      withFrontendConfig(
        { frontendUrl: 'https://authforge.example.test' },
        () => issuePasswordResetToken(user._id),
      ),
    (error) => error.code === 'PASSWORD_RESET_NOT_AVAILABLE',
  );

  const current = await PasswordResetToken.findOne({
    userId: user._id,
    status: 'active',
  }).select('+tokenHash');
  assert.equal(current._id.toString(), previous._id.toString());
  assert.equal(
    current.tokenHash,
    hashPasswordResetToken(firstIssuance.rawToken),
  );
});

test('replacement creation failure rolls back revocation and coordination changes', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const user = await createUser();
  const previous = await createExistingToken(user, 'rollback-old-token');
  const originalCreate = PasswordResetToken.create;
  PasswordResetToken.create = async () => {
    throw new Error('simulated password reset token insert failure');
  };

  try {
    await withFrontendConfig(
      { frontendUrl: 'https://authforge.example.test' },
      () =>
        assert.rejects(
          () => issuePasswordResetToken(user._id),
          /simulated password reset token insert failure/,
        ),
    );
  } finally {
    PasswordResetToken.create = originalCreate;
  }

  assert.equal(
    (await PasswordResetToken.findById(previous._id)).status,
    'active',
  );
  const updatedUser = await User.findById(user._id).select(
    '+passwordResetIssuanceVersion',
  );
  assert.equal(updatedUser.passwordResetIssuanceVersion, 0);
});

test('concurrent password change and issuance cannot create a usable stale token', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const user = await createUser({ securityVersion: 2 });
  const dbSession = await mongoose.startSession();
  let passwordChangeOutcome;
  let issuanceOutcome;

  try {
    [passwordChangeOutcome, issuanceOutcome] = await Promise.allSettled([
      dbSession.withTransaction(async () => {
        await User.updateOne(
          { _id: user._id, securityVersion: 2 },
          {
            $set: { passwordHash: '$argon2id$synthetic-new-hash' },
            $inc: { securityVersion: 1 },
          },
          { session: dbSession },
        );
      }),
      withFrontendConfig(
        { frontendUrl: 'https://authforge.example.test' },
        () => issuePasswordResetToken(user._id),
      ),
    ]);
  } finally {
    await dbSession.endSession();
  }

  assert.equal(passwordChangeOutcome.status, 'fulfilled');
  const record = await PasswordResetToken.collection.findOne({
    userId: user._id,
    status: 'active',
  });
  const updatedUser = await User.findById(user._id);

  assert.equal(updatedUser.securityVersion, 3);
  assert.equal(updatedUser.passwordHash, '$argon2id$synthetic-new-hash');
  if (record) {
    assert.equal(issuanceOutcome.status, 'fulfilled');
    assert.ok(record.securityVersion === 2 || record.securityVersion === 3);
    if (record.securityVersion === 2) {
      // A reset consumer must reject a token whose snapshot predates a password change.
      assert.notEqual(record.securityVersion, updatedUser.securityVersion);
    } else {
      assert.equal(record.securityVersion, updatedUser.securityVersion);
      assert.equal(
        record.tokenHash,
        hashPasswordResetToken(issuanceOutcome.value.rawToken),
      );
    }
  } else {
    assert.equal(issuanceOutcome.status, 'rejected');
    assert.equal(
      issuanceOutcome.reason.code,
      'PASSWORD_RESET_NOT_AVAILABLE',
    );
  }
});
