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
import PasswordResetToken from '../src/modules/passwordResetToken/passwordResetToken.model.js';
import {
  consumePasswordResetToken,
  createPasswordResetToken,
  findPasswordResetTokenByHash,
  revokePasswordResetToken,
  revokeUserPasswordResetTokens,
} from '../src/modules/passwordResetToken/passwordResetToken.repository.js';

const databaseName = 'authforge_password_reset_token_test';
const testUri =
  process.env.TEST_MONGODB_URI || 'mongodb://127.0.0.1:27017';
let supportsTransactions = false;

const makeHash = (value) =>
  createHash('sha256').update(value).digest('hex');

const tokenData = (overrides = {}) => {
  const expiresAt = new Date(Date.now() + 60_000);
  return {
    userId: new mongoose.Types.ObjectId(),
    email: 'reset.user@example.test',
    tokenHash: makeHash(new mongoose.Types.ObjectId().toString()),
    securityVersion: 0,
    expiresAt,
    purgeAt: new Date(
      expiresAt.getTime() + passwordResetConfig.retentionDays * 86400000,
    ),
    ...overrides,
  };
};

const withTransaction = async (callback) => {
  const dbSession = await mongoose.startSession();
  try {
    return await dbSession.withTransaction(() => callback(dbSession));
  } finally {
    await dbSession.endSession();
  }
};

const withSession = async (callback) => {
  const dbSession = await mongoose.startSession();
  try {
    return await callback(dbSession);
  } finally {
    await dbSession.endSession();
  }
};

const createRecord = (overrides = {}) =>
  withSession((dbSession) =>
    createPasswordResetToken(tokenData(overrides), dbSession),
  );

const requireTransactionSupport = (context) => {
  if (!supportsTransactions) {
    context.skip('password reset token transactions require a MongoDB replica set');
    return false;
  }
  return true;
};

before(async () => {
  await mongoose.connect(testUri, {
    dbName: databaseName,
    serverSelectionTimeoutMS: 2_000,
  });
  // Only the dedicated test database is ever cleared by this suite.
  await mongoose.connection.dropDatabase();
  await PasswordResetToken.init();
  const hello = await mongoose.connection.db.admin().command({ hello: 1 });
  supportsTransactions = Boolean(hello.setName);
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
});

afterEach(async () => {
  await PasswordResetToken.deleteMany({});
});

test('password reset policy uses validated defaults', () => {
  assert.equal(passwordResetConfig.validityMinutes, 15);
  assert.equal(passwordResetConfig.tokenSizeBytes, 32);
  assert.equal(passwordResetConfig.retentionDays, 7);
  assert.equal(Object.isFrozen(passwordResetConfig), true);
});

test('schema validates required fields and rejects invalid hashes, statuses, versions, and retention dates', async () => {
  const missingRequired = new PasswordResetToken({});
  await assert.rejects(() => missingRequired.validate(), (error) => {
    for (const field of [
      'userId',
      'email',
      'tokenHash',
      'securityVersion',
      'expiresAt',
      'purgeAt',
    ]) {
      assert.ok(error.errors[field], `expected ${field} validation error`);
    }
    return true;
  });

  for (const invalidData of [
    tokenData({ tokenHash: 'A'.repeat(64) }),
    tokenData({ status: 'pending' }),
    tokenData({ securityVersion: -1 }),
    tokenData({ securityVersion: 0.5 }),
    tokenData({
      expiresAt: new Date(),
      purgeAt: new Date(Date.now() - 1),
    }),
  ]) {
    await assert.rejects(
      () => new PasswordResetToken(invalidData).validate(),
    );
  }
});

test('repository creation defaults to active and exposes neither token hashes nor raw tokens', async () => {
  const data = tokenData();
  const created = await createRecord(data);
  const queried = await findPasswordResetTokenByHash(data.tokenHash);

  assert.equal(created.status, 'active');
  assert.equal('tokenHash' in created, false);
  assert.equal('tokenHash' in queried, false);
  assert.equal('rawToken' in created, false);
  assert.equal('passwordHash' in created, false);
  assert.equal('__v' in created, false);
});

test('rejects duplicate token hashes and credential material in repository input', async () => {
  const duplicateHash = makeHash('same synthetic hash input');
  await createRecord({ tokenHash: duplicateHash });
  await assert.rejects(
    () => createRecord({ tokenHash: duplicateHash }),
    (error) => error.code === 11000,
  );
  await assert.rejects(
    () =>
      withSession((dbSession) =>
        createPasswordResetToken(
          { ...tokenData(), rawToken: 'never-store-this' },
          dbSession,
        ),
      ),
    /unsupported sensitive fields/,
  );
});

test('consumes a valid token exactly once and rejects expired, used, and revoked tokens', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const active = await createRecord();
  const consumed = await withTransaction((dbSession) =>
    consumePasswordResetToken(active._id, dbSession),
  );
  assert.equal(consumed.status, 'used');
  assert.ok(consumed.usedAt instanceof Date);
  assert.equal(
    await withTransaction((dbSession) =>
      consumePasswordResetToken(active._id, dbSession),
    ),
    null,
  );

  const expired = await createRecord({
    expiresAt: new Date(Date.now() - 60_000),
    purgeAt: new Date(Date.now() + 7 * 86400000),
  });
  const used = await createRecord({
    status: 'used',
    usedAt: new Date(),
  });
  const revoked = await createRecord({
    status: 'revoked',
    revokedAt: new Date(),
  });

  for (const record of [expired, used, revoked]) {
    assert.equal(
      await withTransaction((dbSession) =>
        consumePasswordResetToken(record._id, dbSession),
      ),
      null,
    );
  }
});

test('concurrent consumers allow only one token transition', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const record = await createRecord();
  const results = await Promise.all(
    Array.from({ length: 10 }, () =>
      withTransaction((dbSession) =>
        consumePasswordResetToken(record._id, dbSession),
      ),
    ),
  );
  assert.equal(results.filter(Boolean).length, 1);
});

test('individual and user-wide revocation preserve other users tokens', async () => {
  const userId = new mongoose.Types.ObjectId();
  const otherUserId = new mongoose.Types.ObjectId();
  const one = await createRecord({ userId });
  const two = await createRecord({ userId });
  const other = await createRecord({ userId: otherUserId });

  const revoked = await withSession((dbSession) =>
    revokePasswordResetToken(one._id, dbSession),
  );
  assert.equal(revoked.status, 'revoked');
  assert.ok(revoked.revokedAt instanceof Date);

  const result = await withSession((dbSession) =>
    revokeUserPasswordResetTokens(userId, dbSession),
  );
  assert.equal(result.modifiedCount, 1);
  assert.equal(
    (await PasswordResetToken.findById(two._id)).status,
    'revoked',
  );
  assert.equal(
    (await PasswordResetToken.findById(other._id)).status,
    'active',
  );
});

test('aborting a transaction restores the token state', async (context) => {
  if (!requireTransactionSupport(context)) return;

  const record = await createRecord();
  const dbSession = await mongoose.startSession();
  try {
    dbSession.startTransaction();
    await consumePasswordResetToken(record._id, dbSession);
    await dbSession.abortTransaction();
  } finally {
    await dbSession.endSession();
  }

  assert.equal(
    (await PasswordResetToken.findById(record._id)).status,
    'active',
  );
});

test('requires a session for writes and an active transaction for consumption', async () => {
  await assert.rejects(
    () => createPasswordResetToken(tokenData()),
    /database session is required/,
  );
  await assert.rejects(
    () => consumePasswordResetToken(new mongoose.Types.ObjectId()),
    /database session is required/,
  );
  await assert.rejects(
    () => revokeUserPasswordResetTokens(new mongoose.Types.ObjectId()),
    /database session is required/,
  );
  await assert.rejects(
    () => revokePasswordResetToken(new mongoose.Types.ObjectId()),
    /database session is required/,
  );

  await withSession((dbSession) =>
    assert.rejects(
      () => consumePasswordResetToken(new mongoose.Types.ObjectId(), dbSession),
      /active transaction/,
    ),
  );
});

test('creates exactly one unique hash index, user/status index, and purgeAt TTL index', async () => {
  const indexes = await PasswordResetToken.collection
    .listIndexes()
    .toArray();
  const keyCount = (key) =>
    indexes.filter(
      (index) => JSON.stringify(index.key) === JSON.stringify(key),
    ).length;

  assert.equal(keyCount({ tokenHash: 1 }), 1);
  assert.equal(keyCount({ userId: 1, status: 1 }), 1);
  assert.equal(keyCount({ purgeAt: 1 }), 1);
  assert.equal(
    indexes.find((index) => index.key.tokenHash === 1)?.unique,
    true,
  );
  assert.equal(
    indexes.find((index) => index.key.purgeAt === 1)?.expireAfterSeconds,
    0,
  );
  assert.equal(keyCount({ expiresAt: 1 }), 0);
});
