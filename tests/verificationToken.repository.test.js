import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import mongoose from 'mongoose';
import {
  after,
  afterEach,
  before,
  test,
} from 'node:test';

import verificationConfig from '../src/config/verification.config.js';
import VerificationToken from '../src/modules/verificationToken/verificationToken.model.js';
import {
  consumeVerificationToken,
  createVerificationToken,
  findVerificationTokenByHash,
  revokeUserVerificationTokens,
} from '../src/modules/verificationToken/verificationToken.repository.js';

const databaseName = 'authforge_verification_test';
const testUri =
  process.env.TEST_MONGODB_URI || 'mongodb://127.0.0.1:27017';
const userId = new mongoose.Types.ObjectId();

const makeHash = (value) =>
  createHash('sha256').update(value).digest('hex');

const tokenData = (overrides = {}) => {
  const expiresAt = new Date(Date.now() + 60_000);
  return {
    userId,
    email: '  Test.User@Example.Test ',
    tokenHash: makeHash(new mongoose.Types.ObjectId().toString()),
    expiresAt,
    purgeAt: new Date(expiresAt.getTime() + 7 * 24 * 60 * 60 * 1000),
    ...overrides,
  };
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
    createVerificationToken(tokenData(overrides), dbSession),
  );

before(async () => {
  await mongoose.connect(testUri, { dbName: databaseName });
  await mongoose.connection.dropDatabase();
  await VerificationToken.init();
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
});

afterEach(async () => {
  await VerificationToken.deleteMany({});
});

test('verification configuration is immutable and has expected lifetimes', () => {
  assert.equal(verificationConfig.validityMinutes, 30);
  assert.equal(verificationConfig.retentionDays, 7);
  assert.equal(verificationConfig.tokenSizeBytes, 32);
  assert.equal(Object.isFrozen(verificationConfig), true);
});

test('creates a normalized verification token record', async () => {
  const created = await createRecord();

  assert.equal(created.email, 'test.user@example.test');
  assert.equal(created.status, 'active');
  assert.equal('tokenHash' in created, false);
  assert.equal('__v' in created, false);
});

test('validates required fields, hash shape, status, and purge time', async () => {
  const missingRequired = new VerificationToken({});
  await assert.rejects(() => missingRequired.validate(), (error) => {
    for (const field of [
      'userId',
      'email',
      'tokenHash',
      'expiresAt',
      'purgeAt',
    ]) {
      assert.ok(error.errors[field], `expected ${field} validation error`);
    }
    return true;
  });

  const invalidHash = new VerificationToken(
    tokenData({ tokenHash: 'not-a-sha256-hash' }),
  );
  await assert.rejects(() => invalidHash.validate(), /tokenHash/);

  const invalidStatus = new VerificationToken(
    tokenData({ status: 'pending' }),
  );
  await assert.rejects(() => invalidStatus.validate(), /status/);

  const expiresAt = new Date();
  const invalidPurgeAt = new VerificationToken(
    tokenData({
      expiresAt,
      purgeAt: new Date(expiresAt.getTime() - 1),
    }),
  );
  await assert.rejects(() => invalidPurgeAt.validate(), /purgeAt/);
});

test('rejects duplicate hashes and refuses raw tokens', async () => {
  const duplicateHash = makeHash('duplicate');
  await createRecord({ tokenHash: duplicateHash });

  await assert.rejects(
    () => createRecord({ tokenHash: duplicateHash }),
    (error) => error.code === 11000,
  );
  await assert.rejects(
    () =>
      withSession((dbSession) =>
        createVerificationToken(
          { ...tokenData(), token: 'raw-verification-token' },
          dbSession,
        ),
      ),
    /only a token hash/,
  );
});

test('hides token hashes from queries and JSON serialization', async () => {
  const data = tokenData();
  const created = await withSession((dbSession) =>
    createVerificationToken(data, dbSession),
  );
  const loaded = await VerificationToken.findById(created._id);
  const foundByHash = await findVerificationTokenByHash(
    data.tokenHash,
  );
  const serialized = loaded.toJSON();

  assert.equal(foundByHash?._id.toString(), created._id.toString());
  assert.equal(loaded.tokenHash, undefined);
  assert.equal(foundByHash?.tokenHash, undefined);
  assert.equal('tokenHash' in serialized, false);
  assert.equal('__v' in serialized, false);
});

test('atomically consumes an active token only once', async () => {
  const created = await createRecord();
  const results = await Promise.all([
    withSession((dbSession) =>
      consumeVerificationToken(created._id, dbSession),
    ),
    withSession((dbSession) =>
      consumeVerificationToken(created._id, dbSession),
    ),
  ]);
  const consumed = results.filter(Boolean);

  assert.equal(consumed.length, 1);
  assert.equal(consumed[0].status, 'used');
  assert.ok(consumed[0].usedAt instanceof Date);
});

test('rejects expired, consumed, and revoked tokens', async () => {
  const expiredAt = new Date(Date.now() - 60_000);
  const expired = await createRecord({
    expiresAt: expiredAt,
    purgeAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
  });
  const used = await createRecord({ status: 'used', usedAt: new Date() });
  const revoked = await createRecord({
    status: 'revoked',
    revokedAt: new Date(),
  });

  for (const record of [expired, used, revoked]) {
    const result = await withSession((dbSession) =>
      consumeVerificationToken(record._id, dbSession),
    );
    assert.equal(result, null);
  }
});

test('revokes active records while preserving historical records', async () => {
  const activeOne = await createRecord();
  const activeTwo = await createRecord();
  const alreadyUsed = await createRecord({
    status: 'used',
    usedAt: new Date(),
  });

  const result = await withSession((dbSession) =>
    revokeUserVerificationTokens(userId, dbSession),
  );

  assert.equal(result.modifiedCount, 2);
  const records = await VerificationToken.find({
    _id: { $in: [activeOne._id, activeTwo._id, alreadyUsed._id] },
  }).sort({ status: 1 });
  assert.equal(records.filter((record) => record.status === 'revoked').length, 2);
  assert.equal(
    records.find((record) => record._id.equals(alreadyUsed._id)).status,
    'used',
  );
  assert.ok(records.filter((record) => record.status === 'revoked').every(
    (record) => record.revokedAt instanceof Date,
  ));
});

test('requires a database session for transactional writes', async () => {
  await assert.rejects(
    () => createVerificationToken(tokenData()),
    /database session is required/,
  );
  await assert.rejects(
    () => consumeVerificationToken(new mongoose.Types.ObjectId()),
    /database session is required/,
  );
  await assert.rejects(
    () => revokeUserVerificationTokens(userId),
    /database session is required/,
  );
});

test('supports rollback when MongoDB transactions are available', async (t) => {
  const hello = await mongoose.connection.db.admin().command({ hello: 1 });
  if (!hello.setName) {
    t.skip('transaction rollback requires a MongoDB replica set');
    return;
  }

  const session = await mongoose.startSession();
  const data = tokenData();
  try {
    session.startTransaction();
    const created = await createVerificationToken(data, session);
    await session.abortTransaction();

    assert.equal(
      await VerificationToken.exists({ _id: created._id }),
      null,
    );
  } finally {
    await session.endSession();
  }
});

test('creates each required index once and uses purgeAt for TTL cleanup', async () => {
  const indexes = await VerificationToken.collection.listIndexes().toArray();
  const keyCount = (key) =>
    indexes.filter(
      (index) => JSON.stringify(index.key) === JSON.stringify(key),
    )
      .length;

  assert.equal(keyCount({ tokenHash: 1 }), 1);
  assert.equal(keyCount({ userId: 1, status: 1 }), 1);
  assert.equal(keyCount({ purgeAt: 1 }), 1);
  assert.deepEqual(
    indexes.find((index) => index.key.purgeAt === 1)?.expireAfterSeconds,
    0,
  );
  assert.equal(keyCount({ expiresAt: 1 }), 0);
  assert.equal(indexes.find((index) => index.key.tokenHash === 1)?.unique, true);
});
