import assert from 'node:assert/strict';
import mongoose from 'mongoose';
import {
  after,
  afterEach,
  before,
  test,
} from 'node:test';

import verificationConfig from '../src/config/verification.config.js';
import User from '../src/modules/user/user.model.js';
import VerificationToken from '../src/modules/verificationToken/verificationToken.model.js';
import {
  calculateVerificationTokenDates,
  generateVerificationToken,
  hashVerificationToken,
  issueVerificationToken,
} from '../src/modules/verificationToken/verificationToken.service.js';
import { buildVerificationUrl } from '../src/utils/verificationUrl.utils.js';

const databaseName = 'authforge_verification_issuance_test';
const testUri =
  process.env.TEST_MONGODB_URI || 'mongodb://127.0.0.1:27017';
const frontendEnvironmentKeys = [
  'NODE_ENV',
  'FRONTEND_URL',
  'SMTP_HOST',
  'SMTP_PORT',
  'SMTP_SECURE',
  'SMTP_USER',
  'SMTP_PASSWORD',
  'EMAIL_FROM_NAME',
  'EMAIL_FROM_ADDRESS',
];
let supportsTransactions = false;

const withFrontendConfig = async (
  { frontendUrl, nodeEnv = 'development' },
  callback,
) => {
  const previous = Object.fromEntries(
    frontendEnvironmentKeys.map((key) => [key, process.env[key]]),
  );
  process.env.NODE_ENV = nodeEnv;
  process.env.FRONTEND_URL = frontendUrl;
  for (const key of frontendEnvironmentKeys.slice(2)) {
    process.env[key] = '';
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
    fullName: 'Verification Test User',
    email: `test-${new mongoose.Types.ObjectId()}@example.test`,
    ...overrides,
  });

const requireTransactionSupport = (context) => {
  if (!supportsTransactions) {
    context.skip('issuance transactions require a MongoDB replica set');
    return false;
  }
  return true;
};

before(async () => {
  await mongoose.connect(testUri, { dbName: databaseName });
  await mongoose.connection.dropDatabase();
  await User.init();
  await VerificationToken.init();
  const hello = await mongoose.connection.db.admin().command({ hello: 1 });
  supportsTransactions = Boolean(hello.setName);
});

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
});

afterEach(async () => {
  await VerificationToken.deleteMany({});
  await User.deleteMany({});
});

test('generates independent 256-bit base64url tokens and stable SHA-256 hashes', () => {
  const first = generateVerificationToken();
  const second = generateVerificationToken();
  const decoded = Buffer.from(first.rawToken, 'base64url');

  assert.equal(verificationConfig.tokenSizeBytes, 32);
  assert.equal(decoded.length, 32);
  assert.equal(first.rawToken.length, 43);
  assert.match(first.rawToken, /^[A-Za-z0-9_-]{43}$/);
  assert.match(first.tokenHash, /^[a-f0-9]{64}$/);
  assert.notEqual(first.rawToken, second.rawToken);
  assert.equal(hashVerificationToken(first.rawToken), first.tokenHash);
  assert.equal(
    hashVerificationToken(first.rawToken),
    hashVerificationToken(first.rawToken),
  );
});

test('calculates expiration and retention from shared configuration', () => {
  const issuedAt = new Date('2026-12-30T12:00:00.000Z');
  const { expiresAt, purgeAt } = calculateVerificationTokenDates(issuedAt);

  assert.equal(
    expiresAt.getTime() - issuedAt.getTime(),
    verificationConfig.validityMinutes * 60 * 1000,
  );
  assert.equal(
    purgeAt.getTime() - expiresAt.getTime(),
    verificationConfig.retentionDays * 24 * 60 * 60 * 1000,
  );
});

test('builds a trusted verification URL using URL query encoding', async () => {
  const generated = generateVerificationToken();

  await withFrontendConfig(
    { frontendUrl: 'http://localhost:5173/' },
    async () => {
      const url = new URL(buildVerificationUrl(generated.rawToken));

      assert.equal(url.origin, 'http://localhost:5173');
      assert.equal(url.pathname, '/verify-email');
      assert.equal(url.searchParams.get('token'), generated.rawToken);
      assert.deepEqual([...url.searchParams.keys()], ['token']);
    },
  );
});

test('rejects invalid frontend URL and production HTTP URLs', async () => {
  await withFrontendConfig(
    { frontendUrl: 'not a URL' },
    async () => {
      assert.throws(
        () => buildVerificationUrl(generateVerificationToken().rawToken),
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
        () => buildVerificationUrl(generateVerificationToken().rawToken),
        /HTTPS/,
      );
    },
  );
});

test('issues a pending account token and stores only its hash', async (context) => {
  if (!requireTransactionSupport(context)) return;

  await withFrontendConfig(
    { frontendUrl: 'http://localhost:5173' },
    async () => {
      const user = await createUser({ email: ' Pending.User@Example.Test ' });
      const startedAt = Date.now();
      const issued = await issueVerificationToken(user._id);
      const finishedAt = Date.now();
      const stored = await VerificationToken.collection.findOne({
        userId: user._id,
      });

      assert.deepEqual(
        Object.keys(issued).sort(),
        ['email', 'expiresAt', 'rawToken', 'verificationUrl'].sort(),
      );
      assert.equal(issued.email, 'pending.user@example.test');
      assert.equal(
        new URL(issued.verificationUrl).searchParams.get('token'),
        issued.rawToken,
      );
      assert.ok(issued.expiresAt instanceof Date);
      assert.ok(
        issued.expiresAt.getTime() -
          verificationConfig.validityMinutes * 60 * 1000 >=
          startedAt,
      );
      assert.ok(
        issued.expiresAt.getTime() -
          verificationConfig.validityMinutes * 60 * 1000 <=
          finishedAt,
      );
      assert.equal(
        stored.purgeAt.getTime() - stored.expiresAt.getTime(),
        verificationConfig.retentionDays * 24 * 60 * 60 * 1000,
      );
      assert.equal(stored.tokenHash, hashVerificationToken(issued.rawToken));
      assert.equal('rawToken' in stored, false);
      assert.equal(stored.email, issued.email);
      assert.equal(stored.status, 'active');
      assert.equal(stored.expiresAt.getTime(), issued.expiresAt.getTime());
      assert.equal('tokenHash' in issued, false);
      assert.equal(
        'verificationIssuanceVersion' in user.toJSON(),
        false,
      );
    },
  );
});

test('rejects missing, verified, suspended, and disabled accounts', async (context) => {
  if (!requireTransactionSupport(context)) return;

  await withFrontendConfig(
    { frontendUrl: 'https://authforge.example.test' },
    async () => {
      const existing = await createUser();
      const verified = await createUser({
        emailVerifiedAt: new Date(),
      });
      const suspended = await createUser({ status: 'suspended' });
      const disabled = await createUser({ status: 'disabled' });

      for (const userId of [
        new mongoose.Types.ObjectId(),
        verified._id,
        suspended._id,
        disabled._id,
      ]) {
        await assert.rejects(
          () => issueVerificationToken(userId),
          (error) => error.code === 'VERIFICATION_NOT_AVAILABLE',
        );
      }

      assert.equal(existing.status, 'pending');
    },
  );
});

test('revokes previous tokens and keeps only one active under concurrency', async (context) => {
  if (!requireTransactionSupport(context)) return;

  await withFrontendConfig(
    { frontendUrl: 'https://authforge.example.test' },
    async () => {
      const user = await createUser();
      await issueVerificationToken(user._id);
      await issueVerificationToken(user._id);

      const rotated = await VerificationToken.find({ userId: user._id })
        .sort({ createdAt: 1 })
        .lean();
      assert.deepEqual(
        rotated.map((record) => record.status),
        ['revoked', 'active'],
      );

      await Promise.all([
        issueVerificationToken(user._id),
        issueVerificationToken(user._id),
      ]);
      assert.equal(
        await VerificationToken.countDocuments({
          userId: user._id,
          status: 'active',
        }),
        1,
      );
    },
  );
});

test('replacement failure rolls back revocation of the previous token', async (context) => {
  if (!requireTransactionSupport(context)) return;

  await withFrontendConfig(
    { frontendUrl: 'https://authforge.example.test' },
    async () => {
      const user = await createUser();
      const originalIssue = await issueVerificationToken(user._id);
      const originalCreate = VerificationToken.create;

      VerificationToken.create = async () => {
        throw new Error('simulated verification record insert failure');
      };

      try {
        await assert.rejects(
          () => issueVerificationToken(user._id),
          /simulated verification record insert failure/,
        );
      } finally {
        VerificationToken.create = originalCreate;
      }

      const active = await VerificationToken.find({
        userId: user._id,
        status: 'active',
      }).lean();
      const retained = await VerificationToken.collection.findOne({
        userId: user._id,
      });

      assert.equal(active.length, 1);
      assert.equal(
        retained.tokenHash,
        hashVerificationToken(originalIssue.rawToken),
      );
    },
  );
});
