import 'dotenv/config';

import mongoose from 'mongoose';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

import connectDB from '../src/db/index.js';
import User from '../src/modules/user/user.model.js';
import Session from '../src/modules/session/session.model.js';
import RefreshToken from '../src/modules/refreshToken/refreshToken.model.js';
import { generateRefreshToken } from '../src/modules/auth/token.service.js';

let userId;
let sessionId;

const testSessionModels = async () => {
  try {
    await connectDB();

    await User.init();
    await Session.init();
    await RefreshToken.init();

    const user = await User.create({
      fullName: 'Session Test User',
      email: `test-${randomUUID()}@example.com`,
    });

    userId = user._id;

    const familyId = randomUUID();
    const now = Date.now();
    const DAY = 24 * 60 * 60 * 1000;

    const session = await Session.create({
      userId,
      familyId,
      securityVersion: 0,
      idleExpiresAt: new Date(now + DAY),
      expiresAt: new Date(now + 7 * DAY),
      purgeAt: new Date(now + 37 * DAY),
    });

    sessionId = session._id;
    assert.equal(session.status, 'active');
    console.log('Session creation: passed');

    const refresh = generateRefreshToken();
    const token = await RefreshToken.create({
      sessionId,
      familyId,
      tokenHash: refresh.tokenHash,
      expiresAt: new Date(
        Math.min(
          refresh.expiresAt.getTime(),
          session.expiresAt.getTime(),
        ),
      ),
      purgeAt: session.purgeAt,
    });

    assert.equal(token.status, 'active');
    console.log('Refresh token creation: passed');

    const savedToken = await RefreshToken.findById(token._id);
    assert.equal(savedToken.tokenHash, undefined);
    assert.equal(token.toJSON().tokenHash, undefined);
    console.log('Token hash protection: passed');

    const secondRefresh = generateRefreshToken();

    await assert.rejects(
      () =>
        RefreshToken.create({
          sessionId,
          familyId,
          tokenHash: secondRefresh.tokenHash,
          expiresAt: token.expiresAt,
          purgeAt: session.purgeAt,
        }),
      (error) => error.code === 11000,
    );

    console.log('Single active token constraint: passed');

    await RefreshToken.updateOne(
      { _id: token._id },
      {
        $set: {
          status: 'used',
          usedAt: new Date(),
        },
      },
    );

    const replacement = await RefreshToken.create({
      sessionId,
      familyId,
      tokenHash: secondRefresh.tokenHash,
      parentTokenId: token._id,
      expiresAt: token.expiresAt,
      purgeAt: session.purgeAt,
    });

    await RefreshToken.updateOne(
      { _id: token._id },
      {
        $set: {
          replacedByTokenId: replacement._id,
        },
      },
    );

    assert.equal(replacement.status, 'active');
    console.log('Token family relationship: passed');

    const activeCount = await RefreshToken.countDocuments({
      familyId,
      status: 'active',
    });

    assert.equal(activeCount, 1);
    console.log('Active token count: passed');
    console.log('\nAll session model tests passed');
  } catch (error) {
    console.error('Test failed:', error.message);
    process.exitCode = 1;
  } finally {
    try {
      if (sessionId) {
        await RefreshToken.deleteMany({ sessionId });
        await Session.deleteOne({ _id: sessionId });
      }

      if (userId) {
        await User.deleteOne({ _id: userId });
      }

      console.log('Temporary test records deleted');
    } finally {
      await mongoose.disconnect();
    }
  }
};

testSessionModels();
