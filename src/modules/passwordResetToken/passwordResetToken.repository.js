import PasswordResetToken from './passwordResetToken.model.js';

const requireDbSession = (dbSession) => {
  if (!dbSession) {
    throw new TypeError('A database session is required for this write');
  }
};

const requireTransaction = (dbSession) => {
  requireDbSession(dbSession);
  if (!dbSession.inTransaction()) {
    throw new TypeError('Token consumption requires an active transaction');
  }
};

const allowedTokenFields = [
  'userId',
  'email',
  'tokenHash',
  'securityVersion',
  'status',
  'expiresAt',
  'usedAt',
  'revokedAt',
  'purgeAt',
];

export const createPasswordResetToken = async (tokenData, dbSession) => {
  requireDbSession(dbSession);
  if (
    !tokenData ||
    typeof tokenData !== 'object' ||
    ['token', 'rawToken', 'password', 'passwordHash'].some((field) =>
      Object.hasOwn(tokenData, field),
    )
  ) {
    throw new TypeError(
      'Password reset token data contains unsupported sensitive fields',
    );
  }

  const safeTokenData = Object.fromEntries(
    allowedTokenFields
      .filter((field) => Object.hasOwn(tokenData, field))
      .map((field) => [field, tokenData[field]]),
  );
  const [created] = await PasswordResetToken.create(
    [safeTokenData],
    { session: dbSession },
  );

  return created.toJSON();
};

export const findPasswordResetTokenByHash = async (
  tokenHash,
  dbSession = null,
) => {
  return await PasswordResetToken.findOne({ tokenHash })
    .session(dbSession)
    .lean();
};

export const consumePasswordResetToken = async (tokenId, dbSession) => {
  requireTransaction(dbSession);
  return await PasswordResetToken.findOneAndUpdate(
    {
      _id: tokenId,
      status: 'active',
      expiresAt: { $gt: new Date() },
    },
    {
      $set: {
        status: 'used',
        usedAt: new Date(),
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
      session: dbSession,
    },
  );
};

export const revokeUserPasswordResetTokens = async (
  userId,
  dbSession,
) => {
  requireDbSession(dbSession);
  return await PasswordResetToken.updateMany(
    {
      userId,
      status: 'active',
    },
    {
      $set: {
        status: 'revoked',
        revokedAt: new Date(),
      },
    },
    { session: dbSession },
  );
};

export const revokePasswordResetToken = async (tokenId, dbSession) => {
  requireDbSession(dbSession);
  return await PasswordResetToken.findOneAndUpdate(
    {
      _id: tokenId,
      status: 'active',
    },
    {
      $set: {
        status: 'revoked',
        revokedAt: new Date(),
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
      session: dbSession,
    },
  );
};

export default {
  createPasswordResetToken,
  findPasswordResetTokenByHash,
  consumePasswordResetToken,
  revokeUserPasswordResetTokens,
  revokePasswordResetToken,
};
