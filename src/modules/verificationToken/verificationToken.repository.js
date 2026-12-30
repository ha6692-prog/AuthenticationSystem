import VerificationToken from './verificationToken.model.js';

const requireDbSession = (dbSession) => {
  // Pass one session through each write so callers can group changes transactionally.
  if (!dbSession) {
    throw new TypeError('A database session is required for this write');
  }
};

const allowedTokenFields = [
  'userId',
  'email',
  'tokenHash',
  'status',
  'expiresAt',
  'usedAt',
  'revokedAt',
  'purgeAt',
];

export const createVerificationToken = async (tokenData, dbSession) => {
  requireDbSession(dbSession);
  if (
    !tokenData ||
    typeof tokenData !== 'object' ||
    'token' in tokenData ||
    'rawToken' in tokenData
  ) {
    throw new TypeError('Verification token data must contain only a token hash');
  }

  const safeTokenData = Object.fromEntries(
    allowedTokenFields
      .filter((field) => Object.hasOwn(tokenData, field))
      .map((field) => [field, tokenData[field]]),
  );
  const [verificationToken] = await VerificationToken.create(
    [safeTokenData],
    { session: dbSession },
  );

  return verificationToken.toJSON();
};

export const findVerificationTokenByHash = async (
  tokenHash,
  dbSession = null,
) => {
  return await VerificationToken.findOne({ tokenHash })
    .session(dbSession)
    .lean();
};

export const consumeVerificationToken = async (tokenId, dbSession) => {
  requireDbSession(dbSession);
  const now = new Date();

  return await VerificationToken.findOneAndUpdate(
    {
      _id: tokenId,
      status: 'active',
      expiresAt: { $gt: now },
    },
    {
      $set: {
        status: 'used',
        usedAt: now,
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
      session: dbSession,
    },
  );
};

export const revokeUserVerificationTokens = async (userId, dbSession) => {
  requireDbSession(dbSession);
  return await VerificationToken.updateMany(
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
    {
      session: dbSession,
    },
  );
};
