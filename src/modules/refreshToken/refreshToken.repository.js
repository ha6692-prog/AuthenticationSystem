import RefreshToken from './refreshToken.model.js';

export const findRefreshTokenByHash = async (tokenHash, dbSession = null) => {
  return await RefreshToken.findOne({ tokenHash })
    .session(dbSession)
    .lean();
};

export const consumeRefreshToken = async (tokenId, dbSession) => {
  const now = new Date();

  return await RefreshToken.findOneAndUpdate(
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
      new: true,
      session: dbSession,
    },
  );
};

export const createRefreshToken = async (tokenData, dbSession = null) => {
  if (!dbSession) {
    return await RefreshToken.create(tokenData);
  }

  const [refreshToken] = await RefreshToken.create(
    [tokenData],
    { session: dbSession },
  );

  return refreshToken;
};

export const createRefreshTokenRecord = createRefreshToken;

export const linkReplacementToken = async (
  oldTokenId,
  newTokenId,
  dbSession,
) => {
  return await RefreshToken.updateOne(
    {
      _id: oldTokenId,
      status: 'used',
      replacedByTokenId: null,
    },
    {
      $set: {
        replacedByTokenId: newTokenId,
      },
    },
    {
      session: dbSession,
    },
  );
};

export const deleteRefreshTokensBySessionId = async (sessionId) => {
  return await RefreshToken.deleteMany({ sessionId });
};
