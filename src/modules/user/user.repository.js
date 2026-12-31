import User from './user.model.js';

export const findUserByEmail = async (email) => {
  return await User.findOne({ email });
};

export const findUserByEmailWithPasswordHash = async (email) => {
  return await User.findOne({ email }).select('+passwordHash');
};

export const createUser = async (userData, dbSession = null) => {
  if (!dbSession) {
    return await User.create(userData);
  }

  const [user] = await User.create([userData], { session: dbSession });
  return user;
};

export const findUserById = async (userId) => {
  return await User.findById(userId);
};

export const findUserForPasswordReset = async (userId, dbSession) => {
  return await User.findById(userId)
    .select('_id email status emailVerifiedAt securityVersion +passwordHash')
    .session(dbSession)
    .lean();
};

export const claimUserForPasswordReset = async (
  {
    userId,
    email,
    securityVersion,
    passwordHash,
    cooldownSeconds = 0,
  },
  dbSession,
) => {
  if (!dbSession?.inTransaction()) {
    throw new TypeError(
      'Password reset issuance requires an active database transaction',
    );
  }

  const issuedAt = new Date();
  const filter = {
    _id: userId,
    email,
    status: 'active',
    emailVerifiedAt: { $ne: null },
    securityVersion,
    passwordHash,
  };

  if (cooldownSeconds > 0) {
    filter.$or = [
      { lastPasswordResetIssuedAt: null },
      {
        lastPasswordResetIssuedAt: {
          $lte: new Date(issuedAt.getTime() - cooldownSeconds * 1000),
        },
      },
    ];
  }

  // This dedicated write serializes issuance with other account security changes.
  return await User.findOneAndUpdate(
    filter,
    {
      $set: {
        lastPasswordResetIssuedAt: issuedAt,
      },
      $inc: {
        passwordResetIssuanceVersion: 1,
      },
    },
    {
      returnDocument: 'after',
      session: dbSession,
    },
  )
    .select('_id email status emailVerifiedAt securityVersion')
    .lean();
};

export const findUserForAuthentication = async (userId) => {
  return await User.findById(userId)
    .select(
      '_id fullName email avatar status emailVerifiedAt securityVersion',
    )
    .lean();
};

export const claimPendingUserForVerification = async (
  userId,
  dbSession,
  { cooldownSeconds = 0 } = {},
) => {
  if (!dbSession) {
    throw new TypeError('A database session is required for verification issuance');
  }

  const issuedAt = new Date();
  const filter = {
    _id: userId,
    status: 'pending',
    emailVerifiedAt: null,
  };

  if (cooldownSeconds > 0) {
    filter.$or = [
      { lastVerificationIssuedAt: null },
      {
        lastVerificationIssuedAt: {
          $lte: new Date(issuedAt.getTime() - cooldownSeconds * 1000),
        },
      },
    ];
  }

  // Changing this dedicated field serializes concurrent issuance transactions.
  return await User.findOneAndUpdate(
    filter,
    {
      $set: { lastVerificationIssuedAt: issuedAt },
      $inc: {
        verificationIssuanceVersion: 1,
      },
    },
    {
      returnDocument: 'after',
      session: dbSession,
    },
  )
    .select('_id email status emailVerifiedAt')
    .lean();
};

export const findUserForVerification = async (userId, dbSession) => {
  return await User.findById(userId)
    .select('_id email status emailVerifiedAt')
    .session(dbSession)
    .lean();
};

export const activateUserForVerification = async (
  userId,
  email,
  dbSession,
) => {
  if (!dbSession?.inTransaction()) {
    throw new TypeError(
      'Account activation requires an active database transaction',
    );
  }

  // Sharing this write with token issuance serializes both operations.
  return await User.findOneAndUpdate(
    {
      _id: userId,
      email,
      status: 'pending',
      emailVerifiedAt: null,
    },
    {
      $set: {
        status: 'active',
        emailVerifiedAt: new Date(),
      },
      $inc: {
        verificationIssuanceVersion: 1,
      },
    },
    {
      returnDocument: 'after',
      runValidators: true,
      session: dbSession,
    },
  )
    .select('_id email status emailVerifiedAt')
    .lean();
};

export const confirmUserForRefresh = async (
  userId,
  securityVersion,
  dbSession,
) => {
  return await User.findOneAndUpdate(
    {
      _id: userId,
      securityVersion,
      status: 'active',
      emailVerifiedAt: { $ne: null },
    },
    {
      $set: {
        lastTokenRefreshAt: new Date(),
      },
    },
    {
      new: true,
      session: dbSession,
    },
  );
};
