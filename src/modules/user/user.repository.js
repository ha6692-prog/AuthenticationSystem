import User from './user.model.js';

export const findUserByEmail = async (email) => {
  return await User.findOne({ email });
};

export const findUserByEmailWithPasswordHash = async (email) => {
  return await User.findOne({ email }).select('+passwordHash');
};

export const createUser = async (userData) => {
  return await User.create(userData);
};

export const findUserById = async (userId) => {
  return await User.findById(userId);
};

export const findUserForAuthentication = async (userId) => {
  return await User.findById(userId)
    .select(
      '_id fullName email avatar status emailVerifiedAt securityVersion',
    )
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
