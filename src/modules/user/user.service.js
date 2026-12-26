import ApiError from '../../utils/ApiError.js';

export const getCurrentUser = (user) => {
  if (!user) {
    throw new ApiError(
      401,
      'Authentication required',
      'AUTHENTICATION_REQUIRED',
    );
  }

  return {
    id: user.id,
    fullName: user.fullName,
    email: user.email,
    avatar: user.avatar,
    emailVerifiedAt: user.emailVerifiedAt,
  };
};
