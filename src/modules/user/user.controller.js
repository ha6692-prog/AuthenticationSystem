import asyncHandler from '../../utils/asyncHandler.js';
import ApiResponse from '../../utils/ApiResponse.js';
import { getCurrentUser } from './user.service.js';

export const getMe = asyncHandler(async (req, res) => {
  const user = getCurrentUser(req.user);

  res.setHeader('Cache-Control', 'no-store');

  return res
    .status(200)
    .json(new ApiResponse(200, user, 'User profile retrieved successfully'));
});
