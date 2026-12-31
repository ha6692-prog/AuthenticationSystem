import { Router } from 'express';

import {
  login,
  refresh,
  register,
  forgotPasswordController,
  resendVerificationController,
  verifyEmailController,
} from './auth.controller.js';
import {
  loginSchema,
  forgotPasswordSchema,
  registerSchema,
  resendVerificationSchema,
  verifyEmailSchema,
} from './auth.validation.js';
import validate from '../../middlewares/validate.middleware.js';
import validateOrigin from '../../middlewares/csrf.middleware.js';
import resendVerificationRateLimit from './resendVerificationRateLimit.middleware.js';
import forgotPasswordRateLimit from './forgotPasswordRateLimit.middleware.js';

const router = Router();

router.post(
  '/register',
  validateOrigin,
  validate(registerSchema),
  register,
);
router.post(
  '/verify-email',
  validateOrigin,
  validate(verifyEmailSchema),
  verifyEmailController,
);
router.post(
  '/resend-verification',
  validateOrigin,
  validate(resendVerificationSchema),
  resendVerificationRateLimit,
  resendVerificationController,
);
router.post(
  '/forgot-password',
  validateOrigin,
  validate(forgotPasswordSchema),
  forgotPasswordRateLimit,
  forgotPasswordController,
);
router.post(
  '/login',
  validateOrigin,
  validate(loginSchema),
  login,
);
router.post('/refresh', validateOrigin, refresh);

export default router;
