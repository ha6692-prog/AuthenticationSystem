import { Router } from 'express';

import {
  login,
  refresh,
  register,
  resendVerificationController,
  verifyEmailController,
} from './auth.controller.js';
import {
  loginSchema,
  registerSchema,
  resendVerificationSchema,
  verifyEmailSchema,
} from './auth.validation.js';
import validate from '../../middlewares/validate.middleware.js';
import validateOrigin from '../../middlewares/csrf.middleware.js';
import resendVerificationRateLimit from './resendVerificationRateLimit.middleware.js';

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
  '/login',
  validateOrigin,
  validate(loginSchema),
  login,
);
router.post('/refresh', validateOrigin, refresh);

export default router;
