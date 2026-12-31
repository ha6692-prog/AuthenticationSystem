import { Router } from 'express';

import {
  login,
  refresh,
  register,
  verifyEmailController,
} from './auth.controller.js';
import {
  loginSchema,
  registerSchema,
  verifyEmailSchema,
} from './auth.validation.js';
import validate from '../../middlewares/validate.middleware.js';
import validateOrigin from '../../middlewares/csrf.middleware.js';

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
  '/login',
  validateOrigin,
  validate(loginSchema),
  login,
);
router.post('/refresh', validateOrigin, refresh);

export default router;
