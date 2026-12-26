import ApiError from '../utils/ApiError.js';

const trustedOrigins = new Set(
  (process.env.CORS_ORIGIN || 'http://localhost:5173')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
);

const validateOrigin = (req, _res, next) => {
  const origin = req.get('origin');

  if (!origin || !trustedOrigins.has(origin)) {
    return next(
      new ApiError(
        403,
        'Request origin is not allowed',
        'INVALID_ORIGIN',
      ),
    );
  }

  next();
};

export default validateOrigin;
