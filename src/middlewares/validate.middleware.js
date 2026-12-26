import ApiError from '../utils/ApiError.js';

const validate = (schema, source = 'body') => {
  return (req, _res, next) => {
    const result = schema.safeParse(req[source]);

    if (!result.success) {
      const errors = result.error.issues.map((issue) => ({
        field: issue.path.join('.'),
        message: issue.message,
      }));

      return next(
        new ApiError(
          400,
          'Request validation failed',
          'VALIDATION_ERROR',
          errors,
        ),
      );
    }

    req.validated = req.validated || {};
    req.validated[source] = result.data;

    next();
  };
};

export default validate;
