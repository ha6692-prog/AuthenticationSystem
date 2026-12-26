import ApiError from '../utils/ApiError.js';

const errorHandler = (err, req, res, next) => {
  if (res.headersSent) {
    return next(err);
  }

  let error = err;

  if (err.code === 11000) {
    error = new ApiError(
      409,
      'Resource already exists',
      'DUPLICATE_RESOURCE',
    );
  } else if (err.name === 'CastError') {
    error = new ApiError(
      400,
      'Invalid resource identifier',
      'INVALID_ID',
    );
  } else if (err.name === 'ValidationError') {
    error = new ApiError(400, 'Validation failed', 'VALIDATION_ERROR');
  } else if (err.type === 'entity.parse.failed') {
    error = new ApiError(400, 'Invalid JSON request', 'INVALID_JSON');
  } else if (err.type === 'entity.too.large') {
    error = new ApiError(413, 'Request body is too large', 'PAYLOAD_TOO_LARGE');
  } else if (!(err instanceof ApiError)) {
    error = new ApiError(500, 'Internal server error', 'INTERNAL_ERROR');
  }

  if (error.statusCode >= 500) {
    req.log?.error({
      errorName: err.name,
      errorCode: err.code,
      statusCode: error.statusCode,
    }, 'Request processing failed');
  }

  return res.status(error.statusCode).json({
    success: false,
    statusCode: error.statusCode,
    message: error.message,
    code: error.code,
    errors: error.errors,
    requestId: req.id,
  });
};

export default errorHandler;
