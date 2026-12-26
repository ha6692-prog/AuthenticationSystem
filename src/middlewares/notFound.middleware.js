import ApiError from '../utils/ApiError.js';

const notFound = (_req, _res, next) => {
  next(
    new ApiError(
      404,
      'Requested endpoint does not exist',
      'ROUTE_NOT_FOUND',
    ),
  );
};

export default notFound;
