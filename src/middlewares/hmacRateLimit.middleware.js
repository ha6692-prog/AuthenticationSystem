import { createHmac } from 'node:crypto';

import logger from '../config/logger.js';
import rateLimitConfig from '../config/rateLimit.config.js';
import ApiError from '../utils/ApiError.js';
import asyncHandler from '../utils/asyncHandler.js';
import { incrementFixedWindowCounter } from '../modules/rateLimit/rateLimit.repository.js';

const hashIdentifier = (scope, identifier) => {
  const secret = process.env.AUTH_RATE_LIMIT_HMAC_SECRET;
  if (
    typeof secret !== 'string' ||
    Buffer.byteLength(secret, 'utf8') < 32
  ) {
    throw new Error('Rate-limit HMAC secret is not configured');
  }

  return createHmac('sha256', secret)
    .update(`${scope}\0${identifier}`)
    .digest('hex');
};

const createHmacRateLimit = ({
  getCounters,
  message,
  code,
  logMessage,
}) =>
  asyncHandler(async (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    let counters;
    let limits;

    try {
      if (
        !Number.isSafeInteger(rateLimitConfig.windowMilliseconds) ||
        rateLimitConfig.windowMilliseconds <= 0
      ) {
        throw new Error('Rate-limit window configuration is invalid');
      }

      limits = getCounters(req);
      if (
        limits.some(
          ({ identifier, limit }) =>
            typeof identifier !== 'string' ||
            !Number.isSafeInteger(limit) ||
            limit <= 0,
        )
      ) {
        throw new Error('Rate-limit policy configuration is invalid');
      }

      counters = await Promise.all(
        limits.map(({ scope, identifier }) =>
          incrementFixedWindowCounter({
            scope,
            keyHash: hashIdentifier(scope, identifier),
            windowMilliseconds: rateLimitConfig.windowMilliseconds,
          }),
        ),
      );
    } catch (error) {
      logger.warn(
        {
          errorName: error instanceof Error ? error.name : typeof error,
        },
        logMessage,
      );
      return next(
        new ApiError(
          503,
          'Request could not be processed',
          'RATE_LIMITER_UNAVAILABLE',
        ),
      );
    }

    const exceeded = counters
      .map((counter, index) => ({
        ...counter,
        limit: limits[index].limit,
      }))
      .filter((counter) => counter.count > counter.limit);

    if (exceeded.length > 0) {
      const retryAfterSeconds = Math.max(
        1,
        ...exceeded.map((counter) =>
          Math.ceil((counter.resetAt.getTime() - Date.now()) / 1000),
        ),
      );
      res.setHeader('Retry-After', String(retryAfterSeconds));
      return next(new ApiError(429, message, code));
    }

    return next();
  });

export default createHmacRateLimit;
