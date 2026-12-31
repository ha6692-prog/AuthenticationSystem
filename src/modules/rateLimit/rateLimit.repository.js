import RateLimit from './rateLimit.model.js';

export const incrementFixedWindowCounter = async ({
  scope,
  keyHash,
  now = new Date(),
  windowMilliseconds,
}) => {
  const windowStartTime =
    Math.floor(now.getTime() / windowMilliseconds) * windowMilliseconds;
  const windowStart = new Date(windowStartTime);
  const resetAt = new Date(windowStartTime + windowMilliseconds);
  const filter = { scope, keyHash, windowStart };

  try {
    const counter = await RateLimit.findOneAndUpdate(
      filter,
      {
        $inc: { count: 1 },
        $setOnInsert: { expiresAt: resetAt },
      },
      {
        upsert: true,
        returnDocument: 'after',
      },
    ).lean();

    return { count: counter.count, resetAt };
  } catch (error) {
    // Concurrent first requests can race to upsert the same unique window.
    if (error.code !== 11000) {
      throw error;
    }

    const counter = await RateLimit.findOneAndUpdate(
      filter,
      { $inc: { count: 1 } },
      { returnDocument: 'after' },
    ).lean();

    if (!counter) {
      throw error;
    }

    return { count: counter.count, resetAt };
  }
};
