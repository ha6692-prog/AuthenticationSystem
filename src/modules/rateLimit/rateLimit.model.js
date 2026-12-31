import mongoose from 'mongoose';

const rateLimitSchema = new mongoose.Schema(
  {
    scope: {
      type: String,
      enum: [
        'user',
        'ip',
        'email',
        'forgot-password-email',
        'forgot-password-ip',
      ],
      required: true,
    },
    keyHash: {
      type: String,
      required: true,
      match: /^[a-f0-9]{64}$/,
    },
    windowStart: {
      type: Date,
      required: true,
    },
    count: {
      type: Number,
      required: true,
      min: 1,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
  },
  {
    versionKey: false,
  },
);

rateLimitSchema.index(
  { scope: 1, keyHash: 1, windowStart: 1 },
  { unique: true },
);
rateLimitSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const RateLimit = mongoose.model('RateLimit', rateLimitSchema);

export default RateLimit;
