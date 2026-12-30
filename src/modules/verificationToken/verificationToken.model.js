import mongoose from 'mongoose';

const verificationTokenSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
    },
    email: {
      type: String,
      required: true,
      trim: true,
      lowercase: true,
      maxlength: 254,
      match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
    },
    tokenHash: {
      type: String,
      required: true,
      select: false,
      lowercase: true,
      match: /^[a-f0-9]{64}$/,
    },
    status: {
      type: String,
      enum: ['active', 'used', 'revoked'],
      default: 'active',
    },
    expiresAt: {
      type: Date,
      required: true,
    },
    usedAt: {
      type: Date,
      default: null,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
    purgeAt: {
      type: Date,
      required: true,
      validate: {
        validator(value) {
          return !this.expiresAt || value >= this.expiresAt;
        },
        message: 'purgeAt must not be earlier than expiresAt',
      },
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform: (_doc, ret) => {
        delete ret.tokenHash;
        delete ret.__v;
        return ret;
      },
    },
  },
);

// Keep historical records for investigation; MongoDB removes them only at purgeAt.
verificationTokenSchema.index({ tokenHash: 1 }, { unique: true });
verificationTokenSchema.index({ userId: 1, status: 1 });
verificationTokenSchema.index({ purgeAt: 1 }, { expireAfterSeconds: 0 });

const VerificationToken = mongoose.model(
  'VerificationToken',
  verificationTokenSchema,
);

export default VerificationToken;
