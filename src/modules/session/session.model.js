import mongoose from 'mongoose';

const sessionSchema = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User',
      required: true,
    },
    familyId: {
      type: String,
      required: true,
      unique: true,
    },
    deviceId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Device',
      default: null,
    },
    applicationId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'Application',
      default: null,
    },
    status: {
      type: String,
      enum: ['active', 'revoked', 'expired'],
      default: 'active',
    },
    ipAddress: {
      type: String,
      default: null,
    },
    userAgent: {
      type: String,
      maxlength: 1024,
      default: null,
    },
    securityVersion: {
      type: Number,
      required: true,
      min: 0,
    },
    authenticatedAt: {
      type: Date,
      default: Date.now,
    },
    mfaVerifiedAt: {
      type: Date,
      default: null,
    },
    lastActivityAt: {
      type: Date,
      default: Date.now,
    },
    idleExpiresAt: {
      type: Date,
      required: true,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
    revocationReason: {
      type: String,
      enum: [
        'logout',
        'logout_all',
        'password_changed',
        'token_reuse',
        'admin_revocation',
        'security_event',
      ],
      default: null,
    },
    purgeAt: {
      type: Date,
      required: true,
    },
  },
  {
    timestamps: true,
  },
);

sessionSchema.index({ userId: 1, status: 1 });
sessionSchema.index({ userId: 1, lastActivityAt: -1 });
sessionSchema.index({ purgeAt: 1 }, { expireAfterSeconds: 0 });

const Session = mongoose.model('Session', sessionSchema);

export default Session;
