import mongoose from 'mongoose';

const userSchema = new mongoose.Schema(
  {
    fullName: {
      type: String,
      required: true,
      trim: true,
      minlength: 2,
      maxlength: 100,
    },
    email: {
      type: String,
      required: true,
      unique: true,
      lowercase: true,
      trim: true,
      maxlength: 254,
    },
    passwordHash: {
      type: String,
      select: false,
      default: null,
    },
    avatar: {
      type: String,
      default: null,
    },
    emailVerifiedAt: {
      type: Date,
      default: null,
    },
    verificationIssuanceVersion: {
      type: Number,
      default: 0,
      min: 0,
      select: false,
    },
    lastVerificationIssuedAt: {
      type: Date,
      default: null,
      select: false,
    },
    passwordResetIssuanceVersion: {
      type: Number,
      default: 0,
      min: 0,
      select: false,
    },
    lastPasswordResetIssuedAt: {
      type: Date,
      default: null,
      select: false,
    },
    status: {
      type: String,
      enum: ['pending', 'active', 'suspended', 'disabled'],
      default: 'pending',
    },
    securityVersion: {
      type: Number,
      default: 0,
      min: 0,
    },
    passwordChangedAt: {
      type: Date,
      default: null,
    },
    lastLoginAt: {
      type: Date,
      default: null,
    },
    lastTokenRefreshAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform: (_doc, ret) => {
        delete ret.passwordHash;
        delete ret.verificationIssuanceVersion;
        delete ret.lastVerificationIssuedAt;
        delete ret.passwordResetIssuanceVersion;
        delete ret.lastPasswordResetIssuedAt;
        delete ret.__v;

        return ret;
      },
    },
  },
);

userSchema.index({ status: 1, createdAt: -1 });

const User = mongoose.model('User', userSchema);

export default User;
