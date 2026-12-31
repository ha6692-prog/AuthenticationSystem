import { z } from 'zod';

export const registerSchema = z
  .object({
    fullName: z
      .string()
      .trim()
      .min(2, 'Name is too short')
      .max(100, 'Name is too long'),
    email: z
      .string()
      .trim()
      .toLowerCase()
      .email('Invalid email address')
      .max(254),
    password: z
      .string()
      .min(15, 'Password must contain at least 15 characters')
      .max(128, 'Password is too long'),
  })
  .strict();

export const loginSchema = z
  .object({
    email: z
      .string()
      .trim()
      .toLowerCase()
      .email('Invalid email address')
      .max(254),
    password: z
      .string()
      .min(1, 'Password is required')
      .max(1024, 'Password is too long'),
  })
  .strict();

export const verifyEmailSchema = z
  .object({
    token: z
      .string()
      .length(43, 'Verification token is invalid')
      .regex(/^[A-Za-z0-9_-]{43}$/, 'Verification token is invalid'),
  })
  .strict();

export const resendVerificationSchema = z
  .object({
    email: z
      .string()
      .trim()
      .toLowerCase()
      .email('Invalid email address')
      .max(254),
  })
  .strict();

export const forgotPasswordSchema = z
  .object({
    email: z
      .string()
      .trim()
      .toLowerCase()
      .email('Invalid email address')
      .max(254),
  })
  .strict();
