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
