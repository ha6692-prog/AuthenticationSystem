import nodemailer from 'nodemailer';

import logger from '../config/logger.js';
import loadEmailConfig from '../config/email.config.js';

let transporter;
let emailConfig;
let initialized = false;

export class EmailServiceNotInitializedError extends Error {
  constructor() {
    super('Email service has not been initialized');
    this.name = 'EmailServiceNotInitializedError';
  }
}

export class EmailServiceDisabledError extends Error {
  constructor() {
    super('Email service is not configured');
    this.name = 'EmailServiceDisabledError';
  }
}

export class EmailConnectivityError extends Error {
  constructor() {
    super('Unable to verify SMTP connectivity');
    this.name = 'EmailConnectivityError';
  }
}

export class EmailDeliveryError extends Error {
  constructor() {
    super('Email submission failed');
    this.name = 'EmailDeliveryError';
  }
}

export const initializeEmailService = ({
  transportFactory = nodemailer.createTransport,
} = {}) => {
  const config = loadEmailConfig();

  emailConfig = config;
  initialized = true;
  transporter = null;

  if (!config.enabled) {
    return Object.freeze({ enabled: false });
  }

  transporter = transportFactory({
    host: config.host,
    port: config.port,
    secure: config.secure,
    auth: {
      user: config.user,
      pass: config.password,
    },
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
    requireTLS: !config.secure,
    tls: {
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
    },
  });

  return Object.freeze({ enabled: true });
};

const getTransporter = () => {
  if (!initialized) {
    throw new EmailServiceNotInitializedError();
  }

  if (!transporter) {
    throw new EmailServiceDisabledError();
  }

  return transporter;
};

export const verifyEmailService = async () => {
  const mailTransporter = getTransporter();

  try {
    await mailTransporter.verify();
    return true;
  } catch (error) {
    logger.warn(
      {
        errorName: error instanceof Error ? error.name : typeof error,
      },
      'SMTP connectivity verification failed',
    );
    throw new EmailConnectivityError();
  }
};

export const sendEmail = async ({ to, subject, text, html }) => {
  const mailTransporter = getTransporter();

  try {
    const info = await mailTransporter.sendMail({
      from: {
        name: emailConfig.fromName,
        address: emailConfig.fromAddress,
      },
      to,
      subject,
      text,
      html,
    });
    const acceptedCount = Array.isArray(info.accepted)
      ? info.accepted.length
      : 0;
    const rejectedCount = Array.isArray(info.rejected)
      ? info.rejected.length
      : 0;

    if (acceptedCount === 0) {
      throw new Error('No recipients accepted the message');
    }

    logger.info(
      { acceptedCount, rejectedCount },
      'SMTP accepted email submission',
    );

    // SMTP acceptance confirms submission to the relay, not inbox delivery.
    return Object.freeze({
      accepted: true,
      acceptedCount,
      rejectedCount,
      messageId:
        typeof info.messageId === 'string' ? info.messageId : undefined,
      submittedAt: new Date().toISOString(),
    });
  } catch (error) {
    logger.warn(
      {
        errorName: error instanceof Error ? error.name : typeof error,
      },
      'Email submission failed',
    );
    throw new EmailDeliveryError();
  }
};
