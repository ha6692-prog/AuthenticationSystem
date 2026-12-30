import 'dotenv/config';

import nodemailer from 'nodemailer';

const runEmailServiceTest = async () => {
  const testAccount = await nodemailer.createTestAccount();

  // This script always targets an Ethereal inbox, never an address from .env.
  process.env.SMTP_HOST = 'smtp.ethereal.email';
  process.env.SMTP_PORT = '587';
  process.env.SMTP_SECURE = 'false';
  process.env.SMTP_USER = testAccount.user;
  process.env.SMTP_PASSWORD = testAccount.pass;
  process.env.EMAIL_FROM_NAME = 'AuthForge Email Test';
  process.env.EMAIL_FROM_ADDRESS = testAccount.user;
  process.env.FRONTEND_URL =
    process.env.FRONTEND_URL || 'http://localhost:5173';

  const [
    { initializeEmailService, verifyEmailService, sendEmail },
    { createVerificationEmail },
  ] = await Promise.all([
    import('../src/services/email.service.js'),
    import('../src/templates/email/verification.template.js'),
  ]);
  let previewUrl;

  initializeEmailService({
    transportFactory: (options) => {
      const transport = nodemailer.createTransport(options);
      return {
        verify: () => transport.verify(),
        sendMail: async (message) => {
          const info = await transport.sendMail(message);
          previewUrl = nodemailer.getTestMessageUrl(info);
          return info;
        },
      };
    },
  });
  await verifyEmailService();
  console.log('Ethereal SMTP connectivity: verified');

  const email = createVerificationEmail({
    verificationUrl: `${process.env.FRONTEND_URL.replace(/\/$/, '')}/verify-email?token=dummy-test-token`,
    recipientName: 'AuthForge test user',
  });
  const submission = await sendEmail({
    to: testAccount.user,
    ...email,
  });

  console.log('Test message submitted to Ethereal.');
  if (previewUrl) {
    console.log(`Preview: ${previewUrl}`);
  } else {
    console.log('Ethereal did not provide a preview URL.');
  }
};

runEmailServiceTest().catch((error) => {
  console.error(
    'Email service test failed:',
    error instanceof Error ? error.name : typeof error,
  );
  process.exitCode = 1;
});
