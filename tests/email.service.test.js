import assert from 'node:assert/strict';
import test from 'node:test';

import { loadEmailConfig } from '../src/config/email.config.js';
import {
  EmailConnectivityError,
  EmailDeliveryError,
  EmailServiceNotInitializedError,
  initializeEmailService,
  sendEmail,
  verifyEmailService,
} from '../src/services/email.service.js';
import { createVerificationEmail } from '../src/templates/email/verification.template.js';

const emailEnvironment = {
  SMTP_HOST: 'smtp.example.test',
  SMTP_PORT: '587',
  SMTP_SECURE: 'false',
  SMTP_USER: 'smtp-user',
  SMTP_PASSWORD: 'smtp-password',
  EMAIL_FROM_NAME: 'AuthForge',
  EMAIL_FROM_ADDRESS: 'no-reply@example.test',
  FRONTEND_URL: 'https://authforge.example.test',
};

const withEmailEnvironment = async (callback) => {
  const previous = Object.fromEntries(
    Object.keys(emailEnvironment).map((key) => [key, process.env[key]]),
  );
  Object.assign(process.env, emailEnvironment);

  try {
    return await callback();
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  }
};

test('email operations reject before initialization', async () => {
  await assert.rejects(
    () => verifyEmailService(),
    EmailServiceNotInitializedError,
  );
  await assert.rejects(
    () => sendEmail({ to: 'x', subject: 'x', text: 'x', html: 'x' }),
    EmailServiceNotInitializedError,
  );
});

test('SMTP configuration is validated and immutable', () => {
  assert.throws(
    () =>
      loadEmailConfig({
        ...emailEnvironment,
        SMTP_PORT: 'not-a-port',
      }),
    /SMTP_PORT/,
  );
  assert.throws(
    () =>
      loadEmailConfig({
        ...emailEnvironment,
        SMTP_SECURE: 'sometimes',
      }),
    /SMTP_SECURE/,
  );

  const config = loadEmailConfig(emailEnvironment);
  assert.equal(config.enabled, true);
  assert.equal(Object.isFrozen(config), true);
  assert.equal(config.password, emailEnvironment.SMTP_PASSWORD);
});

test('email submission returns safe metadata when accepted by SMTP', async () => {
  await withEmailEnvironment(async () => {
    let transportOptions;
    let message;
    const result = initializeEmailService({
      transportFactory: (options) => {
        transportOptions = options;
        return {
          verify: async () => true,
          sendMail: async (outgoingMessage) => {
            message = outgoingMessage;
            return {
              accepted: ['recipient@example.test'],
              rejected: [],
              messageId: 'message-id@example.test',
            };
          },
        };
      },
    });

    assert.deepEqual(result, { enabled: true });
    assert.equal(transportOptions.requireTLS, true);
    assert.equal(transportOptions.tls.rejectUnauthorized, true);
    assert.equal(transportOptions.connectionTimeout, 10_000);

    const metadata = await sendEmail({
      to: 'recipient@example.test',
      subject: 'A subject',
      text: 'Plain text',
      html: '<p>HTML</p>',
    });

    assert.equal(message.from.address, emailEnvironment.EMAIL_FROM_ADDRESS);
    assert.equal(metadata.accepted, true);
    assert.equal(metadata.acceptedCount, 1);
    assert.equal(metadata.rejectedCount, 0);
    assert.equal(metadata.messageId, 'message-id@example.test');
    assert.equal('acceptedRecipients' in metadata, false);
  });
});

test('SMTP failures are sanitized and do not expose message content', async () => {
  await withEmailEnvironment(async () => {
    initializeEmailService({
      transportFactory: () => ({
        verify: async () => {
          throw new Error('connection failed');
        },
        sendMail: async () => {
          throw new Error(
            'smtp-password private email body recipient@example.test',
          );
        },
      }),
    });

    await assert.rejects(() => verifyEmailService(), EmailConnectivityError);
    await assert.rejects(
      () =>
        sendEmail({
          to: 'recipient@example.test',
          subject: 'Private subject',
          text: 'private email body',
          html: '<p>private email body</p>',
        }),
      (error) => {
        assert.ok(error instanceof EmailDeliveryError);
        assert.equal(
          /smtp-password|private email body|recipient@example.test/.test(
            `${error.message}${error.stack}`,
          ),
          false,
        );
        assert.equal('cause' in error, false);
        return true;
      },
    );
  });
});

test('verification template escapes dynamic values and accepts only trusted URLs', () => {
  return withEmailEnvironment(() => {
    const template = createVerificationEmail({
      verificationUrl:
        'https://authforge.example.test/verify-email?token=dummy%26value',
      recipientName: '<img src=x onerror="alert(1)"> &',
    });

    assert.equal(template.subject, 'Verify your AuthForge email address');
    assert.match(template.text, /<img src=x onerror="alert\(1\)"> &/);
    assert.match(template.html, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt; &amp;/);
    assert.match(template.html, /token=dummy%26value/);
    assert.throws(
      () =>
        createVerificationEmail({
          verificationUrl:
            'https://attacker.example.test/verify-email?token=dummy',
        }),
      /not trusted/,
    );
  });
});
