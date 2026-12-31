import assert from 'node:assert/strict';

import {
  hashPassword,
  verifyPassword,
  needsRehash,
} from '../src/modules/auth/password.service.js';

const testPasswordService = async () => {
  const password = 'ExamplePassword123';

  const hash1 = await hashPassword(password);
  const hash2 = await hashPassword(password);

  assert.notEqual(hash1, password);
  console.log('Password hashing: passed');

  assert.notEqual(hash1, hash2);
  console.log('Random salt generation: passed');

  assert.equal(await verifyPassword(password, hash1), true);
  console.log('Correct password verification: passed');

  assert.equal(await verifyPassword('WrongPassword', hash1), false);
  console.log('Incorrect password rejection: passed');

  assert.equal(await verifyPassword(password, null), false);
  console.log('Passwordless account handling: passed');

  assert.equal(needsRehash(hash1), false);
  console.log('Hash configuration check: passed');

  console.log('\nAll password service tests passed');
};

testPasswordService().catch((error) => {
  console.error('Test failed:', error.message);
  process.exitCode = 1;
});
