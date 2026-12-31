import { generateKeyPairSync } from 'node:crypto';
import {
  mkdirSync,
  writeFileSync,
  existsSync,
} from 'node:fs';

if (
  existsSync('keys/private.pem') ||
  existsSync('keys/public.pem')
) {
  throw new Error('Signing keys already exist');
}

const { privateKey, publicKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: {
    type: 'spki',
    format: 'pem',
  },
  privateKeyEncoding: {
    type: 'pkcs8',
    format: 'pem',
  },
});

mkdirSync('keys', { recursive: true });

writeFileSync('keys/private.pem', privateKey, {
  mode: 0o600,
  flag: 'wx',
});

writeFileSync('keys/public.pem', publicKey, {
  flag: 'wx',
});

console.log('RSA signing keys generated successfully');
