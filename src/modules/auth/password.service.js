import argon2 from 'argon2';

const HASH_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 1,
};

export const hashPassword = async (password) => {
  return await argon2.hash(password, HASH_OPTIONS);
};

export const verifyPassword = async (password, passwordHash) => {
  if (!passwordHash) {
    return false;
  }

  return await argon2.verify(passwordHash, password);
};

export const needsRehash = (passwordHash) => {
  return argon2.needsRehash(passwordHash, HASH_OPTIONS);
};
