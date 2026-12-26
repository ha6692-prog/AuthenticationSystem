import 'dotenv/config';
import mongoose from 'mongoose';
import { randomUUID } from 'node:crypto';

import connectDB from '../src/db/index.js';
import User from '../src/modules/user/user.model.js';

let userId;

const testUserModel = async () => {
  try {
    await connectDB();
    await User.init();

    const email = `test-${randomUUID()}@example.com`;
    const user = await User.create({
      fullName: 'Test User',
      email,
    });

    userId = user._id;
    console.log('User created successfully');

    const savedUser = await User.findById(userId);
    console.log(savedUser.toJSON());

    if (
      savedUser.status !== 'pending' ||
      savedUser.securityVersion !== 0 ||
      savedUser.emailVerifiedAt !== null
    ) {
      throw new Error('Default values test failed');
    }

    console.log('Default values test passed');

    try {
      const duplicateUser = await User.create({
        fullName: 'Duplicate User',
        email,
      });

      await duplicateUser.deleteOne();
      throw new Error('Duplicate email test failed');
    } catch (error) {
      if (error.code !== 11000) {
        throw error;
      }

      console.log('Duplicate email test passed');
    }

    console.log('All user model tests passed');
  } catch (error) {
    console.error('Test failed:', error.message);
    process.exitCode = 1;
  } finally {
    try {
      if (userId) {
        await User.deleteOne({ _id: userId });
        console.log('Test user deleted');
      }
    } finally {
      await mongoose.disconnect();
    }
  }
};

testUserModel();
