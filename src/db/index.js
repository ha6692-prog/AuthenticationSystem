import mongoose from 'mongoose';
import logger from '../config/logger.js';

const connectDB = async () => {
  try {
    const connection = await mongoose.connect(process.env.MONGODB_URI, {
      dbName: process.env.MONGODB_DB_NAME,
    });

    logger.info(
      {
        host: connection.connection.host,
        database: connection.connection.name,
      },
      'MongoDB connected',
    );
  } catch (error) {
    logger.error(
      {
        errorName: error instanceof Error ? error.name : typeof error,
      },
      'MongoDB connection failed',
    );
    throw error;
  }
};

export default connectDB;
