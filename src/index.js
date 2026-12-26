import 'dotenv/config';
import app from './app.js';
import connectDB from './db/index.js';
import logger from './config/logger.js';

const PORT = process.env.PORT || 8002;

const startServer = async () => {
  try {
    await connectDB();

    app.listen(PORT, () => {
      logger.info({ port: PORT }, 'AuthForge running');
    });
  } catch (error) {
    logger.fatal(
      {
        errorName: error instanceof Error ? error.name : typeof error,
      },
      'Server startup failed',
    );
    process.exit(1);
  }
};

startServer();
