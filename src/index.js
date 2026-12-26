import 'dotenv/config';
import app from './app.js';
import connectDB from './db/index.js';
import logger from './config/logger.js';
import { initializeTokenService } from './modules/auth/token.service.js';

const PORT = process.env.PORT || 8002;

const startServer = async () => {
  try {
    await connectDB();
    await initializeTokenService();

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
