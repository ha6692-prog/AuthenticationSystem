import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';

import ApiResponse from './utils/ApiResponse.js';
import requestId from './middlewares/requestId.middleware.js';
import requestLogger from './middlewares/requestLogger.middleware.js';
import errorHandler from './middlewares/error.middleware.js';
import notFound from './middlewares/notFound.middleware.js';

const app = express();

app.use(requestId);
app.use(requestLogger);
app.use(helmet());
app.use(
  cors({
    origin: process.env.CORS_ORIGIN || 'http://localhost:5173',
    credentials: true,
    exposedHeaders: ['X-Request-ID'],
  }),
);
app.use(express.json({ limit: '16kb' }));
app.use(cookieParser());

app.get('/health/live', (_req, res) => {
  return res
    .status(200)
    .json(new ApiResponse(200, null, 'AuthForge is running'));
});

app.use(notFound);
app.use(errorHandler);

export default app;
