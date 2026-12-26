import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';

import ApiResponse from './utils/ApiResponse.js';
import requestId from './middlewares/requestId.middleware.js';
import requestLogger from './middlewares/requestLogger.middleware.js';
import errorHandler from './middlewares/error.middleware.js';
import notFound from './middlewares/notFound.middleware.js';
import authRouter from './modules/auth/auth.routes.js';
import userRouter from './modules/user/user.routes.js';

const app = express();
const allowedOrigins = (
  process.env.CORS_ORIGIN || 'http://localhost:5173'
)
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(requestId);
app.use(requestLogger);
app.use(helmet());
app.use(
  cors({
    origin: allowedOrigins,
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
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

app.use('/api/v1/auth', authRouter);
app.use('/api/v1/users', userRouter);

app.use(notFound);
app.use(errorHandler);

export default app;
