import Session from './session.model.js';
import sessionConfig from '../../config/session.config.js';

export const createSession = async (sessionData) => {
  return await Session.create(sessionData);
};

export const deleteSessionById = async (sessionId) => {
  return await Session.deleteOne({ _id: sessionId });
};

export const findSessionById = async (sessionId, dbSession = null) => {
  return await Session.findById(sessionId)
    .session(dbSession)
    .lean();
};

export const findValidSession = async ({
  sessionId,
  userId,
  securityVersion,
}) => {
  const now = new Date();

  return await Session.findOne({
    _id: sessionId,
    userId,
    securityVersion,
    status: 'active',
    expiresAt: { $gt: now },
    idleExpiresAt: { $gt: now },
  }).lean();
};

export const updateSessionActivity = async ({
  sessionId,
  userId,
  securityVersion,
}) => {
  const now = new Date();
  const idleDuration = sessionConfig.idleTTLHours * 60 * 60 * 1000;

  return await Session.updateOne(
    {
      _id: sessionId,
      userId,
      securityVersion,
      status: 'active',
      expiresAt: { $gt: now },
      idleExpiresAt: { $gt: now },
    },
    [
      {
        $set: {
          lastActivityAt: {
            $max: ['$lastActivityAt', now],
          },
          idleExpiresAt: {
            $min: [
              '$expiresAt',
              {
                $max: [
                  '$idleExpiresAt',
                  new Date(now.getTime() + idleDuration),
                ],
              },
            ],
          },
        },
      },
    ],
    {
      updatePipeline: true,
    },
  );
};

export const renewSessionActivity = async (
  { sessionId, familyId, securityVersion },
  dbSession,
) => {
  const now = new Date();
  const idleDuration = sessionConfig.idleTTLHours * 60 * 60 * 1000;

  return await Session.findOneAndUpdate(
    {
      _id: sessionId,
      familyId,
      securityVersion,
      status: 'active',
      expiresAt: { $gt: now },
      idleExpiresAt: { $gt: now },
    },
    [
      {
        $set: {
          lastActivityAt: {
            $max: ['$lastActivityAt', now],
          },
          idleExpiresAt: {
            $min: [
              '$expiresAt',
              {
                $max: [
                  '$idleExpiresAt',
                  new Date(now.getTime() + idleDuration),
                ],
              },
            ],
          },
        },
      },
    ],
    {
      new: true,
      session: dbSession,
      updatePipeline: true,
    },
  );
};
