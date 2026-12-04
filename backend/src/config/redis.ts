import { Redis } from 'ioredis';
import { getConfig } from './env.ts';
import { logger } from './logger.ts';

// lazyConnect: importing this module opens no connection; the first command does.
const redis = new Redis(getConfig().redisUrl, { lazyConnect: true });

redis.on('error', (err) => {
  logger.error({ event: 'redis_error', err: err.message }, 'Redis error');
});

redis.on('connect', () => {
  logger.info({ event: 'redis_connected' }, 'Redis connected');
});

export default redis;
