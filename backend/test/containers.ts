import { MongoDBContainer } from '@testcontainers/mongodb';
import { RedisContainer } from '@testcontainers/redis';

// Vitest global setup for the integration tests: starts throwaway MongoDB and Redis containers (Docker required)
// and exposes them through TEST_MONGO_URI / TEST_REDIS_URL. When TEST_MONGO_URI is already set,
// the services are provided externally and nothing is started.
export default async function setup() {
  if (process.env.TEST_MONGO_URI) return;

  const [mongo, redis] = await Promise.all([
    new MongoDBContainer('mongo:8.0').start(),
    new RedisContainer('redis:8.10-alpine').start(),
  ]);

  // The Mongo container runs as a single-node replica set: connect to it directly.
  process.env.TEST_MONGO_URI = `${mongo.getConnectionString()}?directConnection=true`;
  process.env.TEST_REDIS_URL = `redis://${redis.getHost()}:${redis.getPort()}`;

  return async () => {
    await Promise.all([mongo.stop(), redis.stop()]);
  };
}
