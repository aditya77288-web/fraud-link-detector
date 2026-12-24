import { Redis } from "@upstash/redis";

let client: Redis | undefined;

/** Lazily create the shared Upstash client so local tests and builds without
 * production credentials can still import the server modules safely. */
export function getRedisClient(): Redis {
  if (!client) client = Redis.fromEnv();
  return client;
}
