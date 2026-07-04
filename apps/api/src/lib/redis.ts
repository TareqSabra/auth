import Redis from "ioredis";

let redisInstance: Redis | null = null;

export const redis = (() => {
  if (redisInstance) return redisInstance;

  redisInstance = new Redis({
    host: process.env.REDIS_HOST || "localhost",
    port: Number(process.env.REDIS_PORT) || 6379,
    retryStrategy: (times) => {
      return Math.min(times * 50, 2000);
    },
  });

  return redisInstance;
})();

redis.on("connect", () => {
  console.log("Redis connected");
});

redis.on("error", (err) => {
  console.error("Redis error:", err);
});
