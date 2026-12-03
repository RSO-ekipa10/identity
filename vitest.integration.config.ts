import { defineConfig } from "vitest/config";

// Against the real identity provider: compose.yaml builds the image and starts it with its database. Needs a Docker
// daemon; the first build of the image takes a few minutes, hence the long hook timeout.
export default defineConfig({
  test: {
    include: ["tests/integration/**/*.test.ts"],
    fileParallelism: false,
    testTimeout: 60_000,
    hookTimeout: 600_000,
  },
});
