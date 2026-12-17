import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
	test: {
		exclude: [
			...configDefaults.exclude,
			"hapi-5c4-worker/**/*.test.mjs",
			"tests/**/*.test.mjs"
		]
	}
});
