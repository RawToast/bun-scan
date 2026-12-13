import { resolve } from "node:path"

// .test-guard.ts
import { spawnSync } from "bun"

const cwd = process.cwd()
const rootDir = resolve(__dirname)

// Check if we're running from the monorepo root
const isMonorepoRoot = cwd === rootDir

if (isMonorepoRoot) {
  console.log("\n💡 Detected 'bun test' from monorepo root")
  console.log("🚀 Running 'bun run test' instead...\n")

  const result = spawnSync({
    cmd: ["bun", "run", "test"],
    stdio: ["inherit", "inherit", "inherit"],
    cwd: rootDir,
  })

  process.exit(result.exitCode ?? 0)
}

// If we're in a package directory, continue with normal test execution
