import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Fixtures hold fake tokens and agent-hook stdin payloads consumed by the
    // tests — never collect tests from that tree.
    exclude: [...configDefaults.exclude, "tests/fixtures/**"],
    // A throwaway home for every test file (see the file).
    setupFiles: ["tests/setup-env.ts"],
    coverage: {
      include: ["src/**/*.ts"],
      // Generated from the vendored gitleaks config; exercised through the scanner.
      // The verifier's frozen copy of it too (src/verifier/sg-cand-1/README.md).
      exclude: ["src/engine/rules.gen.ts", "src/verifier/sg-cand-1/rules.gen.ts"],
      // A floor, not a target: CI fails if coverage of the firewall regresses.
      thresholds: { lines: 80, statements: 78, functions: 85, branches: 70 },
    },
  },
});
