import assert from "node:assert/strict";
import { registerHooks } from "node:module";

export function guardReadonlyVerifierImports() {
  const replayModules = new Set(
    [
      "application-recovery-coordinator.ts",
      "application-recovery-existing.ts",
      "platform-recovery.ts",
    ].map((name) => new URL(`../../${name}`, import.meta.url).href),
  );
  const cliDist = new URL("../../../packages/fortipi-cli/dist/", import.meta.url);
  const targetValidation = new Set(
    ["config.js", "errors.js", "validation.js"].map((name) => new URL(name, cliDist).href),
  );
  return registerHooks({
    resolve(specifier, context, nextResolve) {
      const resolved = nextResolve(specifier, context);
      assert.ok(
        !replayModules.has(resolved.url) &&
          (!resolved.url.startsWith(cliDist.href) || targetValidation.has(resolved.url)),
        "Read-only verify must not load replay modules or add checkout CLI runtime dependencies",
      );
      return resolved;
    },
  });
}

if (import.meta.main) {
  const hooks = guardReadonlyVerifierImports();
  try {
    await import("../../original-live-rollout.ts");
    await import("../../deploy-smoke.ts");
    await import("../../post-cutover-deploy-recovery.ts");
  } finally {
    hooks.deregister();
  }
}
