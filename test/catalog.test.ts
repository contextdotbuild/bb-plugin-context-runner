import assert from "node:assert/strict";
import test from "node:test";
import { fitCatalog, resolvePriorityChain } from "../src/catalog.ts";
import type { RunOptions } from "../src/protocol.ts";

test("priority resolution respects health, rule order, numeric versions, ties and unsupported levels", () => {
  const providers = [
    { id: "offline", name: "Acme", available: true, healthy: false },
    { id: "disabled", name: "Acme", available: true, enabled: false },
    { id: "available", displayName: "Acme", available: true },
    { id: "other", family: "google", available: true },
  ];
  const models = [
    { id: "v20", name: "Test", providerId: "offline" },
    { id: "v15", name: "Test", providerId: "disabled" },
    { id: "v2.10", name: "Test", providerId: "available" },
    { id: "v2.9", name: "Test", providerId: "available" },
    { id: "v2.10-latest", name: "Test", providerId: "available", reasoningLevels: ["max"], serviceTiers: ["fast"] },
    { id: "latest-neon", providerId: "other" },
  ];
  const chain = [
    { providerFamily: "ACME", modelFamily: "test", reasoningLevel: "max", serviceTier: "fast" },
    { providerFamily: "gemini", modelFamily: "neon" },
  ];
  assert.equal(resolvePriorityChain([], providers, models), undefined);
  assert.equal(resolvePriorityChain(chain, [], models), undefined);
  assert.deepEqual(resolvePriorityChain(chain, providers, models), {
    providerId: "available", model: "v2.10-latest", reasoningLevel: "max", serviceTier: "fast",
  });
  providers[2].available = false;
  assert.equal(resolvePriorityChain(chain, providers, models)?.model, "latest-neon");
});

test("oversized session menus leave all 100 model IDs selectable within the sync byte budget", () => {
  const options: RunOptions = { models: Array.from({ length: 100 }, (_, i) => ({
    id: "model-" + i, providerId: "p", sessionOptions: Array(12).fill({
      id: "mode", kind: "select", values: Array(16).fill("v".repeat(120)),
    }),
  })) };
  fitCatalog(options, 180_000);
  assert.ok(Buffer.byteLength(JSON.stringify(options)) <= 180_000);
  assert.equal(options.models?.length, 100);
  assert.equal(options.models?.[99].id, "model-99");
  assert.equal(options.models?.[0].sessionOptions?.length, 12);
});
