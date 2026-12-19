import assert from "node:assert/strict";
import test from "node:test";
import { JSDOM } from "jsdom";
import "tsx/esm";
import type { RunnerStatus } from "../src/rpc.ts";

const { window } = new JSDOM("", { url: "https://bb.team.ts.net/settings/plugins/context-runner" });
Object.assign(globalThis, { window, document: window.document });
test.after(() => window.close());

// React DOM detects the browser when loaded, so install the DOM first.
const { loadPluginApp, renderSlot } = await import("@get-bb/plugin-sdk/testing/app");
const { fireEvent } = await import("@testing-library/react");
const app = await loadPluginApp(() => import("../app.tsx"));
const section = app.settingsSections[0];
const disconnected: RunnerStatus = {
  connected: false, runnerUrl: null, runnerName: null, authorizationPending: false,
  lastSync: null, lastError: null, defaultOrigin: null, advertisedTargets: [],
  trackedThreads: [], priorityChain: [], resolvedDefault: {},
};

test("Runner address is visible, switches presets and submits the self-hosted address", async t => {
  const slot = renderSlot(section, {}, { rpc: {
    status: () => disconnected,
    startConnect: () => { throw new Error("Stopped before navigation"); },
  } });
  t.after(() => slot.lifecycle.unmount());
  const address = await slot.findByRole("textbox", { name: "Runner address" });
  assert.ok(address instanceof window.HTMLInputElement);
  assert.equal(address.closest("details"), null);
  assert.equal(address.value, "https://app.context.build/mcp/runner");
  assert.ok(slot.getByRole("textbox", { name: /Name in Context/ }));
  const button = (name: string) => slot.getByRole("button", { name });
  assert.ok(button("Connect to Context"));
  fireEvent.click(button("Context staging"));
  assert.equal(address.value, "https://staging.context.build/mcp/runner");
  assert.ok(button("Connect to Context staging"));
  fireEvent.click(button("Context"));
  assert.equal(address.value, "https://app.context.build/mcp/runner");
  assert.equal(slot.inspection.rpcCalls.length, 1);

  const runnerUrl = "https://context.team.ts.net/mcp/runner";
  fireEvent.change(address, { target: { value: runnerUrl } });
  fireEvent.click(button("Connect to context.team.ts.net"));
  await slot.findByRole("alert");
  assert.deepEqual(slot.inspection.rpcCalls.at(-1), {
    method: "startConnect", input: { runnerUrl, runnerName: "BB", callbackOrigin: window.location.origin },
  });
});

test("connected settings show the BB link base separately from the Context host", async t => {
  const threadLinkBaseUrl = "https://bb.team.ts.net/bb";
  const slot = renderSlot(section, {}, { rpc: {
    status: () => ({ ...disconnected, connected: true, runnerUrl: "https://context.team.ts.net/mcp/runner", threadLinkBaseUrl }),
  } });
  t.after(() => slot.lifecycle.unmount());
  assert.ok(await slot.findByText("context.team.ts.net"));
  assert.ok(slot.getByText("BB thread link base URL"));
  assert.ok(slot.getByText(threadLinkBaseUrl));
});
