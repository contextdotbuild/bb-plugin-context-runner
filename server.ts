import { randomBytes } from "node:crypto";
import { z } from "zod";
import { cliCommand, defineCli, experimental_PluginRpcRefusal, PluginCliError, type BbPluginApi } from "@get-bb/plugin-sdk";
import { RunnerError, type Fetch } from "./src/oauth.ts";
import { Runner } from "./src/runner.ts";
import { priorityChain } from "./src/protocol.ts";
import { rpcContract } from "./src/rpc.ts";

export { rpcContract } from "./src/rpc.ts";

const production = "https://app.context.build/mcp/runner";
const staging = "https://staging.context.build/mcp/runner";
const stringOption = (description: string) => ({ type: "string" as const, description });

export function register(bb: BbPluginApi, fetcher: Fetch) {
  const runner = new Runner(bb, fetcher);
  runner.registerEvents();
  runner.registerSpawnAdmission();
  bb.background.service("sync", { start: signal => runner.watch(signal) });
  bb.onDispose(() => runner.dispose());

  const browserCallback = "/oauth/callback";
  bb.rpc.register(rpcContract, {
    status: () => runner.uiStatus(),
    async startConnect(input) {
      try {
        return await runner.startConnect(input, `/api/v1/plugins/${bb.pluginId}/http${browserCallback}`);
      } catch (error) {
        if (!(error instanceof RunnerError)) throw new RunnerError("Context Runner could not start the connection.");
        if (error.code === "untrusted_callback_origin") {
          throw new experimental_PluginRpcRefusal({ code: "forbidden", message: error.message });
        }
        throw error;
      }
    },
    async updateConfig(input) {
      await runner.updateConfig(input);
      bb.rpc.experimental_invalidateAll();
      return runner.uiStatus();
    },
    async syncNow() {
      await runner.syncNow();
      bb.rpc.experimental_invalidateAll();
      return runner.uiStatus();
    },
    async disconnect() {
      await runner.disconnect(AbortSignal.timeout(12_000));
      return runner.uiStatus();
    },
  });

  bb.http.route("GET", browserCallback, async context => {
    const query = new URL(context.req.url).searchParams;
    const error = await runner.finishBrowser(query, context.req.raw.signal).catch(
      () => "Context Runner could not complete the connection.");
    bb.rpc.experimental_invalidateAll();
    const result = error ? new URLSearchParams({ connectError: error }) : new URLSearchParams({ connected: "1" });
    return new Response(null, { status: 302, headers: {
      location: `/settings/plugins/${bb.pluginId}?${result}`,
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
    } });
  });

  const callbackPath = "/oauth/finish";
  const form = z.object({ callback: z.string().trim().min(1).max(8192) });
  bb.http.route("GET", callbackPath, () => {
    const nonce = randomBytes(18).toString("base64");
    return new Response(`<!doctype html><html lang="en"><meta charset="utf-8">
      <title>Connect BB to Context</title><main><h1>Connect BB to Context</h1>
      <form><label>Paste the redirect URL or authorization code
      <input type="password" autocomplete="off" maxlength="8192" required></label>
      <button>Connect</button></form><p role="status"></p></main>
      <script nonce="${nonce}">
      document.querySelector("form").onsubmit = async event => {
        event.preventDefault();
        const input = document.querySelector("input");
        const status = document.querySelector('[role="status"]');
        const callback = input.value;
        input.value = "";
        try {
          const result = await fetch(location.pathname, {
            method: "POST", headers: { "content-type": "application/json" },
            body: JSON.stringify({ callback }),
          });
          status.textContent = await result.text();
        } catch { status.textContent = "Could not reach BB. Try again."; }
      };
      </script></html>`, { headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store", "referrer-policy": "no-referrer",
      "content-security-policy": `default-src 'none'; connect-src 'self'; script-src 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`,
    } });
  });
  bb.http.route("POST", callbackPath, async context => {
    const expected = await runner.callbackOrigin(context.req.header("origin"));
    if (!expected) return new Response("Open the connection page from BB.", { status: 403 });
    const parsed = form.safeParse(await context.req.json().catch(() => undefined));
    let message: string;
    try {
      if (!parsed.success) throw new RunnerError("Paste the redirect URL or authorization code from Context.");
      await runner.finish(parsed.data.callback, true, context.req.raw.signal);
      return new Response("BB is connected to Context.", { headers: { "cache-control": "no-store" } });
    } catch (error) {
      message = error instanceof RunnerError ? error.message : "Context Runner could not complete the connection.";
    }
    return new Response(message, { status: 400, headers: { "cache-control": "no-store" } });
  });

  async function cli(task: () => Promise<string>) {
    try {
      return { exitCode: 0, stdout: await task() };
    } catch (error) {
      throw new PluginCliError(error instanceof RunnerError ? error.message : "Context Runner could not complete the command.", {
        code: "context_runner_error",
      });
    }
  }

  bb.cli.register(defineCli({
    name: "context-runner",
    summary: "Connect BB projects and coding threads to Context.",
    commands: {
      connect: cliCommand({
        summary: "Start OAuth sign-in to Context.",
        positionals: [{ name: "url", description: "HTTPS runner URL. Defaults to Context." }],
        options: {
          staging: { type: "boolean", description: "Connect to Context staging." },
          name: stringOption("Runner name. Defaults to BB."),
          headless: { type: "boolean", description: "Complete the callback in BB from a remote browser." },
        },
        run: ({ positionals, options }, ctx) => cli(async () => {
          if (options.staging && positionals.url) throw new RunnerError("Use either --staging or a runner URL.");
          const authorization = await runner.connect(positionals.url ?? (options.staging ? staging : production),
            options.name ?? "BB", Boolean(options.headless), ctx.signal);
          const forward = authorization.forwardPort
            ? `\nFrom a remote computer, first forward the BB port with ssh -L ${authorization.forwardPort}:127.0.0.1:${authorization.forwardPort} <bb-host>, or set the HTTPS BB URL with config --base-url.`
            : "";
          const finish = authorization.finishUrl
            ? `${forward}\nAfter approving, paste the redirect URL or code into this BB page:\n${authorization.finishUrl}`
            : "\nUse a browser on the BB server machine so it can reach the loopback callback.";
          return `Open this URL in your browser:\n${authorization.authorizeUrl}${finish}`;
        }),
      }),
      status: cliCommand({
        summary: "Show connection, sync, and thread counts.",
        run: () => cli(async () => JSON.stringify(await runner.status(), null, 2)),
      }),
      "sync-now": cliCommand({
        summary: "Sync with Context now.",
        run: (_input, ctx) => cli(async () => {
          const state = await runner.sync(ctx.signal);
          if (state === "disconnected") throw new RunnerError("Connect BB to Context first.");
          return "Synced with Context.";
        }),
      }),
      disconnect: cliCommand({
        summary: "Stop syncing and remove the Context OAuth credentials.",
        run: (_input, ctx) => cli(() => runner.disconnect(ctx.signal)),
      }),
      config: cliCommand({
        summary: "View or set Context Runner defaults.",
        options: {
          provider: stringOption("Default BB provider ID."),
          model: stringOption("Default model ID."),
          "reasoning-level": stringOption("Default reasoning level."),
          "priority-chain": stringOption("Ordered model rules as a JSON array, or clear."),
          "service-tier": stringOption("Default service tier."),
          "base-url": stringOption("HTTPS base URL for BB thread links and sign-in callbacks."),
          "allowed-repos": stringOption("Comma-separated BB project IDs or exact Git remotes. Empty allows all eligible BB projects."),
        },
        run: ({ options }) => cli(async () => {
          const chain = options["priority-chain"];
          let rules;
          if (chain !== undefined) {
            try { rules = priorityChain.parse(chain === "clear" ? [] : JSON.parse(chain)); }
            catch { throw new RunnerError("Use a JSON array of up to 16 provider and model family rules, or clear."); }
          }
          const candidates = {
            priorityChain: rules, serviceTier: options["service-tier"],
            provider: options.provider,
            model: options.model,
            reasoningLevel: options["reasoning-level"],
            baseUrl: options["base-url"],
            allowedRepos: options["allowed-repos"],
          };
          const values = Object.fromEntries(Object.entries(candidates).filter(([, value]) => value !== undefined));
          return JSON.stringify(await runner.config(values), null, 2);
        }),
      }),
    },
  }));
}

export default function plugin(bb: BbPluginApi) {
  register(bb, fetch);
}
