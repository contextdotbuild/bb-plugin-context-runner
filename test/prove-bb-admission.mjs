// Run with Node 22 --experimental-transform-types and the installed bb-app path.
// Everything uses a disposable BB instance and a local HTTPS Context fixture.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFile, execFileSync, spawn } from "node:child_process";
import { lstat, mkdtemp, mkdir, readFile, readlink, rm, writeFile } from "node:fs/promises";
import { createServer as createHttpsServer, get } from "node:https";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import Database from "better-sqlite3";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Journal } from "../src/journal.ts";
import { appendReplyGuidance, fingerprint } from "../src/policy.ts";

assert.ok(process.argv[2], "Pass the installed bb-app package directory.");
const app = join(resolve(process.argv[2]), "dist/bb-app.js");
const packageRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const directory = await mkdtemp(join(tmpdir(), "bb-admission-proof-"));
const [serverPort, daemonPort] = await Promise.all([localPort(), localPort()]);
const bbUrl = `http://127.0.0.1:${serverPort}`;
const args = ["--data-dir", directory, "--server-port", String(serverPort), "--host-daemon-port", String(daemonPort)];
const processOptions = { encoding: "utf8", timeout: 30_000 };
const run = promisify(execFile);
const key = join(directory, "key.pem");
const cert = join(directory, "cert.pem");
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
  "-subj", "/CN=Disposable Context runner proof", "-addext", "subjectAltName=IP:127.0.0.1",
  "-keyout", key, "-out", cert], { stdio: "ignore" });

let command;
const syncs = [];
const reports = [];
const proofCode = "synthetic-proof-code";
let registeredRedirect;
let authorizationGrant;
const context = createHttpsServer({ key: await readFile(key), cert: await readFile(cert) }, async (request, response) => {
  const send = value => response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(value));
  if (request.url === "/.well-known/oauth-protected-resource/mcp/runner") {
    return send({ resource: runnerUrl, authorization_servers: [contextUrl] });
  }
  if (request.url === "/.well-known/oauth-authorization-server") {
    return send({ issuer: contextUrl, authorization_endpoint: contextUrl + "/authorize",
      registration_endpoint: contextUrl + "/register", token_endpoint: contextUrl + "/token" });
  }
  if (request.url.startsWith("/authorize?")) {
    const query = new URL(request.url, contextUrl).searchParams;
    if (query.get("redirect_uri") !== registeredRedirect || query.get("client_id") !== "proof-client" ||
        query.get("code_challenge_method") !== "S256" || !query.get("state") || !query.get("code_challenge")) {
      return response.writeHead(400).end();
    }
    authorizationGrant = query.get("code_challenge");
    const callback = new URL(registeredRedirect);
    callback.searchParams.set("state", query.get("state"));
    callback.searchParams.set("code", proofCode);
    return response.writeHead(302, { location: callback.href }).end();
  }
  let body = "";
  for await (const chunk of request) body += chunk;
  if (request.url === "/register") {
    [registeredRedirect] = JSON.parse(body).redirect_uris;
    return send({ client_id: "proof-client", redirect_uris: [registeredRedirect] });
  }
  if (request.url === "/token") {
    const grant = new URLSearchParams(body);
    const challenge = createHash("sha256").update(grant.get("code_verifier") ?? "").digest("base64url");
    if (grant.get("code") !== proofCode || grant.get("redirect_uri") !== registeredRedirect ||
        !authorizationGrant || challenge !== authorizationGrant) return response.writeHead(400).end();
    authorizationGrant = undefined;
    return send({ access_token: "synthetic-proof-token", token_type: "Bearer" });
  }
  const rpc = JSON.parse(body);
  const reply = result => send({ jsonrpc: "2.0", id: rpc.id, result });
  if (rpc.method === "initialize") return reply({ protocolVersion: "2025-11-25" });
  if (rpc.method === "notifications/initialized") return response.writeHead(202).end();
  if (rpc.method === "tools/list") return reply({ tools: [] });
  if (rpc.params.name === "coding_runner_sync") {
    const { claimLimit } = rpc.params.arguments;
    syncs.push(claimLimit);
    return reply({ structuredContent: {
      contractVersion: 1, connectionId: "proof-connection", runnerName: "BB", commands: command && claimLimit ? [command] : [],
    } });
  }
  const report = rpc.params.arguments;
  reports.push(report);
  return reply({ structuredContent: { contractVersion: 1, taskId: report.taskId } });
});
await new Promise(accept => context.listen(0, "127.0.0.1", accept));
const contextUrl = `https://127.0.0.1:${context.address().port}`;
const runnerUrl = `${contextUrl}/mcp/runner`;
const environment = { HOME: directory, PATH: process.env.PATH, BB_TELEMETRY: "false", NODE_EXTRA_CA_CERTS: cert };
const cliEnv = { ...environment, BB_DATA_DIR: directory, BB_SERVER_URL: bbUrl };
const launcher = spawn(process.execPath, [app, ...args, "--server-bind-host", "127.0.0.1", "--no-in-app-updates"], {
  env: environment, stdio: ["ignore", "ignore", "inherit"],
});

try {
  await prove();
} finally {
  context.closeAllConnections();
  context.close();
  await run(process.execPath, [app, "stop", ...args], { ...processOptions, env: environment });
  await rm(directory, { recursive: true, force: true });
}

async function prove() {
  const machine = await waitForMachine();
  const kitInstaller = process.env.CONTEXT_RUNNER_PROOF_INSTALLER;
  const legacyPlugin = kitInstaller && process.env.CONTEXT_RUNNER_PROOF_LEGACY_PLUGIN;
  const target = join(directory, "plugin-sources", "bb-plugin-context-runner");
  const installKit = (source = packageRoot) => run("bash", [kitInstaller, source, target], {
    ...processOptions, timeout: 180_000,
    env: { ...cliEnv, npm_config_cache: process.env.npm_config_cache, npm_config_offline: process.env.npm_config_offline },
  });
  if (kitInstaller) await installKit(legacyPlugin || packageRoot);
  else {
    await bb(["plugin", "build"], packageRoot);
    await bb(["plugin", "install", packageRoot, "--yes"], packageRoot);
  }
  const installed = JSON.parse(await bb(["plugin", "list", "--json"]));
  const runner = (Array.isArray(installed) ? installed : installed.plugins)
    .find(plugin => plugin.name === "Context Runner");
  assert.ok(runner, JSON.stringify(installed).slice(0, 1800));
  const runnerPluginId = runner.id;
  assert.equal(runner.hasSettings, Boolean(legacyPlugin));
  const fixture = join(directory, "bb-plugin-admission-proof");
  const workspace = join(directory, "work");
  await Promise.all([mkdir(fixture), mkdir(workspace)]);
  await writeFile(join(fixture, "package.json"), JSON.stringify({
    name: "bb-plugin-admission-proof", version: "0.0.1", type: "module",
    bb: { name: "Admission proof", description: "Isolated BB hook proof", server: "./server.ts", branding: { icon: "Cable" } },
  }));
  await writeFile(join(fixture, "server.ts"), `
export default function plugin(bb) {
  bb.experimental_hooks.on("message.dispatch", async context => {
    const submission = context.experimental_submission;
    if (!submission || ![${JSON.stringify(runnerPluginId)}, bb.pluginId].includes(submission.pluginId)) {
      return { action: "reject", message: "The isolated proof must never start inference." };
    }
    const thread = await bb.sdk.threads.get({ threadId: context.thread.id });
    const metadata = await bb.sdk.threads.getPluginMetadata({ threadId: thread.id, pluginId: ${JSON.stringify(runnerPluginId)} });
    await bb.storage.kv.set("receipt", {
      persistedBeforeHook: thread.status === "pending",
      metadataPersisted: metadata?.contextTaskId === "proof-task",
      delegated: thread.originPluginId === ${JSON.stringify(runnerPluginId)} &&
        metadata?.authority === "runner" && metadata.initiatorUserId === "proof-user" &&
        metadata.grantRevision === 7 && metadata.softwareTargetId === "proof-target",
      submitted: submission.pluginId === ${JSON.stringify(runnerPluginId)} && typeof submission.data?.attemptToken === "string",
      attempt: context.attempt,
    });
    return { action: "wait", reason: "Hold the proof before inference." };
  });
  bb.cli.register({
    name: "admission-proof", summary: "Read the real BB queue.",
    commands: [{ name: "read", summary: "Read the replacement turn", usage: "bb admission-proof read THREAD" }],
    async run(argv) {
      const queue = await bb.sdk.threads.queuedMessages.list({ threadId: argv[1] });
      const queued = queue.find(row => row.waitingOn?.kind === "plugin" && row.waitingOn.pluginId === bb.pluginId);
      return { exitCode: 0, stdout: JSON.stringify({
        receipt: await bb.storage.kv.get("receipt"),
        brief: queued?.content.find(block => block.type === "text")?.text,
      }) };
    },
  });
}
`);
  await bb(["plugin", "build"], fixture);
  await bb(["plugin", "install", fixture, "--yes"], fixture);
  const fixturePlugins = JSON.parse(await bb(["plugin", "list", "--json"]));
  const fixturePluginId = (Array.isArray(fixturePlugins) ? fixturePlugins : fixturePlugins.plugins)
    .find(plugin => plugin.name === "Admission proof")?.id;
  assert.ok(fixturePluginId);
  await bb(["context-runner", "config", "--provider", "codex"]);
  const project = JSON.parse(await bb(["project", "create", "--name", "Isolated admission proof",
    "--machine", machine.id, "--root", workspace, "--json"]));
  await bb(["context-runner", "config", "--allowed-repos", project.id]);
  const pluginApi = bbUrl + "/api/v1/plugins/" + runnerPluginId;
  const rpc = async (method, input) => {
    const response = await fetch(pluginApi + "/rpc/" + method, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(input),
    });
    const payload = await response.json();
    assert.equal(payload.ok, true, JSON.stringify(payload));
    return payload.result;
  };
  const { authorizeUrl } = await rpc("startConnect", { runnerUrl, callbackOrigin: bbUrl });
  const secrets = join(directory, "plugins", runnerPluginId, "secrets");
  if (!legacyPlugin) assert.equal((await lstat(secrets)).mode & 0o777, 0o700);
  assert.equal((await lstat(join(secrets, "pendingBrowser"))).mode & 0o777, 0o600);
  if (kitInstaller) {
    const before = await readlink(target);
    const fixtureVersion = "0.1.999";
    for (const file of ["package.json", "package-lock.json"]) {
      const path = join(packageRoot, file);
      const manifest = JSON.parse(await readFile(path, "utf8"));
      manifest.version = fixtureVersion;
      if (manifest.packages) manifest.packages[""].version = fixtureVersion;
      await writeFile(path, JSON.stringify(manifest, null, 2) + "\n");
    }
    await installKit();
    assert.notEqual(await readlink(target), before);
    const { plugins } = JSON.parse(await bb(["plugin", "list", "--json"]));
    const runner = plugins.find(plugin => plugin.id === runnerPluginId);
    assert.equal(runner?.version, fixtureVersion);
    assert.equal(runner?.status, "running");
    assert.equal(runner?.hasSettings, false);
    assert.equal((await rpc("status", {})).authorizationPending, true);
    assert.deepEqual(JSON.parse(await bb(["context-runner", "config"])), {
      provider: "codex", model: "", reasoningLevel: "", baseUrl: "", allowedRepos: project.id,
    });
    assert.equal((await lstat(secrets)).mode & 0o777, 0o700);
  }
  const authorization = new URL(authorizeUrl);
  assert.equal(authorization.searchParams.get("redirect_uri"), pluginApi + "/http/oauth/callback");
  const ca = await readFile(cert);
  const consent = await new Promise((resolve, reject) => {
    get(authorization, { ca }, response => {
      response.resume();
      resolve(response);
    }).once("error", reject);
  });
  assert.equal(consent.statusCode, 302);
  const callback = new URL(consent.headers.location);
  const completed = await fetch(callback, { redirect: "manual" });
  assert.equal(completed.status, 302);
  assert.equal(completed.headers.get("location"), "/settings/plugins/" + runnerPluginId + "?connected=1");
  assert.equal(syncs[0], 0);
  assert.equal((await lstat(join(secrets, "credentials"))).mode & 0o777, 0o600);
  await assert.rejects(lstat(join(secrets, "pendingBrowser")), { code: "ENOENT" });
  const status = await rpc("status", {});
  assert.equal(status.connected, true);
  assert.ok(status.lastSync);
  assert.deepEqual(status.advertisedTargets, [{ id: project.id, name: project.name }]);
  const replay = await fetch(callback, { redirect: "manual" });
  assert.equal(replay.status, 302);
  assert.match(replay.headers.get("location"), /connectError=/);
  if (kitInstaller) {
    console.log(JSON.stringify({ oauthHttpRoundTrip: true, firstSync: true, kitUpgradeLoaded: true }));
    return;
  }
  await bb(["plugin", "disable", runnerPluginId]);

  const work = { kind: "start", outboxId: "proof-outbox", idempotencyKey: "proof-operation", taskId: "proof-task",
    targetId: project.id, targetName: project.name, authorName: "Test Author", workUrl: "https://staging.context.build/work/example",
    softwareGrantUserId: "proof-user", softwareGrantRevision: 7, softwareTargetId: "proof-target",
    title: "Fix parser recovery",
    text: "Update the parser." };
  const scope = fingerprint(runnerUrl, "proof-connection");
  const db = new Database(join(directory, "plugins", runnerPluginId, "data.db"));
  let claim;
  try {
    db.exec("BEGIN");
    const journal = new Journal({
      database: () => db,
      migrate: () => {},
    });
    ({ claim } = journal.claim(scope, work, null));
    assert.ok(journal.prepareSpawn(claim.id, "unadmitted-proof-attempt"));
    db.exec("COMMIT");
  } finally {
    db.close();
  }

  // BB's real start route persists and queues this placeholder. Its submission
  // belongs to the fixture, so Context Runner never admits it.
  const pendingResponse = await fetch(bbUrl + "/api/v1/threads", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({
      projectId: project.id, environment: { type: "project-default" }, providerId: "codex", permissionMode: "full",
      origin: "plugin", originPluginId: runnerPluginId,
      input: [{ type: "text", text: "Interrupted placeholder.", mentions: [] }],
      pluginMetadata: { contextTaskId: work.taskId, contextClaim: fingerprint(scope, claim.id) },
      pluginSubmission: { pluginId: fixturePluginId, data: {} },
    }),
  });
  assert.equal(pendingResponse.status, 201, await pendingResponse.clone().text());
  const pending = await pendingResponse.json();
  assert.equal(pending.status, "pending");

  command = work;
  await bb(["plugin", "enable", runnerPluginId]);
  await bb(["context-runner", "sync-now"]);
  const [ack] = reports;
  assert.equal(ack?.outboxId, work.outboxId);
  assert.equal(ack?.status, "running");
  assert.notEqual(ack.externalThreadId, pending.id);
  const started = await fetch(bbUrl + "/api/v1/threads/" + ack.externalThreadId).then(value => value.json());
  assert.equal(started.title, work.title);
  const actual = JSON.parse(await bb(["admission-proof", "read", ack.externalThreadId]));
  assert.deepEqual(actual, {
    receipt: { persistedBeforeHook: true, metadataPersisted: true, delegated: true, submitted: true, attempt: "start-turn" },
    brief: `Context task: ${work.title}\nContext Huddle: ${work.workUrl}\nRequested by: ${work.authorName}\n\n${appendReplyGuidance(work.text)}`,
  });
  const old = await fetch(bbUrl + "/api/v1/threads/" + pending.id).then(value => value.json());
  assert.ok(old.archivedAt);
  const readback = new Database(join(directory, "plugins", runnerPluginId, "data.db"), { readonly: true });
  try {
    const recorded = new Journal({ database: () => readback, migrate: () => {} }).lookup(scope, work);
    assert.equal(recorded?.threadObserved, ack.externalThreadId);
  } finally {
    readback.close();
  }
  console.log(JSON.stringify({ ...actual.receipt, admissionRecorded: true, briefQueued: true, titlePreserved: true, placeholderArchived: true, oauthHttpRoundTrip: true, firstSync: true }));
}

async function bb(args, cwd = directory) {
  return (await run("bb", args, { ...processOptions, cwd, env: cliEnv })).stdout;
}

async function waitForMachine() {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (launcher.exitCode !== null) throw new Error("The isolated BB did not start.");
    if (await fetch(bbUrl + "/health", { signal: AbortSignal.timeout(500) }).then(value => value.ok).catch(() => false)) {
      const machines = JSON.parse(await bb(["machine", "list", "--json"]));
      const machine = machines.find(value => value.status === "connected");
      if (machine) return machine;
    }
    await delay(200);
  }
  throw new Error("The isolated BB did not enroll its local machine.");
}

function localPort() {
  return new Promise((accept, reject) => {
    const server = createServer().once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(error => error ? reject(error) : accept(port));
    });
  });
}
