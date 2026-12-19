// bb-plugin-context-runner frontend entry. Settings → Context Runner: connect this BB to Context with one press, see what it offers, sync or disconnect.
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { definePluginApp, useBbNavigate, useRpc } from "@get-bb/plugin-sdk/app";
import type { rpcContract, RunnerStatus } from "./src/rpc.ts";

const DEFAULT_RUNNER_URL = "https://app.context.build/mcp/runner";
const STAGING = "https://staging.context.build/mcp/runner";

/** "Context", "Context staging", or the host of a custom runner address. */
function placeName(url: string | null): string {
  if (!url) return "Context";
  if (url === DEFAULT_RUNNER_URL) return "Context";
  if (url === STAGING) return "Context staging";
  return URL.parse(url)?.host || "Context";
}

/** The server sends at most 100 of each list. */
const countWords = (n: number) => (n >= 100 ? "100+" : String(n));

const isLoopback = (origin: string | null) => ["localhost", "127.0.0.1", "[::1]"].includes(URL.parse(origin ?? "")?.hostname ?? "");

function agoWords(iso: string | null, now: number): string {
  if (!iso) return "Not yet";
  const seconds = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (Number.isNaN(seconds)) return "Not yet";
  if (seconds < 60) return "Just now";
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  return new Date(iso).toLocaleString();
}

/** What Context's sign-in sent back in the address (?connected=1 or ?connectError=…), read once and then taken off so a reload doesn't repeat it. */
function useReturnNotice(): { tone: "ok" | "error"; text: string } | null {
  const [notice] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    const error = params.get("connectError");
    const connected = params.get("connected");
    if (error === null && connected === null) return null;
    params.delete("connectError");
    params.delete("connected");
    const rest = params.toString();
    window.history.replaceState(window.history.state, "", `${window.location.pathname}${rest ? `?${rest}` : ""}${window.location.hash}`);
    return error !== null ? { tone: "error" as const, text: error || "Context didn't finish connecting. Try again." } : { tone: "ok" as const, text: "Connected to Context." };
  });
  return notice;
}

function errorText(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

function Button({ children, onClick, disabled, tone = "outline" }: { children: ReactNode; onClick: () => void; disabled?: boolean; tone?: "primary" | "outline" | "danger" }) {
  const look = tone === "primary"
    ? "bg-primary text-primary-foreground hover:bg-primary/90"
    : tone === "danger"
      ? "border border-destructive/40 text-destructive hover:bg-destructive/10"
      : "border border-border text-foreground hover:bg-muted";
  return (
    <button type="button" onClick={onClick} disabled={disabled}
      className={`inline-flex h-8 items-center justify-center rounded-md px-3 text-sm font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 ${look}`}>
      {children}
    </button>
  );
}

function Notice({ tone, children }: { tone: "ok" | "error" | "info"; children: ReactNode }) {
  const look = tone === "error" ? "border-destructive/40 text-destructive" : tone === "ok" ? "border-border text-foreground" : "border-border text-muted-foreground";
  return <p role={tone === "error" ? "alert" : "status"} className={`rounded-md border px-3 py-2 text-sm ${look}`}>{children}</p>;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1.5 text-sm">
      <span className="text-muted-foreground">{label}</span>
      <span className="min-w-0 truncate text-right text-foreground">{children}</span>
    </div>
  );
}

function ConnectForm({ status, busy, onConnect }: { status: RunnerStatus; busy: boolean; onConnect: (runnerUrl: string, runnerName: string) => void }) {
  const [runnerUrl, setRunnerUrl] = useState(status.runnerUrl ?? DEFAULT_RUNNER_URL);
  const [runnerName, setRunnerName] = useState(status.runnerName ?? "BB");
  const field = "h-8 w-full rounded-md border border-border bg-transparent px-2.5 text-sm text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring";
  return (
    <form className="flex flex-col gap-3" onSubmit={(event) => { event.preventDefault(); onConnect(runnerUrl.trim(), runnerName.trim()); }}>
      <div className="flex flex-col gap-2">
        <label className="flex flex-col gap-1.5 text-sm">
          <span className="text-foreground">Runner address</span>
          <input type="url" className={field} value={runnerUrl} maxLength={2048} onChange={(event) => setRunnerUrl(event.target.value)} autoComplete="off" spellCheck={false} />
        </label>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => setRunnerUrl(DEFAULT_RUNNER_URL)}>Context</Button>
          <Button onClick={() => setRunnerUrl(STAGING)}>Context staging</Button>
        </div>
      </div>
      <label className="flex flex-col gap-1.5 text-sm">
        <span className="text-foreground">Name in Context</span>
        <input className={field} value={runnerName} maxLength={256} onChange={(event) => setRunnerName(event.target.value)} autoComplete="off" />
        <span className="text-xs text-muted-foreground">Context shows it under your name, like “Sam's BB”.</span>
      </label>
      <div>
        <button type="submit" disabled={busy || !runnerUrl.trim() || !runnerName.trim()}
          className="inline-flex h-8 max-w-full items-center justify-center rounded-md bg-primary px-3 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90 disabled:pointer-events-none disabled:opacity-50">
          <span className="truncate">{busy ? "Opening Context…" : `Connect to ${placeName(runnerUrl.trim())}`}</span>
        </button>
      </div>
    </form>
  );
}

type Rules = RunnerStatus["priorityChain"];

function ModelPriority({ status, busy, save }: { status: RunnerStatus; busy: boolean; save: (rules: Rules) => void }) {
  const [draft, setDraft] = useState<Rules[number]>({ providerFamily: "", modelFamily: "" });
  const rules = status.priorityChain;
  const selected = status.resolvedDefault;
  const move = (index: number, offset: number) => {
    const next = [...rules];
    next.splice(index + offset, 0, ...next.splice(index, 1));
    save(next);
  };
  const fields = [
    ["providerFamily", "Provider family", 64], ["modelFamily", "Model family", 64],
    ["reasoningLevel", "Reasoning (optional)", 40], ["serviceTier", "Service tier (optional)", 120],
  ] as const;
  return (
    <section className="flex flex-col gap-2 text-sm">
      <h3 className="font-medium text-foreground">Default model priority</h3>
      <Row label="Current default">
        {[selected.providerId, selected.model, selected.reasoningLevel, selected.serviceTier].filter(Boolean).join(" · ") || "BB default"}
      </Row>
      {rules.length > 0 && <ol className="divide-y divide-border">
        {rules.map((rule, index) => (
          <li key={index} className="flex flex-wrap items-center justify-between gap-2 py-1.5">
            <span className="min-w-0 break-words">{index + 1}. {[rule.providerFamily, rule.modelFamily, rule.reasoningLevel, rule.serviceTier].filter(Boolean).join(" · ")}</span>
            <div className="flex gap-1">
              <Button disabled={busy || !index} onClick={() => move(index, -1)}>Up</Button>
              <Button disabled={busy || index === rules.length - 1} onClick={() => move(index, 1)}>Down</Button>
              <Button disabled={busy} onClick={() => save(rules.filter((_, i) => i !== index))}>Remove</Button>
            </div>
          </li>
        ))}
      </ol>}
      {rules.length < 16 && <form className="flex flex-col gap-2" onSubmit={event => {
        event.preventDefault();
        save([...rules, { providerFamily: draft.providerFamily.trim(), modelFamily: draft.modelFamily.trim(),
          ...(draft.reasoningLevel ? { reasoningLevel: draft.reasoningLevel } : {}),
          ...(draft.serviceTier ? { serviceTier: draft.serviceTier } : {}) }]);
      }}>
        <div className="grid grid-cols-2 gap-2">
          {fields.map(([field, label, max]) => (
            <label key={field} className="flex min-w-0 flex-col gap-1 text-muted-foreground">{label}
              <input className="h-8 w-full rounded-md border border-border bg-transparent px-2.5 text-sm text-foreground"
                disabled={busy} maxLength={max} value={draft[field] ?? ""} required={max === 64}
                pattern={max === 64 ? undefined : "[A-Za-z0-9._:/@\\-]+"}
                onChange={event => setDraft({ ...draft, [field]: event.target.value })} />
            </label>
          ))}
        </div>
        <button type="submit" className="h-8 self-start rounded-md bg-primary px-3 font-medium text-primary-foreground disabled:opacity-50"
          disabled={busy || !draft.providerFamily.trim() || !draft.modelFamily.trim()}>Add rule</button>
      </form>}
    </section>
  );
}

function Connected({ status, now, busy, save, onSync, onDisconnect }: { status: RunnerStatus; now: number; busy: "sync" | "disconnect" | "save" | null; save: (rules: Rules) => void; onSync: () => void; onDisconnect: () => void }) {
  const navigate = useBbNavigate();
  const [confirming, setConfirming] = useState(false);
  return (
    <div className="flex flex-col gap-4">
      <div className="divide-y divide-border">
        <Row label="Connected to">{placeName(status.runnerUrl)}</Row>
        <Row label="Shows in Context as">{status.runnerName ?? "BB"}</Row>
        {status.threadLinkBaseUrl && <Row label="BB thread link base URL"><span title={status.threadLinkBaseUrl}>{status.threadLinkBaseUrl}</span></Row>}
        <Row label="Last sync">{status.lastSync ? agoWords(status.lastSync, now) : "Waiting for the first sync"}</Row>
      </div>
      <section className="flex flex-col gap-1.5">
        <h3 className="text-sm font-medium text-foreground">Projects offered to Context <span className="text-muted-foreground">{countWords(status.advertisedTargets.length)}</span></h3>
        {status.advertisedTargets.length === 0
          ? <p className="text-sm text-muted-foreground">None yet. Projects with a folder show here after the next sync.</p>
          : <ul className="flex flex-col gap-0.5 text-sm text-foreground">{status.advertisedTargets.map((target) => <li key={target.id} className="truncate">{target.name}</li>)}</ul>}
        <p className="text-xs text-muted-foreground">Each starts on. Switch any off in Context, under Integrations → Coding agents.</p>
      </section>
      <ModelPriority key={status.priorityChain.length} status={status} busy={busy !== null} save={save} />
      {status.trackedThreads.length > 0 && (
        <section className="flex flex-col gap-1.5">
          <h3 className="text-sm font-medium text-foreground">Context tasks <span className="text-muted-foreground">{countWords(status.trackedThreads.length)}</span></h3>
          <ul className="flex flex-col gap-0.5 text-sm">
            {status.trackedThreads.map((thread) => (
              <li key={thread.taskId} className="flex items-baseline justify-between gap-3">
                {thread.url
                  ? <button type="button" className="min-w-0 truncate text-left text-foreground underline-offset-2 hover:underline" onClick={() => navigate.openUrl(thread.url!)}>{thread.title}</button>
                  : <span className="min-w-0 truncate text-foreground">{thread.title}</span>}
                <span className="shrink-0 text-xs text-muted-foreground">{thread.status}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {confirming ? (
        <div className="flex flex-col gap-2 rounded-md border border-border p-3">
          <p className="text-sm text-foreground">Disconnect from {placeName(status.runnerUrl)}? It stops sending tasks to this BB. Threads already here stay.</p>
          <div className="flex gap-2">
            <Button tone="danger" disabled={busy !== null} onClick={() => { setConfirming(false); onDisconnect(); }}>Disconnect</Button>
            <Button onClick={() => setConfirming(false)}>Keep connected</Button>
          </div>
        </div>
      ) : (
        <div className="flex gap-2">
          <Button disabled={busy !== null} onClick={onSync}>{busy === "sync" ? "Syncing…" : "Sync now"}</Button>
          <Button tone="danger" disabled={busy !== null} onClick={() => setConfirming(true)}>{busy === "disconnect" ? "Disconnecting…" : "Disconnect"}</Button>
        </div>
      )}
    </div>
  );
}

function ContextRunner() {
  const rpc = useRpc<typeof rpcContract>();
  const returned = useReturnNotice();
  const [status, setStatus] = useState<RunnerStatus | null>(null);
  const [readError, setReadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"connect" | "sync" | "disconnect" | "save" | null>(null);
  const [now, setNow] = useState(() => Date.now());

  const read = useCallback(async () => {
    try {
      setStatus(await rpc.call("status", {}));
      setReadError(null);
    } catch (error) {
      setReadError(errorText(error, "Context Runner didn't answer. Try again."));
    }
    setNow(Date.now());
  }, [rpc]);

  /* Read now, again every 30 s, and every 3 s while a sign-in in Context is still open, so the page turns connected without a reload. */
  const pending = status?.authorizationPending ?? false;
  useEffect(() => {
    void read();
    const timer = setInterval(() => void read(), pending ? 3000 : 30_000);
    return () => clearInterval(timer);
  }, [read, pending]);

  /* Back from Context's sign-in can restore this page from the browser's cache mid-"Opening Context…": let it connect again. */
  useEffect(() => {
    const restored = (event: PageTransitionEvent) => { if (event.persisted) { setBusy(null); void read(); } };
    window.addEventListener("pageshow", restored);
    return () => window.removeEventListener("pageshow", restored);
  }, [read]);

  const act = async (kind: "sync" | "disconnect" | "save", rules?: Rules) => {
    setBusy(kind);
    setActionError(null);
    try {
      setStatus(kind === "save" ? await rpc.call("updateConfig", { priorityChain: rules }) : kind === "sync" ? await rpc.call("syncNow", {}) : await rpc.call("disconnect", {}));
      setReadError(null);
    } catch (error) {
      setActionError(errorText(error, kind === "save" ? "Could not save model priority." : kind === "sync" ? "Sync didn't finish. Try again." : "Disconnect didn't finish. Try again."));
    }
    setNow(Date.now());
    setBusy(null);
  };

  /* Context's sign-in returns to this BB at the address it was opened from. If BB doesn't trust that address, it uses its own,
     unless its own is this computer's loopback while the page is open from somewhere else: that return could never arrive. */
  const connect = async (runnerUrl: string, runnerName: string) => {
    setBusy("connect");
    setActionError(null);
    try {
      let started: { authorizeUrl: string };
      try {
        started = await rpc.call("startConnect", { runnerUrl, runnerName, callbackOrigin: window.location.origin });
      } catch (error) {
        const reachable = status?.defaultOrigin && (!isLoopback(status.defaultOrigin) || isLoopback(window.location.origin));
        if ((error as { code?: unknown } | null)?.code !== "forbidden" || !reachable) throw error;
        started = await rpc.call("startConnect", { runnerUrl, runnerName });
      }
      window.location.assign(started.authorizeUrl);
    } catch (error) {
      setActionError(errorText(error, "Context didn't open. Check the address and try again."));
      setBusy(null);
    }
  };

  if (!status) {
    return readError
      ? <div className="flex flex-col items-start gap-2"><Notice tone="error">{readError}</Notice><Button onClick={() => void read()}>Try again</Button></div>
      : <p className="text-sm text-muted-foreground">Checking the connection…</p>;
  }
  /* A cancelled sign-in only matters while BB is still not connected; once it is, BB's own lastError speaks. */
  const warning = actionError ?? (returned?.tone === "error" && !status.connected ? returned.text : null) ?? status.lastError;
  return (
    <div className="flex max-w-xl flex-col gap-4">
      {returned?.tone === "ok" && status.connected && <Notice tone="ok">{returned.text}</Notice>}
      {readError && <Notice tone="error">Can't reach Context Runner right now, so this may be out of date. {readError}</Notice>}
      {warning && <Notice tone="error">{warning}</Notice>}
      <p className="text-sm text-muted-foreground">New coding tasks use the permissions configured for their BB project and host.</p>
      {status.connected
        ? <Connected save={rules => void act("save", rules)} status={status} now={now} busy={busy === "connect" ? null : busy} onSync={() => void act("sync")} onDisconnect={() => void act("disconnect")} />
        : (
          <>
            {status.authorizationPending && busy === null && <Notice tone="info">A sign-in to Context is open. Finish it in Context and this page updates, or connect again here.</Notice>}
            <ConnectForm status={status} busy={busy === "connect"} onConnect={(url, name) => void connect(url, name)} />
          </>
        )}
    </div>
  );
}

export default definePluginApp((app) => {
  app.slots.settingsSection({
    id: "connection",
    title: "Context Runner",
    description: "Context sends this BB the coding tasks your team approves, and BB reports back.",
    component: ContextRunner,
  });
});
