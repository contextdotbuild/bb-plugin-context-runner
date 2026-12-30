import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { bounded } from "./policy.ts";
import { hostLimit, reasoningLevelOption, runOptionId, runOptionModelLimit, runOptionNameLimit,
  type PriorityChain, type RunOptions } from "./protocol.ts";

type Sdk = BbPluginApi["sdk"];
type Provider = { id: string; family?: string; name?: string; displayName?: string; available: boolean;
  enabled?: boolean; healthy?: boolean };
type Model = NonNullable<RunOptions["models"]>[number];
type Descriptor = Awaited<ReturnType<Sdk["providers"]["models"]>>["models"][number] & {
  serviceTiers?: (string | { id: string })[]; defaultServiceTier?: string;
};
export type Defaults = { provider: string; model: string; reasoningLevel: string; serviceTier: string; priorityChain: PriorityChain };

const available = (p: Provider) => p.available && p.enabled !== false && p.healthy !== false;
const aliases = [["codex", "openai"], ["claude", "anthropic"], ["gemini", "google"]];
const versions = new Intl.Collator("en", { numeric: true });
const version = (model: Model) => (model.id.match(/\d+/g) ?? model.name?.match(/\d+/g) ?? []).join(".");

function choice(preferred?: string, supported?: string[], fallback?: string) {
  return preferred && supported?.includes(preferred) ? preferred : fallback && supported?.includes(fallback) ? fallback : undefined;
}

export function resolvePriorityChain(chain: PriorityChain, providers: Provider[], models: Model[]) {
  for (const rule of chain) {
    const family = rule.providerFamily.toLowerCase();
    const names = aliases.find(group => group.includes(family)) ?? [family];
    const ids = new Set(providers.filter(p => available(p) &&
      [p.id, p.family, p.name, p.displayName].some(value => value && names.some(name =>
        value.toLowerCase() === name || value.toLowerCase().split(/[^a-z0-9]+/).includes(name)))).map(p => p.id));
    const match = rule.modelFamily.toLowerCase();
    let best: Model | undefined;
    for (const model of models) {
      if (!model.providerId || !ids.has(model.providerId) ||
          ![model.id, model.name].some(value => value?.toLowerCase().includes(match))) continue;
      if (!best || versions.compare(version(model), version(best)) >= 0) best = model;
    }
    if (best) return {
      providerId: best.providerId, model: best.id,
      reasoningLevel: choice(rule.reasoningLevel, best.reasoningLevels, best.defaultReasoningLevel),
      serviceTier: choice(rule.serviceTier, best.serviceTiers, best.defaultServiceTier),
    };
  }
}

const valid = (id: string) => runOptionId.safeParse(id).success;
function describe(providerId: string, entry: Descriptor, tiers?: { id: string }[]): Model {
  const reasoningLevels = [...new Set(entry.supportedReasoningEfforts?.map(e => e.reasoningEffort)
    .filter(level => reasoningLevelOption.safeParse(level).success))].slice(0, 12);
  const serviceTiers = [...new Set((entry.serviceTiers ?? entry.supportedServiceTiers ?? tiers ?? [])
    .map(tier => typeof tier === "string" ? tier : tier.id).filter(valid))].slice(0, 8);
  const sessionOptions = entry.sessionOptions?.filter(o => valid(o.id)).map(o => ({
    id: o.id, label: bounded(o.label, 120) || undefined, kind: o.type,
    values: o.type === "select" ? o.values.map(v => v.id).filter(valid).slice(0, 16) : undefined,
  })).filter(o => o.kind !== "select" || o.values?.length).slice(0, 12);
  return {
    id: entry.model, providerId, name: bounded(entry.displayName, runOptionNameLimit) || undefined,
    reasoningLevels: reasoningLevels.length ? reasoningLevels : undefined,
    defaultReasoningLevel: choice(entry.defaultReasoningEffort, reasoningLevels),
    serviceTiers: serviceTiers.length ? serviceTiers : undefined,
    defaultServiceTier: choice(entry.defaultServiceTier, serviceTiers, "default"),
    sessionOptions: sessionOptions?.length ? sessionOptions : undefined,
  };
}

export async function listHosts(sdk: Sdk, parent: AbortSignal) {
  const signal = AbortSignal.any([parent, AbortSignal.timeout(2500)]);
  const machines = await Promise.resolve().then(() => sdk.hosts.list({ signal })).catch(() => undefined);
  parent.throwIfAborted();
  // Only the complete SDK result can establish enrollment. Bound the wire copy separately.
  const allHosts = machines?.filter(h => h.lifecycle?.phase !== "destroyed")
    .map(h => ({ id: h.id, name: bounded(h.name, 256) || h.id, online: h.status === "connected" }));
  return { allHosts };
}

export async function discover(sdk: Sdk, config: Defaults, parent: AbortSignal, preferredHostIds?: ReadonlySet<string>,
  snapshot?: Awaited<ReturnType<typeof listHosts>>) {
  const signal = AbortSignal.any([parent, AbortSignal.timeout(2500)]);
  const [all, { allHosts }] = await Promise.all([
    Promise.resolve().then(() => sdk.providers.list({ signal })).catch(() => undefined),
    snapshot ?? listHosts(sdk, parent),
  ]);
  const providers = (all ?? []).filter(available);
  const { provider, model, reasoningLevel, serviceTier, priorityChain } = config;
  const offline = provider && all && !providers.some(p => p.id === provider);
  const ids = [...new Set([...(offline ? [] : [provider]), ...providers.map(p => p.id)])].filter(valid);
  const catalogs = await Promise.all(ids.map(async providerId => {
    const result = await Promise.resolve().then(() => sdk.providers.models({ providerId, signal })).catch(() => undefined);
    const seen = new Set<string>();
    const tiers = providers.find(p => p.id === providerId)?.serviceTiers;
    return !result || result.modelLoadError ? [] : result.models.flatMap(entry => {
      if (!valid(entry.model) || seen.has(entry.model)) return [];
      seen.add(entry.model);
      return [describe(providerId, entry, tiers)];
    });
  }));
  parent.throwIfAborted();
  const models = catalogs.flat();
  const resolved = resolvePriorityChain(priorityChain, providers, models);
  const providerId = valid(provider) ? provider : undefined;
  const defaults = { providerId, model: valid(model) ? model : undefined,
    reasoningLevel: reasoningLevelOption.safeParse(reasoningLevel).data, serviceTier: valid(serviceTier) ? serviceTier : undefined };
  if (!offline && defaults.model && !models.some(m => m.id === model && m.providerId === providerId)) {
    models.unshift({ id: model, providerId, defaultReasoningLevel: defaults.reasoningLevel,
      reasoningLevels: defaults.reasoningLevel ? [reasoningLevel] : undefined,
      defaultServiceTier: defaults.serviceTier, serviceTiers: defaults.serviceTier ? [serviceTier] : undefined });
  }
  const selected = resolved && models.findIndex(m => m.id === resolved.model && m.providerId === resolved.providerId);
  if (selected !== undefined && selected >= runOptionModelLimit) models.unshift(...models.splice(selected, 1));
  const hostsTruncated = allHosts !== undefined && allHosts.length > hostLimit;
  const rank = (h: { id: string; online: boolean }) => (h.online ? 2 : 0) + Number(preferredHostIds?.has(h.id) ?? false);
  const hosts = hostsTruncated ? allHosts.slice().sort((a, b) => rank(b) - rank(a)).slice(0, hostLimit) : allHosts;
  const resolvedDefault: NonNullable<RunOptions["resolvedDefault"]> = Object.fromEntries(
    Object.entries(resolved ?? defaults).filter(([, value]) => value !== undefined));
  return { models: models.slice(0, runOptionModelLimit), allHosts, hosts, hostsTruncated, priorityChain, resolvedDefault };
}


// Leave room in the 256 KiB MCP request for workspaces and the JSON-RPC envelope.
// Keep every model selectable even when a provider publishes huge option menus.
export function fitCatalog(options: RunOptions, bytes: number) {
  if (!options.models) return;
  let excess = Buffer.byteLength(JSON.stringify(options)) - bytes;
  if (excess <= 0) return;
  const models = options.models = options.models.map(model => ({ ...model }));
  for (const key of ["sessionOptions", "name", "serviceTiers", "reasoningLevels"] as const) {
    for (let i = models.length - 1; i >= 0 && excess > 0; i--) {
      const value = models[i][key];
      if (value === undefined) continue;
      excess -= Buffer.byteLength(JSON.stringify(value)) + key.length + 4;
      delete models[i][key];
    }
    if (excess <= 0) break;
  }
}
