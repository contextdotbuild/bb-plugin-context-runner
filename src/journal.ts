import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { boundSummary, canRecoverFailure, FAILED_RECOVERY_WINDOW_MS, fingerprint, redactWebhookUrls } from "./policy.ts";
import { delegation, type ClaimedCommand, type Report, type ThreadReport } from "./protocol.ts";
import { RunnerError } from "./oauth.ts";

type Database = ReturnType<BbPluginApi["storage"]["database"]>;
type Claim = {
  id: number;
  scope: string;
  signature: string;
  optionsSignature: string | null;
  legacyRunOptionsRefused?: boolean;
  threadId: string | null;
  status: Report["status"] | null;
  retryAllowed: 0 | 1;
  baseline: number | null;
  spawnRequested: 0 | 1;
  attemptToken: string | null;
  threadObserved: string | null;
  startTitle: string | null;
  failureSummary: string | null;
  startFailureCode: Report["startFailureCode"] | null;
};
type Tracking = {
  threadId: string; taskId: string; projectId: string | null; status: Report["status"]; turn: number;
  prUrl: string | null; prState: Report["prState"] | null; prStateVerified: 0 | 1; prRevision: number;
  commandId: string | null; answerId: string | null;
  turnId: string | null; turnStartedAt: number | null; awaitingTurnStart: 0 | 1;
  legacyCommand: 0 | 1;
  followUpClaimId: number | null; followUpBaseline: number | null; followUpTextHash: string | null;
  commandSeq: number | null; reconcileSeq: number; reconcileUpdatedAt: number; idleSeq: number; prSeq: number; waitingBackground: 0 | 1; legacyDoneSent: 0 | 1; legacyDoneBlocked: 0 | 1; wireRevision: number;
  failedAt: number | null; failedSeq: number | null; failedTurnId: string | null; failedRequestId: string | null;
  recovering: 0 | 1; recoveredFollowUp: 0 | 1; prUnsent: 0 | 1;
};

export type ObservationCursor = {
  idleSeq?: number; prSeq?: number; legacyDoneBlocked?: boolean; waitingBackground?: boolean; keepLaterTurnsInBb?: boolean;
  retry?: { baseline: number; privateBefore: boolean };
};

type QueuedFollowUp = {
  queuedMessageId: string; retryKey: string | null; retryAfterSeq: number; commandId: string | null; answerId: string | null; followUpClaimId: number | null;
  turnStartedAt: number | null; legacyCommand: number | null;
};

const noOptionsSignature = fingerprint(undefined, undefined, undefined, undefined, undefined);

// Pre-upgrade reports can still contain webhook URLs. Preserve opaque IDs on every retry.
const reportTextFields = new Set(["summary", "fullReport", "question", "header", "prompt", "label", "description"]);

// Each acknowledgement belongs to one outbox entry, even when a command is
// redelivered under another ID. Hash the key to stay within the protocol limit.
function withRecoveryId(key: string, report: Report): Report {
  return report.recoveredFromFailed && !report.reportId && key.startsWith("ack:")
    ? { ...report, reportId: fingerprint(key) } : report;
}

function parseQueuedReport(payload: string): Report {
  let fullReportChanged = false;
  const report: Report = JSON.parse(payload, (key, value) => {
    if (typeof value !== "string" || !reportTextFields.has(key)) return value;
    const safe = redactWebhookUrls(value);
    if (key === "fullReport") fullReportChanged = safe !== value;
    return safe;
  });
  // The old summary's tail may start halfway through a credential, without its URL prefix.
  if (fullReportChanged && report.fullReport && report.summary) report.summary = boundSummary(report.fullReport);
  return report;
}

export class Journal {
  private db: Database;

  constructor(storage: BbPluginApi["storage"]) {
    this.db = storage.database();
    storage.migrate(this.db, [`
      CREATE TABLE claims (
        id INTEGER PRIMARY KEY,
        scope TEXT NOT NULL,
        signature TEXT NOT NULL,
        threadId TEXT,
        status TEXT
      );
      CREATE TABLE claim_keys (
        scope TEXT NOT NULL,
        key TEXT NOT NULL,
        claimId INTEGER NOT NULL REFERENCES claims(id),
        PRIMARY KEY (scope, key)
      );
      CREATE TABLE tracking (
        scope TEXT NOT NULL,
        threadId TEXT NOT NULL,
        taskId TEXT NOT NULL,
        status TEXT NOT NULL,
        PRIMARY KEY (scope, threadId)
      );
      CREATE TABLE reports (
        id INTEGER PRIMARY KEY,
        scope TEXT NOT NULL,
        key TEXT NOT NULL,
        payload TEXT,
        UNIQUE (scope, key)
      );
    `, `
      ALTER TABLE claims ADD COLUMN retryAllowed INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE claims ADD COLUMN baseline INTEGER;
      ALTER TABLE tracking ADD COLUMN projectId TEXT;
      ALTER TABLE tracking ADD COLUMN turn INTEGER NOT NULL DEFAULT 1;
      CREATE INDEX tracking_scope_status ON tracking (scope, status);
    `, `
      ALTER TABLE tracking ADD COLUMN prUrl TEXT;
      ALTER TABLE tracking ADD COLUMN prState TEXT;
      ALTER TABLE tracking ADD COLUMN prRevision INTEGER NOT NULL DEFAULT 0;
    `, `
      ALTER TABLE claims ADD COLUMN spawnRequested INTEGER NOT NULL DEFAULT 0;
    `, `
      ALTER TABLE claims ADD COLUMN attemptToken TEXT;
      ALTER TABLE claims ADD COLUMN threadObserved TEXT;
    `, `
      UPDATE reports SET payload = json_set(payload, '$.reportId', key)
      WHERE payload IS NOT NULL
        AND json_type(payload, '$.outboxId') IS NULL
        AND json_type(payload, '$.reportId') IS NULL;
    `, `
      ALTER TABLE claims ADD COLUMN startTitle TEXT;
    `, `
      ALTER TABLE tracking ADD COLUMN followUpClaimId INTEGER REFERENCES claims(id);
      ALTER TABLE claims ADD COLUMN followUpTextHash TEXT;
      UPDATE tracking SET followUpClaimId = (
        SELECT id FROM claims WHERE claims.scope = tracking.scope AND claims.threadId = tracking.threadId
          AND claims.status = 'running' AND claims.baseline IS NOT NULL
        ORDER BY id DESC LIMIT 1
      ) WHERE tracking.status IN ('running', 'waiting_for_input');
    `, `
      ALTER TABLE claims ADD COLUMN failureSummary TEXT;
      ALTER TABLE reports ADD COLUMN projectId TEXT;
      ALTER TABLE reports ADD COLUMN legacyCommand INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE tracking RENAME TO tracking_old;
      CREATE TABLE tracking (
        scope TEXT NOT NULL,
        threadId TEXT NOT NULL,
        taskId TEXT NOT NULL,
        status TEXT NOT NULL,
        projectId TEXT,
        turn INTEGER NOT NULL,
        prUrl TEXT,
        prState TEXT,
        prRevision INTEGER NOT NULL DEFAULT 0,
        followUpClaimId INTEGER REFERENCES claims(id),
        commandId TEXT,
        legacyCommand INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (scope, threadId, taskId)
      );
      INSERT INTO tracking
      SELECT old.scope, old.threadId, old.taskId, old.status, old.projectId, old.turn, old.prUrl, old.prState,
        old.prRevision, old.followUpClaimId, (
        SELECT substr(keys.key, 8) FROM claim_keys AS keys JOIN claims ON claims.id = keys.claimId
        WHERE keys.scope = old.scope AND claims.threadId = old.threadId AND keys.key LIKE 'outbox:%'
          AND claims.status IS NOT NULL
          AND (old.followUpClaimId IS NULL OR claims.id = old.followUpClaimId)
        ORDER BY claims.id DESC, keys.rowid LIMIT 1
      ), 1 FROM tracking_old AS old;
      DROP TABLE tracking_old;
      CREATE INDEX tracking_scope_status ON tracking (scope, status);
      CREATE TABLE directory_advertisements (
        scope TEXT NOT NULL,
        threadId TEXT NOT NULL,
        projectId TEXT NOT NULL,
        PRIMARY KEY (scope, threadId)
      );
    `, `
      ALTER TABLE claims ADD COLUMN optionsSignature TEXT;
    `]);
    const columns = new Set((this.db.prepare("PRAGMA table_info(tracking)").all() as { name: string }[]).map(col => col.name));
    if (columns.has("legacyCommand")) {
      // NULL until the history behind the old, movable idle cursor has been checked.
      if (!columns.has("commandSeq")) this.db.prepare("ALTER TABLE tracking ADD COLUMN commandSeq INTEGER").run();
      this.db.prepare("CREATE INDEX IF NOT EXISTS tracking_unchecked ON tracking (scope, threadId) WHERE commandSeq IS NULL").run();
      if (!columns.has("answerId")) this.db.prepare("ALTER TABLE tracking ADD COLUMN answerId TEXT").run();
      if (!columns.has("turnId")) this.db.prepare("ALTER TABLE tracking ADD COLUMN turnId TEXT").run();
      if (!columns.has("turnStartedAt")) this.db.prepare("ALTER TABLE tracking ADD COLUMN turnStartedAt INTEGER").run();
      for (const name of ["reconcileSeq", "reconcileUpdatedAt", "idleSeq", "prSeq", "waitingBackground", "legacyDoneSent", "legacyDoneBlocked", "wireRevision", "awaitingTurnStart", "recovering", "recoveredFollowUp", "prUnsent"]) {
        if (!columns.has(name)) {
          this.db.prepare(`ALTER TABLE tracking ADD COLUMN ${name} INTEGER NOT NULL DEFAULT 0`).run();
        }
      }
      const claimColumns = new Set((this.db.prepare("PRAGMA table_info(claims)").all() as { name: string }[]).map(col => col.name));
      if (!claimColumns.has("taskId")) this.db.prepare("ALTER TABLE claims ADD COLUMN taskId TEXT").run();
      if (!claimColumns.has("startFailureCode")) this.db.prepare("ALTER TABLE claims ADD COLUMN startFailureCode TEXT").run();
      // Failures recorded before these columns existed have no window, so they stay settled.
      if (!columns.has("failedAt")) this.db.prepare("ALTER TABLE tracking ADD COLUMN failedAt INTEGER").run();
      if (!columns.has("failedSeq")) this.db.prepare("ALTER TABLE tracking ADD COLUMN failedSeq INTEGER").run();
      if (!columns.has("failedTurnId")) this.db.prepare("ALTER TABLE tracking ADD COLUMN failedTurnId TEXT").run();
      if (!columns.has("failedRequestId")) this.db.prepare("ALTER TABLE tracking ADD COLUMN failedRequestId TEXT").run();
      this.db.prepare("CREATE INDEX IF NOT EXISTS tracking_scope_status_thread ON tracking (scope, status, threadId)").run();
    }
    this.db.prepare(`CREATE TABLE IF NOT EXISTS runner_targets (
      scope TEXT NOT NULL, taskId TEXT NOT NULL, softwareTargetId TEXT NOT NULL, PRIMARY KEY(scope, taskId)
    )`).run();
    this.db.prepare(`CREATE TABLE IF NOT EXISTS runner_controls (
      scope TEXT NOT NULL, threadId TEXT NOT NULL, archived INTEGER, serviceTier TEXT, PRIMARY KEY(scope, threadId)
    )`).run();
    this.db.prepare(`CREATE TABLE IF NOT EXISTS runner_receipts (
      claimId INTEGER PRIMARY KEY REFERENCES claims(id), forkId TEXT, details TEXT
    )`).run();
    this.db.prepare(`CREATE TABLE IF NOT EXISTS runner_queued_followups (
      claimId INTEGER PRIMARY KEY REFERENCES claims(id), queuedMessageId TEXT NOT NULL,
      commandId TEXT, answerId TEXT, followUpClaimId INTEGER REFERENCES claims(id), turnStartedAt INTEGER, legacyCommand INTEGER
    )`).run();
    if (!(this.db.prepare("PRAGMA table_info(runner_queued_followups)").all() as { name: string }[]).some(col => col.name === "retryKey")) {
      this.db.prepare("ALTER TABLE runner_queued_followups ADD COLUMN retryKey TEXT").run();
    }
    if (!(this.db.prepare("PRAGMA table_info(runner_queued_followups)").all() as { name: string }[]).some(col => col.name === "retryAfterSeq")) {
      this.db.prepare("ALTER TABLE runner_queued_followups ADD COLUMN retryAfterSeq INTEGER NOT NULL DEFAULT 0").run();
    }
    const reportColumns = new Set((this.db.prepare("PRAGMA table_info(reports)").all() as { name: string }[]).map(col => col.name));
    if (reportColumns.has("legacyCommand")) {
      if (!reportColumns.has("ownershipChecked")) this.db.prepare("ALTER TABLE reports ADD COLUMN ownershipChecked INTEGER NOT NULL DEFAULT 0").run();
      this.db.prepare("CREATE INDEX IF NOT EXISTS reports_unchecked ON reports (scope) WHERE ownershipChecked = 0 AND payload IS NOT NULL").run();
      if (!reportColumns.has("legacyStatus")) this.db.prepare("ALTER TABLE reports ADD COLUMN legacyStatus TEXT").run();
      if (!reportColumns.has("trackingTurn")) this.db.prepare("ALTER TABLE reports ADD COLUMN trackingTurn INTEGER").run();
      if (!reportColumns.has("trackingIdleSeq")) this.db.prepare("ALTER TABLE reports ADD COLUMN trackingIdleSeq INTEGER").run();
      // Earlier versions could infer any PR state from reply text. Keep the
      // tracked URL for provider verification, but never replay an old verdict.
      // Upgrade atomically before even a live event can flush the queue.
      if (!columns.has("prStateVerified")) this.db.transaction(() => {
        this.db.prepare("ALTER TABLE tracking ADD COLUMN prStateVerified INTEGER NOT NULL DEFAULT 0").run();
        this.db.prepare(`UPDATE reports SET
          payload = json_remove(json_set(payload, '$.status',
            CASE WHEN json_extract(payload, '$.status') IN ('pr_opened', 'done') THEN 'idle'
                 ELSE json_extract(payload, '$.status') END), '$.prState', '$.prUrl'),
          legacyStatus = 'running'
          WHERE payload IS NOT NULL AND (json_extract(payload, '$.prState') IS NOT NULL
            OR json_extract(payload, '$.prUrl') IS NOT NULL
            OR (key NOT LIKE 'ack:%' AND json_extract(payload, '$.status') IN ('done', 'pr_opened')
              AND EXISTS (SELECT 1 FROM tracking t WHERE t.scope = reports.scope AND t.prUrl IS NOT NULL
                AND t.threadId = json_extract(payload, '$.externalThreadId')
                AND t.taskId = json_extract(payload, '$.taskId'))))`).run();
      })();
      // prUnsent was added after the SDK migrations. Version this repair only
      // once the column exists, including on a fresh install.
      this.db.transaction(() => {
        if (this.db.pragma("user_version", { simple: true }) !== 0) return;
        this.db.prepare(`UPDATE tracking SET prUnsent = 1
          WHERE status = 'pr_opened' AND prState IN ('open', 'draft')`).run();
        this.db.pragma("user_version = 1");
      })();
    }
  }

  forkThread(claimId: number) {
    return this.db.prepare("SELECT forkId FROM runner_receipts WHERE claimId = ?").pluck().get(claimId) as string | undefined;
  }

  saveFork(claimId: number, forkId: string) {
    this.db.prepare("INSERT OR IGNORE INTO runner_receipts (claimId, forkId) VALUES (?, ?)").run(claimId, forkId);
  }

  private saveReceipt(claimId: number, { archived, turnId, turnStartedAt, summary, recoveredFromFailed }: Report) {
    const details = JSON.stringify({ archived, turnId, turnStartedAt, summary, recoveredFromFailed });
    if (details === "{}") return;
    this.db.prepare(`INSERT INTO runner_receipts (claimId, details) VALUES (?, ?)
      ON CONFLICT(claimId) DO UPDATE SET details = excluded.details`).run(claimId, details);
  }

  receiptDetails(claimId: number): Pick<Report, "archived" | "turnId" | "turnStartedAt" | "summary" | "recoveredFromFailed"> {
    const json = this.db.prepare("SELECT details FROM runner_receipts WHERE claimId = ?").pluck().get(claimId) as string | null;
    return json ? JSON.parse(json) : {};
  }

  threadSettings(scope: string, threadId: string) {
    return this.db.prepare("SELECT archived, serviceTier FROM runner_controls WHERE scope = ? AND threadId = ?")
      .get(scope, threadId) as { archived: number | null; serviceTier: string | null } | undefined;
  }

  saveThreadSettings(scope: string, threadId: string, archived?: boolean, serviceTier?: string) {
    if (archived === undefined && !serviceTier) return;
    this.db.prepare(`INSERT INTO runner_controls VALUES (?, ?, ?, ?)
      ON CONFLICT(scope, threadId) DO UPDATE SET archived = coalesce(excluded.archived, archived),
      serviceTier = coalesce(excluded.serviceTier, serviceTier)`).run(scope, threadId, archived === undefined ? null : Number(archived), serviceTier ?? null);
  }

  acknowledgeSettings(claim: Claim, report: Report) {
    this.db.transaction(() => {
      this.db.prepare("UPDATE claims SET status = ? WHERE id = ?").run(report.status, claim.id);
      this.enqueue(claim.scope, `ack:${report.outboxId}`, report);
    })();
  }

  private identity(command: ClaimedCommand) {
    const keys = [`outbox:${command.outboxId}`, `operation:${command.idempotencyKey}`];
    const options = command.kind === "start" ? command.options : undefined;
    const control: unknown[] = command.kind === "update_settings" ? [command.settings]
      : command.kind === "control" ? [command.action, command.expectedTurnId, command.controlParams]
      : command.kind === "answer_interaction"
      ? [command.interactionId, command.expectedTurnId, command.interactionResponse]
      : command.kind !== "start" && (command.expectedTurnId || (command.kind === "message" && command.delivery))
        ? [command.expectedTurnId, command.kind === "message" ? command.delivery : undefined] : [];
    if (command.kind === "message" && (command.options || command.sendAt !== undefined || command.compactFirst !== undefined)) {
      control.push({ options: command.options, sendAt: command.sendAt, compactFirst: command.compactFirst });
    }
    // Preserve existing v1 fingerprints when there was no delegation metadata.
    const identity = delegation(command);
    if (identity.authority !== "runner" || identity.initiatorUserId || identity.grantRevision !== undefined) {
      control.push(identity);
    }
    const signature = fingerprint(command.kind, command.taskId, command.targetId, command.text,
      command.workUrl, command.authorName, "externalThreadId" in command ? command.externalThreadId : null, ...control);
    const extra = options && (options.serviceTier || options.sessionOptions || options.workspaceMode || options.hostId ||
      options.plan !== undefined || options.forkFrom) ? [options] : [];
    const optionsSignature = fingerprint(options?.providerId, options?.model, options?.reasoningLevel,
      options?.baseBranch, command.optionRefusal, ...extra);
    return { keys, signature, optionsSignature };
  }

  lookup(scope: string, command: ClaimedCommand) {
    const { keys, signature, optionsSignature } = this.identity(command);
    const matches = this.db.prepare(`
      SELECT DISTINCT claims.* FROM claims JOIN claim_keys ON claims.id = claim_keys.claimId
      WHERE claim_keys.scope = ? AND claim_keys.key IN (?, ?)
    `).all(scope, ...keys) as Claim[];
    const [previous] = matches;
    if (matches.length > 1 || (previous && previous.signature !== signature) ||
        (previous && previous.optionsSignature !== null && previous.optionsSignature !== optionsSignature) ||
        (command.kind === "start" && previous && previous.startTitle !== null && previous.startTitle !== (command.title ?? ""))) {
      throw new RunnerError("Context reused a command identity with different data.");
    }
    if (!previous) return;
    const legacyRunOptionsRefused = previous.optionsSignature === null &&
      Boolean(previous.status || previous.spawnRequested) && optionsSignature !== noOptionsSignature;
    return { ...previous, legacyRunOptionsRefused };
  }

  claim(scope: string, command: ClaimedCommand, baseline: number | null): { claim: Claim; first: boolean } {
    const { keys, signature, optionsSignature } = this.identity(command);
    return this.db.transaction(() => {
      const previous = this.lookup(scope, command);
      if (command.taskId && command.softwareTargetId) {
        this.db.prepare("INSERT OR IGNORE INTO runner_targets VALUES (?, ?, ?)").run(scope, command.taskId, command.softwareTargetId);
        if (this.softwareTarget(scope, command.taskId) !== command.softwareTargetId) {
          throw new RunnerError("Context changed the software target of an existing task.");
        }
      }
      // An empty string records an untitled start. NULL represents an older
      // claim whose title was never tracked, or a command that is not a start.
      const startTitle = command.kind === "start" ? command.title ?? "" : null;
      const id = previous?.id ?? Number(this.db.prepare(
        "INSERT INTO claims (scope, signature, baseline, startTitle, optionsSignature) VALUES (?, ?, ?, ?, ?)",
      ).run(scope, signature, baseline, startTitle, optionsSignature).lastInsertRowid);
      // Earlier plugin versions did not record options. Only the first replay fills that gap.
      if (previous?.optionsSignature === null && !previous.legacyRunOptionsRefused) {
        this.db.prepare("UPDATE claims SET optionsSignature = ? WHERE id = ?").run(optionsSignature, id);
      }
      if (previous?.startTitle === null && startTitle !== null && !previous.legacyRunOptionsRefused) {
        this.db.prepare("UPDATE claims SET startTitle = ? WHERE id = ?").run(startTitle, id);
      }
      const insert = this.db.prepare("INSERT OR IGNORE INTO claim_keys VALUES (?, ?, ?)");
      for (const key of keys) insert.run(scope, key, id);
      if (previous?.retryAllowed) this.db.prepare("UPDATE claims SET retryAllowed = 0 WHERE id = ?").run(id);
      return { claim: previous ?? { id, scope, signature, optionsSignature, startTitle, failureSummary: null, startFailureCode: null, status: null, threadId: null, retryAllowed: 0, baseline, spawnRequested: 0, attemptToken: null, threadObserved: null },
        first: !previous || previous.retryAllowed === 1 };
    })();
  }

  prepareSpawn(id: number, attemptToken: string) {
    return Boolean(this.db.prepare("UPDATE claims SET spawnRequested = 1, attemptToken = ? WHERE id = ? AND threadObserved IS NULL AND status IS NULL")
      .run(attemptToken, id).changes);
  }

  admitSpawn(id: number, scope: string, attemptToken: string, threadId: string): boolean {
    const admitted = this.db.prepare(`
      UPDATE claims SET threadObserved = ?
      WHERE id = ? AND scope = ? AND attemptToken = ? AND status IS NULL AND (threadObserved IS NULL OR threadObserved = ?)
    `).run(threadId, id, scope, attemptToken, threadId);
    return Boolean(admitted.changes);
  }

  retryPreflight(id: number) {
    // Never release an attempt that may have crossed the spawn or fork boundary.
    this.db.prepare(`UPDATE claims SET retryAllowed = 1 WHERE id = ? AND status IS NULL
      AND spawnRequested = 0 AND attemptToken IS NULL AND threadObserved IS NULL AND threadId IS NULL`).run(id);
  }

  release(claim: Claim) {
    this.db.prepare("UPDATE claims SET retryAllowed = 1, spawnRequested = 0, attemptToken = NULL, threadObserved = NULL WHERE id = ?").run(claim.id);
  }

  complete(claim: Claim, projectId: string, report: ThreadReport & { taskId: string; outboxId: string },
    followUpTextHash: string | null, legacyCommand: boolean, turn: {
      startedAt?: number; precedingId?: string; awaitingStart?: boolean; queuedMessageId?: string; nativeAnswer?: boolean; executionBaseline?: number; retryKey?: string; privateBeforeRetry?: boolean;
    } = {}) {
    const { taskId, outboxId, externalThreadId: threadId, status } = report;
    this.db.transaction(() => {
      this.db.prepare("UPDATE claims SET threadId = ?, taskId = ?, status = ?, followUpTextHash = ? WHERE id = ?")
        .run(threadId, taskId, status, followUpTextHash, claim.id);
      if (turn.queuedMessageId) {
        // A queued follow-up temporarily takes over tracking from the turn ahead of it.
        const prior = this.tracked(claim.scope, threadId, taskId);
        const live = prior && (prior.status === "running" || prior.status === "waiting_for_input") &&
          !prior.awaitingTurnStart && (!turn.precedingId || !prior.turnId || prior.turnId === turn.precedingId) ? prior : undefined;
        this.db.prepare(`INSERT INTO runner_queued_followups
          (claimId, queuedMessageId, commandId, answerId, followUpClaimId, turnStartedAt, legacyCommand, retryKey) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
          .run(claim.id, turn.queuedMessageId, live?.commandId ?? null, live?.answerId ?? null, live?.followUpClaimId ?? null,
            live?.turnStartedAt ?? null, live?.legacyCommand ?? null, turn.retryKey ?? null);
      }
      this.db.prepare(`
        INSERT INTO tracking (scope, threadId, taskId, projectId, status, followUpClaimId, commandId, answerId, turn, legacyCommand, turnId, turnStartedAt, awaitingTurnStart, recovering, reconcileSeq, commandSeq, recoveredFollowUp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, (SELECT coalesce(max(turn), 0) + 1 FROM tracking WHERE scope = ? AND threadId = ?), ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (scope, threadId, taskId) DO UPDATE SET status = excluded.status, projectId = excluded.projectId,
          followUpClaimId = excluded.followUpClaimId, commandId = excluded.commandId, answerId = excluded.answerId, turn = excluded.turn,
          turnId = excluded.turnId, turnStartedAt = excluded.turnStartedAt, awaitingTurnStart = excluded.awaitingTurnStart,
          legacyCommand = excluded.legacyCommand, reconcileSeq = excluded.reconcileSeq, reconcileUpdatedAt = 0, idleSeq = 0, prSeq = 0, waitingBackground = 0, legacyDoneSent = 0, legacyDoneBlocked = 0,
          failedAt = NULL, failedSeq = NULL, failedTurnId = NULL, failedRequestId = NULL,
          recovering = excluded.recovering, commandSeq = excluded.commandSeq,
          recoveredFollowUp = CASE WHEN excluded.followUpClaimId IS NULL THEN max(excluded.recoveredFollowUp, tracking.recoveredFollowUp, tracking.followUpClaimId IS NOT NULL) ELSE 0 END
      `).run(claim.scope, threadId, taskId, projectId, status, followUpTextHash === null ? null : claim.id,
        turn.nativeAnswer ? null : outboxId, turn.nativeAnswer ? outboxId : null, claim.scope, threadId, Number(legacyCommand),
        report.turnId ?? turn.precedingId ?? null, turn.startedAt ?? null, Number(!!turn.awaitingStart), Number(!!report.recoveredFromFailed),
        turn.executionBaseline ?? 0, turn.executionBaseline ?? claim.baseline ?? 0, Number(!!turn.privateBeforeRetry || !!turn.nativeAnswer));
      this.saveReceipt(claim.id, report);
      this.enqueue(claim.scope, `ack:${outboxId}`, report, projectId);
    })();
  }

  isStartCommand(scope: string, commandId: string | null) {
    return Boolean(commandId && this.db.prepare(`SELECT 1 FROM claims JOIN claim_keys ON claims.id = claim_keys.claimId
      WHERE claim_keys.scope = ? AND key = ? AND startTitle IS NOT NULL`).get(scope, `outbox:${commandId}`));
  }

  rememberQueuedRetry(claimId: number, retryKey: string, afterSeq: number) {
    this.db.prepare("UPDATE runner_queued_followups SET retryKey = ?, retryAfterSeq = ? WHERE claimId = ? AND retryKey IS NULL")
      .run(retryKey, afterSeq, claimId);
  }

  queuedClaimId(scope: string, tracked: Tracking) {
    // Retries have no message reference or text hash. Keep them on the ordinary
    // turn observer and resolve the queued claim through its original outbox ID.
    if (tracked.followUpClaimId !== null) return tracked.followUpClaimId;
    if (!tracked.commandId) return;
    return this.db.prepare(`SELECT claimId FROM claim_keys JOIN runner_queued_followups USING (claimId)
      WHERE scope = ? AND key = ?`).pluck().get(scope, `outbox:${tracked.commandId}`) as number | undefined;
  }

  queuedFollowUp(claimId: number) {
    return this.db.prepare("SELECT * FROM runner_queued_followups WHERE claimId = ?").get(claimId) as QueuedFollowUp | undefined;
  }

  acceptFollowUp(claimId: number, turnId: string) {
    this.db.prepare("UPDATE tracking SET turnId = ?, awaitingTurnStart = 0 WHERE followUpClaimId = ? AND awaitingTurnStart = 1")
      .run(turnId, claimId);
  }

  // Resolving or skipping a control does not start a new turn. Preserve the
  // follow-up and idle cursors that fence output from unrelated BB turns.
  acknowledgeControl(claim: Claim, projectId: string, report: ThreadReport & { taskId: string; outboxId: string },
    updateStatus: boolean, deleted?: { claimId: number; turn: number; idleSeq: number }) {
    this.db.transaction(() => {
      this.db.prepare("UPDATE claims SET threadId = ?, status = ? WHERE id = ?")
        .run(report.externalThreadId, report.status, claim.id);
      // v1 routes progress after an answer to its receipt. Keep that separate
      // from the execution ID, and never redirect the queued turn behind it.
      if (updateStatus) this.db.prepare(`
        UPDATE tracking SET status = ?, answerId = CASE WHEN awaitingTurnStart THEN answerId ELSE ? END, recovering = ?
        WHERE scope = ? AND threadId = ? AND taskId = ?
      `).run(report.status, report.status === "running" ? report.outboxId : null, Number(!!report.recoveredFromFailed), claim.scope, report.externalThreadId, report.taskId);
      if (deleted) {
        const prior = report.status === "running" ? this.queuedFollowUp(deleted.claimId) : undefined;
        this.db.prepare(`UPDATE tracking SET status = ?, awaitingTurnStart = 0, waitingBackground = 0,
          followUpClaimId = ?, commandId = coalesce(?, commandId), answerId = ?, legacyCommand = coalesce(?, legacyCommand),
          turnId = ?, turnStartedAt = ?, idleSeq = ?, reconcileSeq = ?
          WHERE scope = ? AND threadId = ? AND taskId = ? AND turn = ? AND awaitingTurnStart = 1`)
          .run(report.status, prior?.followUpClaimId ?? null, prior?.commandId ?? null, prior?.answerId ?? null, prior?.legacyCommand ?? null,
            report.turnId ?? null, prior?.turnStartedAt ?? null, deleted.idleSeq, deleted.idleSeq,
            claim.scope, report.externalThreadId, report.taskId, deleted.turn);
        this.db.prepare("DELETE FROM runner_queued_followups WHERE claimId = ?").run(deleted.claimId);
      }
      this.saveReceipt(claim.id, report);
      this.enqueue(claim.scope, `ack:${report.outboxId}`, report, projectId);
    })();
  }

  failCommand(claim: Claim, projectId: string, report: Report & { outboxId: string; summary: string }, rejectedAfterAdmission: boolean) {
    return this.db.transaction(() => {
      const recorded = this.db.prepare(`
        UPDATE claims SET status = 'failed', failureSummary = ?, startFailureCode = ?, retryAllowed = 0, attemptToken = NULL,
          threadObserved = NULL, threadId = coalesce(?, threadId)
        WHERE id = ? AND (threadObserved IS NULL OR ? = 1) AND (status IS NULL OR failureSummary = ?)
      `).run(report.summary, report.startFailureCode ?? null, report.externalThreadId ?? null, claim.id, Number(rejectedAfterAdmission), report.summary);
      if (!recorded.changes) return false;
      this.enqueue(claim.scope, `ack:${report.outboxId}`, report, projectId);
      return true;
    })();
  }

  tracked(scope: string, threadId: string, taskId?: string): Tracking | undefined {
    return this.db.prepare(`
      SELECT tracking.*, claims.baseline AS followUpBaseline, claims.followUpTextHash FROM tracking
      LEFT JOIN claims ON claims.id = tracking.followUpClaimId
      WHERE tracking.scope = ? AND tracking.threadId = ? AND (? IS NULL OR tracking.taskId = ?)
      ORDER BY tracking.turn DESC LIMIT 1
    `)
      .get(scope, threadId, taskId ?? null, taskId ?? null) as Tracking | undefined;
  }

  uncheckedTracking(scope: string, threadId?: string) {
    return this.db.prepare(`
      SELECT tracking.*, claims.baseline AS followUpBaseline, claims.followUpTextHash FROM tracking
      LEFT JOIN claims ON claims.id = tracking.followUpClaimId
      WHERE tracking.scope = ? AND (? IS NULL OR tracking.threadId = ?) AND
        (commandSeq IS NULL OR (tracking.threadId, tracking.taskId) IN (
          SELECT json_extract(payload, '$.externalThreadId'), json_extract(payload, '$.taskId') FROM reports
          WHERE scope = ? AND ownershipChecked = 0 AND payload IS NOT NULL AND key NOT LIKE 'ack:%'
        ))
    `).all(scope, threadId ?? null, threadId ?? null, scope) as Tracking[];
  }

  uncheckedReports(scope: string, row: Tracking) {
    const pending = this.db.prepare(`SELECT id, key, trackingTurn, trackingIdleSeq, payload FROM reports
      WHERE scope = ? AND ownershipChecked = 0 AND payload IS NOT NULL AND key NOT LIKE 'ack:%'
        AND json_extract(payload, '$.externalThreadId') = ? AND json_extract(payload, '$.taskId') = ? ORDER BY id`)
      .all(scope, row.threadId, row.taskId) as {
        id: number; key: string; trackingTurn: number | null; trackingIdleSeq: number | null; payload: string;
      }[];
    return pending.map(({ payload, ...entry }) => ({ ...entry, report: parseQueuedReport(payload) }));
  }

  // Answers redirect outbox IDs, so look up the execution by its BB
  // reference, including prior messages no longer on the tracking row.
  legacyFollowUps(scope: string, row: Tracking) {
    return this.db.prepare(`SELECT id, followUpTextHash FROM claims WHERE scope = ? AND threadId = ?
      AND (taskId IS NULL OR taskId = ?) AND followUpTextHash IS NOT NULL`)
      .all(scope, row.threadId, row.taskId) as { id: number; followUpTextHash: string }[];
  }

  legacyExecution(scope: string, row: Tracking, outboxId: string) {
    const claim = this.db.prepare(`SELECT c.id FROM claim_keys k JOIN claims c ON c.id = k.claimId
      WHERE k.scope = ? AND k.key = ? AND c.threadId = ? AND (c.taskId IS NULL OR c.taskId = ?) AND c.status = 'running'
        AND c.followUpTextHash IS NULL AND c.startTitle IS NULL`)
      .pluck().get(scope, `outbox:${outboxId}`, row.threadId, row.taskId) as number | undefined;
    return claim && this.receiptDetails(claim).turnId;
  }

  observationId(scope: string, key: string) {
    return this.db.prepare("SELECT id FROM reports WHERE scope = ? AND key = ?").pluck().get(scope, key) as number | undefined;
  }

  // Commit the check and the outbox decision together. Keep deduplication
  // keys even for discarded reports, so a reload cannot replay them.
  validateOwnership(scope: string, row: Tracking, commandSeq: number, privateSeq: number | undefined,
    scoped: boolean, reports: { id: number; report?: Report }[], settlement?: Report) {
    const { threadId, taskId } = row;
    this.db.transaction(() => {
      const update = this.db.prepare("UPDATE reports SET ownershipChecked = 1, payload = ? WHERE id = ? AND scope = ?");
      for (const { id, report } of reports) update.run(report ? JSON.stringify(report) : null, id, scope);
      if (settlement?.reportId) this.enqueue(scope, settlement.reportId, settlement, row.projectId ?? undefined,
        Boolean(row.legacyCommand), settlement.status === "idle" ? "done" : null, row.turn, row.idleSeq);
      this.db.prepare(`UPDATE tracking SET commandSeq = ?, reconcileSeq = max(reconcileSeq, ?), recoveredFollowUp = max(recoveredFollowUp, ?)
        WHERE scope = ? AND threadId = ? AND taskId = ?`)
        .run(commandSeq, commandSeq, Number(scoped), scope, threadId, taskId);
      if (!row.commandId && row.answerId && row.status === "failed") {
        this.db.prepare("UPDATE tracking SET failedAt = NULL WHERE scope = ? AND threadId = ? AND taskId = ?")
          .run(scope, threadId, taskId);
      }
      if (scoped && !row.waitingBackground && (row.status === "idle" || row.status === "done" || row.status === "pr_opened")) {
        this.keepLaterTurnsInBb(scope, threadId, taskId);
      }
      // If the old cursor crossed private input, neither its PR nor its
      // recovery window is trustworthy. Otherwise ordinary catch-up can still
      // deliver a missed result that preceded the private input.
      if (privateSeq !== undefined && privateSeq <= Math.max(row.idleSeq, row.reconcileSeq, row.prSeq, row.failedSeq ?? 0)) {
        this.keepLaterTurnsInBb(scope, threadId, taskId);
        this.db.prepare(`UPDATE tracking SET prUrl = NULL, prState = NULL, prStateVerified = 0, failedAt = NULL, waitingBackground = 0,
            status = CASE WHEN ? = 'failed' THEN 'failed' WHEN status IN ('running', 'waiting_for_input', 'pr_opened') THEN 'idle' ELSE status END,
            idleSeq = max(idleSeq, ?)
          WHERE scope = ? AND threadId = ? AND taskId = ?`).run(settlement?.status ?? null, privateSeq, scope, threadId, taskId);
      }
    })();
  }

  approvedFollowUps(scope: string, threadId: string, lastClaimId: number) {
    return this.db.prepare(`
      SELECT id, followUpTextHash FROM claims
      WHERE scope = ? AND threadId = ? AND id <= ? AND followUpTextHash IS NOT NULL
      ORDER BY id DESC LIMIT 100
    `).all(scope, threadId, lastClaimId) as { id: number; followUpTextHash: string }[];
  }

  /** Only start commands record a title, even an empty one. */
  // Starts recorded before claims kept their task count only on a thread that has one task.
  startedThread(scope: string, threadId: string, taskId: string): boolean {
    return Boolean(this.db.prepare(`
      SELECT 1 FROM claims WHERE scope = @scope AND threadId = @threadId AND startTitle IS NOT NULL AND (taskId = @taskId OR
        (taskId IS NULL AND NOT EXISTS (SELECT 1 FROM tracking WHERE scope = @scope AND threadId = @threadId AND taskId <> @taskId)))
    `).get({ scope, threadId, taskId }));
  }

  countThreads(scope: string): number {
    const row = this.db.prepare("SELECT count(DISTINCT threadId) AS count FROM tracking WHERE scope = ?").get(scope) as { count: number };
    return row.count;
  }

  recentThreads(scope: string, offset: number) {
    return this.db.prepare(`
      SELECT taskId, threadId, status FROM tracking WHERE scope = ?
      ORDER BY status IN ('queued', 'running', 'waiting_for_input') DESC, followUpClaimId DESC, rowid DESC
      LIMIT 100 OFFSET ?
    `).all(scope, offset) as Pick<Tracking, "taskId" | "threadId" | "status">[];
  }

  recoverableThreads(scope: string, onlyPullRequests = false): Tracking[] {
    return this.db.prepare(`
      SELECT tracking.*, claims.baseline AS followUpBaseline, claims.followUpTextHash FROM tracking
      LEFT JOIN claims ON claims.id = tracking.followUpClaimId
      WHERE tracking.scope = ? AND (
        tracking.status = 'pr_opened'
        OR (tracking.prUrl IS NOT NULL AND (
          (tracking.status = 'done' AND tracking.prState IS NOT 'merged')
          OR (tracking.status IN ('idle', 'done') AND tracking.prStateVerified = 0)))
        OR (tracking.status IN ('queued', 'running', 'waiting_for_input') AND (tracking.waitingBackground = 1 OR tracking.idleSeq > 0 OR tracking.awaitingTurnStart = 1)
          AND tracking.turn = (SELECT max(latest.turn) FROM tracking AS latest WHERE latest.scope = tracking.scope AND latest.threadId = tracking.threadId))
        OR (tracking.status = 'idle' AND tracking.idleSeq = 0 AND tracking.followUpClaimId IS NULL
          AND tracking.turn = (SELECT max(latest.turn) FROM tracking AS latest WHERE latest.scope = tracking.scope AND latest.threadId = tracking.threadId))
        OR (? = 0 AND (
          tracking.status IN ('queued', 'running', 'waiting_for_input')
          OR (tracking.status = 'idle' AND tracking.idleSeq = 0)
        ) AND tracking.turn = (SELECT max(latest.turn) FROM tracking AS latest WHERE latest.scope = tracking.scope AND latest.threadId = tracking.threadId))
      )
    `).all(scope, Number(onlyPullRequests)) as Tracking[];
  }

  failedRecoveryCandidates(scope: string, now = Date.now()): Tracking[] {
    return (this.db.prepare(`
      SELECT tracking.*, NULL AS followUpBaseline, NULL AS followUpTextHash FROM tracking
      WHERE tracking.scope = ? AND tracking.status = 'failed' AND tracking.failedAt > ?
        AND tracking.turn = (SELECT max(latest.turn) FROM tracking AS latest WHERE latest.scope = tracking.scope AND latest.threadId = tracking.threadId)
    `).all(scope, now - FAILED_RECOVERY_WINDOW_MS) as Tracking[]).filter(row => canRecoverFailure(row, now));
  }

  closeRecovery(scope: string, threadId: string) {
    this.db.prepare("UPDATE tracking SET failedAt = NULL WHERE scope = ? AND threadId = ? AND status = 'failed'").run(scope, threadId);
  }

  // Resume as a turn that starts after the failure. The cursors keep the failed
  // turn, and any result older than the one reported now, out of later reports.
  // A failed follow-up's reference cannot identify the new turn, so drop it, but
  // remember that the environment can hold a PR from other work.
  // Keep a command reference when private BB work came next: the task then
  // settles like a finished follow-up, and later turns and PRs stay in BB.
  beginRecovery(scope: string, row: Tracking, turnId: string, startedAt?: number, completedSeq?: number, settles = false) {
    return Boolean(this.db.prepare(`
      UPDATE tracking SET status = 'running', recovering = 1, turnId = ?, turnStartedAt = ?,
        recoveredFollowUp = max(recoveredFollowUp, followUpClaimId IS NOT NULL),
        followUpClaimId = CASE WHEN ? THEN coalesce(followUpClaimId, (SELECT claimId FROM claim_keys
          WHERE claim_keys.scope = tracking.scope AND key = 'outbox:' || coalesce(tracking.commandId, tracking.answerId))) END,
        awaitingTurnStart = 0, waitingBackground = 0, idleSeq = max(idleSeq, failedSeq), reconcileSeq = max(reconcileSeq, failedSeq, ?)
      WHERE scope = ? AND threadId = ? AND taskId = ? AND turn = ? AND status = 'failed' AND failedAt IS NOT NULL
    `).run(turnId, startedAt ?? null, Number(settles), completedSeq ?? 0, scope, row.threadId, row.taskId, row.turn).changes);
  }

  // Settle like a finished follow-up: later turns and PRs stay in BB.
  keepLaterTurnsInBb(scope: string, threadId: string, taskId: string) {
    this.db.prepare(`UPDATE tracking SET followUpClaimId = coalesce(followUpClaimId, (SELECT claimId FROM claim_keys
      WHERE claim_keys.scope = tracking.scope AND key = 'outbox:' || coalesce(tracking.commandId, tracking.answerId)))
      WHERE scope = ? AND threadId = ? AND taskId = ?`).run(scope, threadId, taskId);
  }

  // Context decides whether the recovery stands. A refused recovery leaves the
  // task failed, unless a later recovery report is still waiting for its answer.
  // Context never stored a PR that a refused report named, so name it again next time.
  settleRecovery(scope: string, threadId: string, taskId: string, accepted: boolean, namedPr = false) {
    if (!accepted) {
      if (namedPr) this.db.prepare("UPDATE tracking SET prUnsent = 1 WHERE scope = ? AND threadId = ? AND taskId = ?").run(scope, threadId, taskId);
      return this.dropUnreportedRecoveries(scope, threadId, taskId);
    }
    this.db.prepare("UPDATE tracking SET recovering = 0 WHERE scope = ? AND threadId = ? AND taskId = ?").run(scope, threadId, taskId);
  }

  // Also covers a runner that stopped between resuming a task and queueing its report.
  dropUnreportedRecoveries(scope: string, threadId?: string, taskId?: string) {
    this.db.prepare(`
      UPDATE tracking SET recovering = 0, status = 'failed'
      WHERE scope = ? AND recovering = 1 AND (? IS NULL OR threadId = ?) AND (? IS NULL OR taskId = ?) AND NOT EXISTS (
        SELECT 1 FROM reports WHERE reports.scope = tracking.scope AND payload IS NOT NULL
          AND json_extract(payload, '$.externalThreadId') = tracking.threadId AND json_extract(payload, '$.taskId') = tracking.taskId
          AND json_extract(payload, '$.recoveredFromFailed') = 1
      )
    `).run(scope, threadId ?? null, threadId ?? null, taskId ?? null, taskId ?? null);
  }

  doneContinuationCandidates(scope: string): Tracking[] {
    return this.db.prepare(`
      SELECT tracking.*, claims.baseline AS followUpBaseline, claims.followUpTextHash FROM tracking
      LEFT JOIN claims ON claims.id = tracking.followUpClaimId
      WHERE tracking.scope = ? AND tracking.status = 'done'
        AND (tracking.followUpClaimId IS NULL OR tracking.prUrl IS NULL)
        AND tracking.turn = (SELECT max(latest.turn) FROM tracking AS latest WHERE latest.scope = tracking.scope AND latest.threadId = tracking.threadId)
    `).all(scope) as Tracking[];
  }

  settledIdleCandidates(scope: string): (Tracking & { isLatest: 0 | 1 })[] {
    return this.db.prepare(`
      SELECT tracking.*, claims.baseline AS followUpBaseline, claims.followUpTextHash,
        CASE WHEN tracking.turn = (SELECT max(latest.turn) FROM tracking AS latest WHERE latest.scope = tracking.scope AND latest.threadId = tracking.threadId)
          THEN 1 ELSE 0 END AS isLatest
      FROM tracking
      LEFT JOIN claims ON claims.id = tracking.followUpClaimId
      WHERE tracking.scope = ? AND tracking.status = 'idle' AND tracking.idleSeq > 0
    `).all(scope) as (Tracking & { isLatest: 0 | 1 })[];
  }

  settledIdleCandidatesForThreads(scope: string, threadIds: readonly string[]): (Tracking & { isLatest: 0 | 1 })[] {
    if (!threadIds.length) return [];
    const results: (Tracking & { isLatest: 0 | 1 })[] = [];
    for (let i = 0; i < threadIds.length; i += 500) {
      const batch = threadIds.slice(i, i + 500);
      const placeholders = batch.map(() => "?").join(", ");
      const rows = this.db.prepare(`
        SELECT tracking.*, claims.baseline AS followUpBaseline, claims.followUpTextHash,
          CASE WHEN tracking.turn = (SELECT max(latest.turn) FROM tracking AS latest WHERE latest.scope = tracking.scope AND latest.threadId = tracking.threadId)
            THEN 1 ELSE 0 END AS isLatest
        FROM tracking
        LEFT JOIN claims ON claims.id = tracking.followUpClaimId
        WHERE tracking.scope = ? AND tracking.status = 'idle' AND tracking.idleSeq > 0
          AND tracking.threadId IN (${placeholders})
      `).all(scope, ...batch) as (Tracking & { isLatest: 0 | 1 })[];
      results.push(...rows);
    }
    return results;
  }

  settledIdleThreadIdsPage(scope: string, afterThreadId: string, limit: number): string[] {
    if (limit <= 0) return [];
    const rows = this.db.prepare(`
      SELECT DISTINCT threadId FROM tracking
      WHERE scope = ? AND status = 'idle' AND idleSeq > 0 AND threadId > ?
      ORDER BY threadId ASC
      LIMIT ?
    `).all(scope, afterThreadId, limit) as { threadId: string }[];
    return rows.map(row => row.threadId);
  }

  idleRowsForThread(scope: string, threadId: string): Tracking[] {
    return this.db.prepare(`
      SELECT tracking.*, claims.baseline AS followUpBaseline, claims.followUpTextHash FROM tracking
      LEFT JOIN claims ON claims.id = tracking.followUpClaimId
      WHERE tracking.scope = ? AND tracking.threadId = ? AND tracking.status = 'idle' AND tracking.idleSeq > 0
      ORDER BY tracking.turn DESC
    `).all(scope, threadId) as Tracking[];
  }

  setWaitingBackground(scope: string, threadId: string, taskId: string, waiting: boolean, idleSeq = 0) {
    this.db.prepare(`
      UPDATE tracking SET waitingBackground = ?, idleSeq = max(idleSeq, ?)
      WHERE scope = ? AND threadId = ? AND taskId = ?
    `).run(Number(waiting), idleSeq, scope, threadId, taskId);
  }

  advanceReconcileCursor(scope: string, threadId: string, taskId: string, seq: number, threadUpdatedAt: number) {
    this.db.prepare(`
      UPDATE tracking SET reconcileSeq = max(reconcileSeq, ?), reconcileUpdatedAt = max(reconcileUpdatedAt, ?)
      WHERE scope = ? AND threadId = ? AND taskId = ?
    `).run(seq, threadUpdatedAt, scope, threadId, taskId);
  }

  setProject(scope: string, threadId: string, projectId: string) {
    this.db.prepare("UPDATE tracking SET projectId = ? WHERE scope = ? AND threadId = ? AND projectId IS NULL")
      .run(projectId, scope, threadId);
  }

  hasRunning(scope: string): boolean {
    return Boolean(this.db.prepare(`
      SELECT 1 FROM tracking WHERE scope = ? AND status IN ('queued', 'running', 'waiting_for_input')
        AND turn = (SELECT max(latest.turn) FROM tracking AS latest WHERE latest.scope = tracking.scope AND latest.threadId = tracking.threadId)
      LIMIT 1
    `).get(scope));
  }

  private softwareTarget(scope: string, taskId: string) {
    return this.db.prepare("SELECT softwareTargetId FROM runner_targets WHERE scope = ? AND taskId = ?")
      .pluck().get(scope, taskId) as string | undefined;
  }

  enqueue(
    scope: string,
    key: string,
    report: Report,
    projectId?: string,
    legacyCommand = false,
    legacyStatus: Report["status"] | null = null,
    trackingTurn: number | null = null,
    trackingIdleSeq: number | null = null,
  ): boolean {
    if (report.taskId) report = { ...report, softwareTargetId: this.softwareTarget(scope, report.taskId) };
    return Boolean(this.db.prepare(
      "INSERT OR IGNORE INTO reports (scope, key, payload, projectId, legacyCommand, legacyStatus, trackingTurn, trackingIdleSeq, ownershipChecked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)",
    ).run(scope, key, JSON.stringify(withRecoveryId(key, report)), projectId ?? null, Number(legacyCommand), legacyStatus, trackingTurn, trackingIdleSeq).changes);
  }

  refuseLegacyReplay(scope: string, command: ClaimedCommand, baseline: number | null, report: Report) {
    return this.db.transaction(() => {
      this.claim(scope, command, baseline);
      const key = `ack:${command.outboxId}`;
      if (this.enqueue(scope, key, report, command.targetId)) return true;
      // The original acknowledgement can only be changed while it is still pending.
      return Boolean(this.db.prepare("UPDATE reports SET payload = ? WHERE scope = ? AND key = ? AND payload IS NOT NULL")
        .run(JSON.stringify(report), scope, key).changes);
    })();
  }

  rememberDirectoryPage(scope: string, threads: readonly { externalThreadId: string; targetId?: string }[]) {
    const insert = this.db.prepare(`
      INSERT INTO directory_advertisements (scope, threadId, projectId) VALUES (?, ?, ?)
      ON CONFLICT (scope, threadId) DO UPDATE SET projectId = excluded.projectId
      WHERE projectId <> excluded.projectId
    `);
    this.db.transaction(() => {
      for (const thread of threads) {
        if (thread.targetId) insert.run(scope, thread.externalThreadId, thread.targetId);
      }
    })();
  }

  wasInDirectory(scope: string, threadId: string, projectId: string) {
    return Boolean(this.db.prepare(
      "SELECT 1 FROM directory_advertisements WHERE scope = ? AND threadId = ? AND projectId = ?",
    ).get(scope, threadId, projectId));
  }

  hasReport(scope: string, key: string): boolean {
    return Boolean(this.db.prepare("SELECT 1 FROM reports WHERE scope = ? AND key = ?").get(scope, key));
  }

  observe(
    scope: string,
    key: string,
    report: Omit<ThreadReport, "reportId"> & { taskId: string },
    legacyCommand: boolean,
    extraKey?: string,
    wireStatus = report.status,
    cursor?: ObservationCursor,
    legacyStatus: Report["status"] | null = null,
    failure?: { seq: number; turnId?: string; requestId?: string },
  ) {
    this.db.transaction(() => {
      const current = this.tracked(scope, report.externalThreadId, report.taskId);
      // A provider lookup can finish after a newer observation. Check the
      // latest row inside the same transaction as the outbox write.
      if (current?.status === "done" && report.status === "pr_opened") return;
      if (current?.prStateVerified && current.prState === "merged" && report.prState && report.prState !== "merged" &&
          (!report.prUrl || report.prUrl === current.prUrl)) return;
      const reportTurn = current?.turn ?? null;
      const reportIdleSeq = current ? Math.max(current.idleSeq, cursor?.idleSeq ?? 0) : null;
      if (!this.enqueue(
        scope,
        key,
        { ...report, reportId: key, status: wireStatus },
        undefined,
        legacyCommand,
        legacyStatus,
        reportTurn,
        reportIdleSeq,
      )) return;
      if (extraKey) this.db.prepare("INSERT OR IGNORE INTO reports (scope, key) VALUES (?, ?)").run(scope, extraKey);
      this.db.prepare(`
        UPDATE tracking SET status = ?, turnId = coalesce(turnId, ?), turnStartedAt = coalesce(?, turnStartedAt),
          awaitingTurnStart = CASE WHEN status = 'queued' AND ? IN ('running', 'failed') THEN 0 ELSE awaitingTurnStart END, idleSeq = max(idleSeq, ?), prSeq = max(prSeq, ?),
          waitingBackground = coalesce(?, CASE WHEN ? IN ('queued', 'running', 'waiting_for_input') THEN waitingBackground ELSE 0 END),
          legacyDoneBlocked = coalesce(?, legacyDoneBlocked),
          legacyDoneSent = CASE WHEN ? = 'running' OR (? = 'idle' AND ? > idleSeq) THEN 0 ELSE legacyDoneSent END
        WHERE scope = ? AND threadId = ? AND taskId = ?
      `).run(
        report.status,
        report.turnId ?? null,
        report.turnStartedAt ?? null,
        report.status,
        cursor?.idleSeq ?? 0,
        cursor?.prSeq ?? 0,
        cursor?.waitingBackground === undefined ? null : Number(cursor.waitingBackground),
        report.status,
        cursor?.legacyDoneBlocked === undefined ? null : Number(cursor.legacyDoneBlocked),
        report.status,
        report.status,
        cursor?.idleSeq ?? 0,
        scope,
        report.externalThreadId,
        report.taskId,
      );
      if (cursor?.retry) {
        this.db.prepare(`UPDATE tracking SET turnId = ?, reconcileSeq = ?, commandSeq = ?, recoveredFollowUp = max(recoveredFollowUp, ?)
          WHERE scope = ? AND threadId = ? AND taskId = ?`)
          .run(report.turnId, cursor.retry.baseline, cursor.retry.baseline, Number(cursor.retry.privateBefore), scope, report.externalThreadId, report.taskId);
      }
      // A follow-up covers one turn, also when that turn recovered it.
      const finished = this.tracked(scope, report.externalThreadId, report.taskId);
      if (cursor?.keepLaterTurnsInBb ||
          (finished?.recoveredFollowUp && !finished.waitingBackground && ["idle", "pr_opened", "done"].includes(report.status))) {
        this.keepLaterTurnsInBb(scope, report.externalThreadId, report.taskId);
      }
      if (report.status === "failed") {
        // An answer on an existing BB thread has no authority to reopen it
        // for subsequent automation, even when BB omits the completion.
        if (finished?.answerId && !finished.commandId) failure = undefined;
        this.db.prepare(`UPDATE tracking SET failedAt = ?, failedSeq = ?, failedTurnId = ?, failedRequestId = ?, recovering = 0
          WHERE scope = ? AND threadId = ? AND taskId = ?`)
          .run(failure ? Date.now() : null, failure?.seq ?? null, failure?.turnId ?? null, failure?.requestId ?? null, scope, report.externalThreadId, report.taskId);
      }
      if (report.prUrl && report.prState) {
        this.db.prepare("UPDATE tracking SET prUrl = ?, prState = ?, prStateVerified = 1, legacyDoneBlocked = 0, prRevision = prRevision + 1, prUnsent = 0 WHERE scope = ? AND threadId = ? AND taskId = ?")
          .run(report.prUrl, report.prState, scope, report.externalThreadId, report.taskId);
      }
    })();
  }

  pending(scope: string, after: number) {
    const rows = this.db.prepare(`
      SELECT id, key, projectId, legacyCommand, legacyStatus, trackingTurn, trackingIdleSeq, ownershipChecked, payload
      FROM reports WHERE scope = ? AND id > ? AND payload IS NOT NULL ORDER BY id LIMIT 100
    `).all(scope, after) as {
      id: number;
      projectId: string | null;
      legacyCommand: 0 | 1;
      legacyStatus: Report["status"] | null;
      trackingTurn: number | null;
      trackingIdleSeq: number | null;
      key: string;
      ownershipChecked: 0 | 1;
      payload: string;
    }[];
    // Also repair acknowledgements queued before the report ID was required.
    return rows.map(({ key, payload, ...entry }) => ({
      ...entry, acknowledgement: key.startsWith("ack:"), report: withRecoveryId(key, parseQueuedReport(payload)),
    }));
  }

  confirm(
    id: number,
    legacyDone?: {
      scope: string;
      threadId: string;
      taskId: string;
      trackingTurn: number | null;
      trackingIdleSeq: number | null;
      outboxId?: string;
      sent: boolean;
    },
  ) {
    this.db.transaction(() => {
      this.db.prepare("UPDATE reports SET payload = NULL WHERE id = ?").run(id);
      if (legacyDone) {
        const sent = Number(legacyDone.sent);
        this.db.prepare(`
          UPDATE tracking SET
            wireRevision = CASE WHEN legacyDoneSent <> ? THEN wireRevision + 1 ELSE wireRevision END,
            legacyDoneSent = ?
          WHERE scope = ? AND threadId = ? AND taskId = ?
            AND status <> 'running'
            AND (? IS NULL OR turn = ?)
            AND (? IS NULL OR idleSeq <= ?)
            AND (? IS NULL OR coalesce(answerId, commandId) IS NULL OR coalesce(answerId, commandId) = ?)
        `).run(
          sent,
          sent,
          legacyDone.scope,
          legacyDone.threadId,
          legacyDone.taskId,
          legacyDone.trackingTurn,
          legacyDone.trackingTurn,
          legacyDone.trackingIdleSeq,
          legacyDone.trackingIdleSeq,
          legacyDone.outboxId ?? null,
          legacyDone.outboxId ?? null,
        );
      }
    })();
  }
}
