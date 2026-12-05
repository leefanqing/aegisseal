/**
 * Sharded Forge Custom Entity Store Adapter with Dual-Entity Atomic CAS,
 * 4 MiB Total Transaction Guard, Structured Conflict Classification, and Index-Lag Testability (M1.2)
 *
 * Entities (declared in manifest.yml app.storage.entities):
 *   - issue-meta     key: <lane>:<issueId>                    index: by-project-lane [lane, projectId] -> issueId
 *   - evidence-item  key: <lane>:<issueId>:<evidenceId>       index: by-issue        [lane, issueId]   -> evidenceId
 *   - audit-chunk    key: <lane>:<issueId>:<chunkId>          index: by-issue        [lane, issueId]   -> chunkId
 *
 * Guarantees:
 * - Strongly-consistent primary-key getEntity() for ALL authoritative issue & evidence reads.
 * - Pre-write UTF-8 byte validation per entity (< 200_000 B) AND total transaction batch (< 3_800_000 B)
 *   BEFORE committing any op (zero partial writes).
 * - Atomic conditional transactions on BOTH issue-meta.version AND target evidence-item.version.
 * - Structured SDK error classification preserving original cause diagnostics.
 */

export const MAX_KVS_VALUE_BYTES = 200_000; // Safe margin under Forge 240 KiB raw value limit
export const MAX_TX_TOTAL_BYTES = 3_800_000; // Safe margin under Forge 4 MiB total transaction limit
export const MAX_TX_OPS = 25;

export const ENTITY_ISSUE_META = 'issue-meta';
export const ENTITY_EVIDENCE_ITEM = 'evidence-item';
export const ENTITY_AUDIT_CHUNK = 'audit-chunk';

export function issueMetaKey(lane, issueId) {
  return `${lane}:${issueId}`;
}

export function evidenceItemKey(lane, issueId, evidenceId) {
  return `${lane}:${issueId}:${evidenceId}`;
}

export function auditChunkKey(lane, issueId, chunkId) {
  return `${lane}:${issueId}:${chunkId}`;
}

export class ConcurrentConflictError extends Error {
  constructor(message, { cause = null, sdkCode = null, failedConditions = null } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'ConcurrentConflictError';
    this.code = 'ERR_CONCURRENT_CONFLICT';
    this.sdkCode = sdkCode;
    this.failedConditions = failedConditions;
  }
}

export class StorageLimitError extends Error {
  constructor(message) {
    super(message);
    this.name = 'StorageLimitError';
    this.code = 'ERR_STORAGE_VALUE_LIMIT';
  }
}

export class IncompleteSnapshotError extends Error {
  constructor(message) {
    super(message);
    this.name = 'IncompleteSnapshotError';
    this.code = 'ERR_INCOMPLETE_SNAPSHOT';
  }
}

export class DigestPostInFlightError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DigestPostInFlightError';
    this.code = 'ERR_DIGEST_POST_IN_FLIGHT';
  }
}

/**
 * Classifies Forge @forge/kvs transaction errors using structured error fields first,
 * falling back cleanly only for specific conditional-check failure strings.
 */
export function isForgeTransactionConflict(err) {
  if (!err || typeof err !== 'object') return false;
  if (err instanceof ConcurrentConflictError || err.code === 'ERR_CONCURRENT_CONFLICT') {
    return true;
  }
  const structuredCodes = new Set([
    'TRANSACTION_CHECK_FAILED',
    'CONDITION_CHECK_FAILED',
    'CONDITIONAL_CHECK_FAILED',
    'CONFLICT',
    'VERSION_CONFLICT',
    'OPTIMISTIC_LOCK_FAILED'
  ]);
  const code = String(err.code || err.errorType || err.name || '').toUpperCase();
  if (structuredCodes.has(code)) return true;
  if (
    err.status === 409 ||
    err.statusCode === 409 ||
    err.responseDetails?.status === 409 ||
    err.context?.statusCode === 409
  ) {
    return true;
  }
  if (Array.isArray(err.failedConditions) && err.failedConditions.length > 0) return true;
  if (err.details && (err.details.failedConditions || err.details.conditionFailed)) return true;
  if (err.context && (err.context.failedConditions || err.context.conditionFailed)) return true;

  const msg = String(err.message || '');
  return /conditional\s*check\s*failed|condition\s*check\s*failed|transaction\s*check\s*failed/i.test(msg);
}

/**
 * Validates every transaction operation's serialized UTF-8 byte size AND aggregate batch size
 * BEFORE executing any write.
 */
export function validateTransactionBatch(
  ops,
  { maxValueBytes = MAX_KVS_VALUE_BYTES, maxTotalBytes = MAX_TX_TOTAL_BYTES } = {}
) {
  if (!Array.isArray(ops) || ops.length === 0) {
    throw new Error('Transaction requires at least one operation');
  }
  if (ops.length > MAX_TX_OPS) {
    throw new StorageLimitError(`Transaction exceeds Forge max ${MAX_TX_OPS} ops (got ${ops.length})`);
  }
  const seenKeys = new Set();
  let totalBytes = 0;

  for (const op of ops) {
    const composite = `${op.entityName}::${op.key}`;
    if (seenKeys.has(composite)) {
      throw new Error(`Duplicate key in single transaction: ${composite}`);
    }
    seenKeys.add(composite);
    const bytes = Buffer.byteLength(JSON.stringify(op.value), 'utf8');
    if (bytes > maxValueBytes) {
      throw new StorageLimitError(
        `KVS payload for ${op.entityName}/${op.key} (${bytes} bytes) exceeds per-item safe limit (${maxValueBytes} bytes); transaction aborted with 0 writes.`
      );
    }
    totalBytes += bytes;
  }

  if (totalBytes > maxTotalBytes) {
    throw new StorageLimitError(
      `Total KVS transaction payload (${totalBytes} bytes) exceeds safe batch limit (${maxTotalBytes} bytes); transaction aborted with 0 writes.`
    );
  }
}

/**
 * In-memory Custom Entity Store with exact CAS version checks, partition indexes,
 * pagination cursors, optional fault injection, AND optional secondary-index lag simulation.
 */
export function createMemoryEntityStore({
  maxValueBytes = MAX_KVS_VALUE_BYTES,
  maxTotalBytes = MAX_TX_TOTAL_BYTES,
  staleIndexMode = false
} = {}) {
  const tables = {
    [ENTITY_ISSUE_META]: new Map(),
    [ENTITY_EVIDENCE_ITEM]: new Map(),
    [ENTITY_AUDIT_CHUNK]: new Map()
  };
  // Secondary index snapshot (mirrors Forge eventual consistency when staleIndexMode is enabled)
  const indexSnapshots = {
    [ENTITY_ISSUE_META]: new Map(),
    [ENTITY_EVIDENCE_ITEM]: new Map(),
    [ENTITY_AUDIT_CHUNK]: new Map()
  };

  let indexLagActive = Boolean(staleIndexMode);
  let failNextCommitError = null;

  function getTable(entityName) {
    const tbl = tables[entityName];
    if (!tbl) throw new Error(`Unknown custom entity: ${entityName}`);
    return tbl;
  }

  function syncIndexes() {
    for (const name of Object.keys(tables)) {
      indexSnapshots[name] = new Map(tables[name]);
    }
  }

  return {
    injectNextCommitFailure(err) {
      failNextCommitError = err;
    },

    setIndexLag(enabled) {
      indexLagActive = Boolean(enabled);
      if (!indexLagActive) syncIndexes();
    },

    flushIndex() {
      syncIndexes();
    },

    /** Direct test helper for fault-injecting a corrupt/missing shard to verify fail-closed checks */
    unsafeDeleteForTest(entityName, key) {
      getTable(entityName).delete(key);
      if (!indexLagActive) indexSnapshots[entityName].delete(key);
    },

    async getEntity(entityName, key) {
      const raw = getTable(entityName).get(key);
      return raw === undefined ? undefined : JSON.parse(raw);
    },

    async queryByPartition(entityName, indexName, partition, { limit = 50, cursor = null } = {}) {
      const tbl = indexLagActive ? indexSnapshots[entityName] : getTable(entityName);
      if (!tbl) throw new Error(`Unknown custom entity: ${entityName}`);

      const entries = [];
      for (const [key, raw] of tbl.entries()) {
        const value = JSON.parse(raw);
        let match = false;
        let rangeVal = '';
        if (entityName === ENTITY_ISSUE_META && indexName === 'by-project-lane') {
          match = value.lane === partition[0] && value.projectId === partition[1];
          rangeVal = String(value.issueId);
        } else if (entityName === ENTITY_EVIDENCE_ITEM && indexName === 'by-issue') {
          match = value.lane === partition[0] && value.issueId === partition[1];
          rangeVal = String(value.evidenceId);
        } else if (entityName === ENTITY_AUDIT_CHUNK && indexName === 'by-issue') {
          match = value.lane === partition[0] && value.issueId === partition[1];
          rangeVal = String(value.chunkId);
        } else {
          throw new Error(`Unsupported index ${entityName}.${indexName}`);
        }
        if (match) {
          entries.push({ key, value, rangeVal });
        }
      }
      entries.sort((a, b) => (a.rangeVal < b.rangeVal ? -1 : a.rangeVal > b.rangeVal ? 1 : 0));

      const startIdx = cursor ? Number(cursor) : 0;
      const clampedLimit = Math.max(1, Math.min(100, Number(limit) || 50));
      const slice = entries.slice(startIdx, startIdx + clampedLimit);
      const nextCursor = startIdx + clampedLimit < entries.length ? String(startIdx + clampedLimit) : undefined;

      return {
        results: slice.map(({ key, value }) => ({ key, value })),
        nextCursor
      };
    },

    async commitTransaction(ops) {
      validateTransactionBatch(ops, { maxValueBytes, maxTotalBytes });

      if (failNextCommitError) {
        const err = failNextCommitError;
        failNextCommitError = null;
        throw err;
      }

      // Phase 1: Validate ALL CAS conditions atomically before applying ANY write
      for (const op of ops) {
        const tbl = getTable(op.entityName);
        const existingRaw = tbl.get(op.key);
        const existing = existingRaw === undefined ? undefined : JSON.parse(existingRaw);

        if (op.condition) {
          if (op.condition.type === 'NOT_EXISTS') {
            if (existing !== undefined && existing[op.condition.field] !== undefined) {
              throw new ConcurrentConflictError(
                `CAS NOT_EXISTS conflict on ${op.entityName}/${op.key}.${op.condition.field}`,
                { sdkCode: 'CONDITIONAL_CHECK_FAILED' }
              );
            }
          } else if (op.condition.type === 'EQUAL_TO') {
            if (existing === undefined || existing[op.condition.field] !== op.condition.expected) {
              throw new ConcurrentConflictError(
                `CAS EQUAL_TO conflict on ${op.entityName}/${op.key}.${op.condition.field} (expected ${op.condition.expected}, actual ${existing?.[op.condition.field]})`,
                { sdkCode: 'CONDITIONAL_CHECK_FAILED' }
              );
            }
          }
        }
      }

      // Phase 2: Commit all ops atomically to strongly-consistent primary key store
      for (const op of ops) {
        const serialized = JSON.stringify(op.value);
        getTable(op.entityName).set(op.key, serialized);
        if (!indexLagActive) {
          indexSnapshots[op.entityName].set(op.key, serialized);
        }
      }
    }
  };
}

let cachedKvsMod = null;
async function getKvsModule() {
  if (!cachedKvsMod) {
    cachedKvsMod = await import('@forge/kvs');
  }
  return cachedKvsMod;
}

/**
 * Production Forge Custom Entity Store backed by @forge/kvs 1.6.5 atomic transactions.
 */
export function createForgeEntityStore({
  maxValueBytes = MAX_KVS_VALUE_BYTES,
  maxTotalBytes = MAX_TX_TOTAL_BYTES
} = {}) {
  return {
    async getEntity(entityName, key) {
      const { kvs } = await getKvsModule();
      return kvs.entity(entityName).get(key);
    },

    async queryByPartition(entityName, indexName, partition, { limit = 50, cursor = null } = {}) {
      const { kvs } = await getKvsModule();
      let q = kvs
        .entity(entityName)
        .query()
        .index(indexName, { partition })
        .limit(Math.max(1, Math.min(100, Number(limit) || 50)));
      if (cursor) {
        q = q.cursor(cursor);
      }
      const res = await q.getMany();
      return {
        results: Array.isArray(res?.results) ? res.results : [],
        nextCursor: res?.nextCursor
      };
    },

    async commitTransaction(ops) {
      validateTransactionBatch(ops, { maxValueBytes, maxTotalBytes });
      const { kvs, Filter, FilterConditions } = await getKvsModule();
      let tx = kvs.transact();

      for (const op of ops) {
        const setOpts = { entityName: op.entityName };
        if (op.condition) {
          if (op.condition.type === 'NOT_EXISTS') {
            setOpts.conditions = new Filter().and(op.condition.field, FilterConditions.notExists());
          } else if (op.condition.type === 'EQUAL_TO') {
            setOpts.conditions = new Filter().and(
              op.condition.field,
              FilterConditions.equalTo(op.condition.expected)
            );
          }
        }
        tx = tx.set(op.key, op.value, setOpts);
      }

      try {
        await tx.execute();
      } catch (err) {
        if (isForgeTransactionConflict(err)) {
          throw new ConcurrentConflictError(`Forge KVS transaction conflict: ${err?.message || String(err)}`, {
            cause: err,
            sdkCode: err?.code || err?.errorType || err?.name || null,
            failedConditions: err?.failedConditions || err?.details?.failedConditions || null
          });
        }
        throw err;
      }
    }
  };
}
