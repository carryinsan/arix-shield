/** In-process time-refilled deficit round-robin scheduler; not a distributed lease. */
export function createDrrScheduler({ quantum = 10, maxTenants = 10_000, refillIntervalMs = 1000, burstMultiplier = 2, now = () => Date.now() } = {}) {
  if (!Number.isFinite(quantum) || quantum <= 0 || !Number.isInteger(maxTenants) || maxTenants < 1 || !Number.isFinite(refillIntervalMs) || refillIntervalMs <= 0 || !Number.isFinite(burstMultiplier) || burstMultiplier < 1) {
    throw new TypeError('Invalid DRR scheduler configuration');
  }
  const maxBurst = Math.min(1_000_000, quantum * burstMultiplier);
  const tenants = new Map();
  return Object.freeze({
    schedule(tenantId, cost = 1) {
      const id = String(tenantId || '').slice(0, 256);
      const amount = Number(cost);
      if (!id || !Number.isFinite(amount) || amount <= 0 || amount > 1_000_000) throw new TypeError('tenantId and bounded positive cost are required');
      const ts = now();
      let entry = tenants.get(id);
      if (!entry) {
        if (tenants.size >= maxTenants) return Object.freeze({ allowed: false, reason: 'TENANT_CAPACITY' });
        entry = { deficit: maxBurst, lastSeen: ts, lastRefill: ts };
        tenants.set(id, entry);
      } else {
        const elapsed = Math.max(0, ts - entry.lastRefill);
        if (elapsed > 0) {
          const refill = (elapsed / refillIntervalMs) * quantum;
          entry.deficit = Math.min(maxBurst, entry.deficit + refill);
          entry.lastRefill = ts;
        }
        entry.lastSeen = ts;
      }
      const allowed = entry.deficit >= amount;
      if (allowed) entry.deficit -= amount;
      return Object.freeze({ allowed, deficit: entry.deficit, quantum, maxBurst });
    },
    prune({ idleMs = 300_000, now: pruneNow = now() } = {}) {
      let removed = 0;
      for (const [id, entry] of tenants) if (pruneNow - entry.lastSeen > idleMs) { tenants.delete(id); removed++; }
      return removed;
    },
    get size() { return tenants.size; }
  });
}
