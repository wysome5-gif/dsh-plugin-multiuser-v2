import { formatUtcDate, isUserCurrentlyActive } from '../db/repository.js';
/**
 * Per-user daily token quota tracker and circuit breaker.
 * Respects account active/expiry status and inherits Role Group daily limits
 * when the user does not have an explicit personal override.
 * Effective `limit === 0` means unlimited.
 */
export class QuotaGuard {
    repo;
    constructor(repo) {
        this.repo = repo;
    }
    check(userId, dateStr = formatUtcDate(), nowMs = Date.now()) {
        const user = this.repo.getUserById(userId);
        if (!user || !isUserCurrentlyActive(user, nowMs).active) {
            return { allowed: false, used: 0, limit: 0, remaining: 0 };
        }
        const effective = this.repo.resolveEffectivePermissions(userId, undefined, nowMs);
        const limit = effective.dailyTokenLimit;
        const usage = this.repo.getDailyTokenUsage(userId, dateStr);
        if (limit <= 0) {
            return { allowed: true, used: usage.totalTokens, limit: 0, remaining: Infinity };
        }
        const remaining = Math.max(0, limit - usage.totalTokens);
        return {
            allowed: usage.totalTokens < limit,
            used: usage.totalTokens,
            limit,
            remaining,
        };
    }
    record(userId, promptTokens, completionTokens, dateStr = formatUtcDate()) {
        this.repo.addTokenUsage(userId, promptTokens, completionTokens, dateStr);
    }
}
//# sourceMappingURL=quota-guard.js.map