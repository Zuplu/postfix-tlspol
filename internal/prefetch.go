/*
 * Copyright (c) 2024-2026 Zuplu
 * SPDX-License-Identifier: MIT
 */

package tlspol

import (
	"container/heap"
	"context"
	"log/slog"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Zuplu/postfix-tlspol/internal/utils/cache"
)

const (
	PREFETCH_INTERVAL           uint32 = 30
	PREFETCH_RETRY_MAX_AGE             = 30 * time.Minute
	PREFETCH_RETRY_MAX_INTERVAL        = 5 * time.Minute
	PREFETCH_SLOT_INTERVAL             = 10 * time.Second
	PREFETCH_BATCH_JITTER_MAX          = 250 * time.Millisecond
	MTA_STS_PREFETCH_MIN_AGE    uint32 = 300
)

var semaphore chan struct{}
var activePrefetchScheduler atomic.Pointer[prefetchScheduler]

// TTL stores the publisher's max_age, not the remaining lifetime. A policy
// with max_age=300 is eligible even when it has fewer than 300 seconds left.
func mtaStsPrefetchAllowed(c *CacheStruct) bool {
	if c != nil && c.MtaStsMaxAge != nil {
		return *c.MtaStsMaxAge >= MTA_STS_PREFETCH_MIN_AGE
	}
	return c == nil || (c.MtaSts.Policy == "" && c.MtaSts.Report == "") || c.MtaSts.TTL >= MTA_STS_PREFETCH_MIN_AGE
}

func daneSuppressesMtaStsPrefetch(c *CacheStruct, now time.Time) bool {
	return c != nil && (c.Dane.Policy == "dane" || c.Dane.Policy == "dane-only") && c.Dane.RemainingTTL(now) != 0
}

func prefetchDaneIndependently(c *CacheStruct, now time.Time) bool {
	return c != nil && (!mtaStsPrefetchAllowed(c) || daneSuppressesMtaStsPrefetch(c, now))
}

func selectPrefetchPolicy(c *CacheStruct, now time.Time) (string, string, uint32, bool) {
	if prefetchDaneIndependently(c, now) {
		ttl := c.Dane.RemainingTTL(now)
		return c.Dane.Policy, c.Dane.Report, ttl, ttl != 0
	}
	return selectCachedPolicy(c, now)
}

type prefetchedPolicyLevel uint8

const (
	prefetchedPolicyNone prefetchedPolicyLevel = iota
	prefetchedPolicyMtaSts
	prefetchedPolicyDane
	prefetchedPolicyDaneOnly
)

func classifyPrefetchedPolicy(policy string) (string, prefetchedPolicyLevel, bool) {
	switch firstWord(policy) {
	case "":
		return "none", prefetchedPolicyNone, true
	case "secure":
		return "sts", prefetchedPolicyMtaSts, true
	case "dane":
		return "dane", prefetchedPolicyDane, true
	case "dane-only":
		return "dane-only", prefetchedPolicyDaneOnly, true
	default:
		return "", prefetchedPolicyNone, false
	}
}

func isPrefetchedPolicyDowngrade(previous string, current string) (string, string, bool) {
	previousName, previousLevel, previousOK := classifyPrefetchedPolicy(previous)
	currentName, currentLevel, currentOK := classifyPrefetchedPolicy(current)
	return previousName, currentName, previousOK && currentOK && currentLevel < previousLevel
}

func cachedPolicyForPrefetchTransition(c *CacheStruct, now time.Time) string {
	if c == nil {
		return ""
	}
	if policy, _, _, ok := selectCachedPolicy(c, now); ok {
		if _, _, recognized := classifyPrefetchedPolicy(policy); recognized {
			return policy
		}
	}
	if _, _, recognized := classifyPrefetchedPolicy(c.Policy); recognized && c.Policy != "" {
		return c.Policy
	}
	if _, _, recognized := classifyPrefetchedPolicy(c.Dane.Policy); recognized && c.Dane.Policy != "" {
		return c.Dane.Policy
	}
	if _, _, recognized := classifyPrefetchedPolicy(c.MtaSts.Policy); recognized && c.MtaSts.Policy != "" {
		return c.MtaSts.Policy
	}
	return ""
}

func logPrefetchedPolicyDowngrade(domain string, previous *CacheStruct, current *CacheStruct, now time.Time) {
	previousPolicy := cachedPolicyForPrefetchTransition(previous, now)
	currentPolicy := cachedPolicyForPrefetchTransition(current, now)
	previousName, currentName, downgraded := isPrefetchedPolicyDowngrade(previousPolicy, currentPolicy)
	if !downgraded {
		return
	}
	slog.Warn("Policy downgraded during prefetch", "domain", domain, "previous_policy", previousName, "current_policy", currentName)
}

type prefetchItem struct {
	due   time.Time
	key   string
	index int
}

type prefetchFailure struct {
	firstFailed time.Time
	attempts    uint32
}

type prefetchQueue []*prefetchItem

func (q prefetchQueue) Len() int {
	return len(q)
}

func (q prefetchQueue) Less(i int, j int) bool {
	return q[i].due.Before(q[j].due)
}

func (q prefetchQueue) Swap(i int, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index = i
	q[j].index = j
}

func (q *prefetchQueue) Push(x any) {
	item := x.(*prefetchItem)
	item.index = len(*q)
	*q = append(*q, item)
}

func (q *prefetchQueue) Pop() any {
	old := *q
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*q = old[:n-1]
	return item
}

type prefetchScheduler struct {
	batchOrigin time.Time
	items       map[string]*prefetchItem
	failures    map[string]prefetchFailure
	wake        chan struct{}
	queue       prefetchQueue
	jitterSeed  uint64
	mu          sync.Mutex
}

func newPrefetchScheduler() *prefetchScheduler {
	return newPrefetchSchedulerAt(time.Now(), rand.Uint64())
}

func newPrefetchSchedulerAt(startedAt time.Time, jitterSeed uint64) *prefetchScheduler {
	s := &prefetchScheduler{
		batchOrigin: startedAt.Add(PREFETCH_SLOT_INTERVAL),
		items:       make(map[string]*prefetchItem),
		failures:    make(map[string]prefetchFailure),
		wake:        make(chan struct{}, 1),
		jitterSeed:  jitterSeed,
	}
	heap.Init(&s.queue)
	return s
}

func (s *prefetchScheduler) batchTime(index int64) time.Time {
	return s.batchOrigin.Add(time.Duration(index) * PREFETCH_SLOT_INTERVAL).Add(prefetchBatchJitter(s.jitterSeed, uint64(index)))
}

func (s *prefetchScheduler) batchAtOrAfter(t time.Time) time.Time {
	first := s.batchTime(0)
	if !t.After(first) {
		return first
	}
	index := max(int64(t.Sub(s.batchOrigin)/PREFETCH_SLOT_INTERVAL), 0)
	due := s.batchTime(index)
	if due.Before(t) {
		due = s.batchTime(index + 1)
	}
	return due
}

func (s *prefetchScheduler) batchAtOrBefore(t time.Time) (time.Time, bool) {
	first := s.batchTime(0)
	if t.Before(first) {
		return time.Time{}, false
	}
	index := int64(t.Sub(s.batchOrigin) / PREFETCH_SLOT_INTERVAL)
	due := s.batchTime(index)
	if due.After(t) {
		index--
		if index < 0 {
			return time.Time{}, false
		}
		due = s.batchTime(index)
	}
	return due, true
}

func prefetchBatchJitter(seed uint64, index uint64) time.Duration {
	// SplitMix64 gives each batch stable jitter without mutable RNG state.
	value := seed + index*0x9e3779b97f4a7c15
	value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9
	value = (value ^ (value >> 27)) * 0x94d049bb133111eb
	value ^= value >> 31
	jitterSteps := uint64(PREFETCH_BATCH_JITTER_MAX/time.Millisecond) + 1
	return time.Duration(value%jitterSteps) * time.Millisecond
}

func (s *prefetchScheduler) schedule(key string, due time.Time) {
	s.mu.Lock()
	s.scheduleLocked(key, due)
	s.mu.Unlock()
	s.notify()
}

func (s *prefetchScheduler) scheduleLocked(key string, due time.Time) {
	if item, ok := s.items[key]; ok {
		item.due = due
		heap.Fix(&s.queue, item.index)
	} else {
		item = &prefetchItem{key: key, due: due}
		s.items[key] = item
		heap.Push(&s.queue, item)
	}
}

func (s *prefetchScheduler) remove(key string) {
	s.mu.Lock()
	if item, ok := s.items[key]; ok {
		heap.Remove(&s.queue, item.index)
		delete(s.items, key)
	}
	delete(s.failures, key)
	s.mu.Unlock()
}

func (s *prefetchScheduler) clear() {
	s.mu.Lock()
	s.items = make(map[string]*prefetchItem)
	s.failures = make(map[string]prefetchFailure)
	s.queue = nil
	heap.Init(&s.queue)
	s.mu.Unlock()
	s.notify()
}

func (s *prefetchScheduler) resetFailures(key string) {
	s.mu.Lock()
	delete(s.failures, key)
	s.mu.Unlock()
}

func (s *prefetchScheduler) scheduleRetry(key string, now time.Time) (time.Time, uint32, time.Duration, bool) {
	return s.scheduleRetryUntil(key, now, time.Time{})
}

func (s *prefetchScheduler) scheduleRetryUntil(key string, now time.Time, graceDeadline time.Time) (time.Time, uint32, time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	failure, ok := s.failures[key]
	if !ok {
		failure = prefetchFailure{firstFailed: now}
	}
	retryDeadline := failure.firstFailed.Add(PREFETCH_RETRY_MAX_AGE)
	if graceDeadline.After(retryDeadline) {
		retryDeadline = graceDeadline
	}
	if !now.Before(retryDeadline) {
		if item, ok := s.items[key]; ok {
			heap.Remove(&s.queue, item.index)
			delete(s.items, key)
		}
		delete(s.failures, key)
		return time.Time{}, failure.attempts, 0, false
	}

	failure.attempts++
	delay := prefetchRetryDelay(failure.attempts)
	if due := now.Add(delay); due.After(retryDeadline) {
		delay = retryDeadline.Sub(now)
	}
	due := s.batchAtOrAfter(now.Add(delay))
	if due.After(retryDeadline) {
		due = retryDeadline
	}
	delay = due.Sub(now)
	s.failures[key] = failure
	s.scheduleLocked(key, due)
	return due, failure.attempts, delay, true
}

func prefetchRetryDelay(attempts uint32) time.Duration {
	delay := time.Duration(PREFETCH_INTERVAL) * time.Second
	for i := uint32(1); i < attempts && delay < PREFETCH_RETRY_MAX_INTERVAL; i++ {
		delay *= 2
		if delay > PREFETCH_RETRY_MAX_INTERVAL {
			return PREFETCH_RETRY_MAX_INTERVAL
		}
	}
	return delay
}

func (s *prefetchScheduler) nextDue() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return time.Time{}, false
	}
	return s.queue[0].due, true
}

func (s *prefetchScheduler) popDue(now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys []string
	for len(s.queue) != 0 && !s.queue[0].due.After(now) {
		item := heap.Pop(&s.queue).(*prefetchItem)
		delete(s.items, item.key)
		keys = append(keys, item.key)
	}
	return keys
}

func (s *prefetchScheduler) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func startPrefetching(ctx context.Context) {
	if !config.Server.Prefetch {
		return
	}
	slog.Debug("Prefetching enabled")
	semaphore = make(chan struct{}, runtime.NumCPU()*4+2)
	scheduler := newPrefetchScheduler()
	activePrefetchScheduler.Store(scheduler)
	defer activePrefetchScheduler.CompareAndSwap(scheduler, nil)
	now := time.Now()
	for _, entry := range polCache.Items(false) {
		scheduleCachedPolicyPrefetch(entry.Key, entry.Value, now)
	}
	for {
		due, ok := scheduler.nextDue()
		if !ok {
			select {
			case <-scheduler.wake:
			case <-ctx.Done():
				return
			}
			continue
		}
		wait := time.Until(due)
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-scheduler.wake:
			case <-ctx.Done():
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			if ctx.Err() != nil {
				return
			}
			continue
		}
		prefetchDuePoliciesContext(ctx, scheduler)
	}
}

func scheduleCachedPolicyPrefetch(key string, c *CacheStruct, now time.Time) {
	scheduler := activePrefetchScheduler.Load()
	if scheduler == nil {
		return
	}
	scheduler.scheduleCachedPolicy(key, c, now)
}

func (s *prefetchScheduler) scheduleCachedPolicy(key string, c *CacheStruct, now time.Time) {
	if !prefetchActive(prefetchEntry(key, c), now) {
		s.remove(key)
		// A query may have reactivated this domain between the activity
		// check and removal. Reconcile against its newest cache state.
		if polCache == nil {
			return
		}
		var found bool
		c, found = polCache.Get(key)
		if !found || !prefetchActive(prefetchEntry(key, c), now) {
			return
		}
	}
	due, ok := s.nextPrefetchTime(c, now)
	if !ok {
		if shouldRetryCachedPolicyPrefetch(c, now) {
			s.schedule(key, s.batchAtOrAfter(now))
			return
		}
		s.remove(key)
		return
	}
	s.schedule(key, due)
}

func (s *prefetchScheduler) stopUnusedPrefetch(key string, now time.Time) {
	s.remove(key)
	if c, found := polCache.Get(key); found && prefetchActive(prefetchEntry(key, c), now) {
		s.scheduleCachedPolicy(key, c, now)
	}
}

func unscheduleCachedPolicyPrefetch(key string) {
	scheduler := activePrefetchScheduler.Load()
	if scheduler != nil {
		scheduler.remove(key)
	}
}

func clearPrefetchSchedule() {
	scheduler := activePrefetchScheduler.Load()
	if scheduler != nil {
		scheduler.clear()
	}
}

func resetCachedPolicyPrefetchFailures(key string) {
	scheduler := activePrefetchScheduler.Load()
	if scheduler != nil {
		scheduler.resetFailures(key)
	}
}

func (s *prefetchScheduler) nextPrefetchTime(c *CacheStruct, now time.Time) (time.Time, bool) {
	if c == nil || c.Age(now) >= CACHE_MAX_AGE {
		return time.Time{}, false
	}
	policy, _, remainingTTL, usable := selectPrefetchPolicy(c, now)
	if !usable {
		return time.Time{}, false
	}
	if policy == "" && !prefetchDaneIndependently(c, now) && !hadPolicyWithin(c, now, POLICY_BRANCH_RECHECK) {
		return time.Time{}, false
	}
	if policy == "" && !prefetchDaneIndependently(c, now) {
		return s.batchAtOrAfter(now.Add(time.Duration(remainingTTL) * time.Second)), true
	}
	return s.nextPolicyPrefetchTime(now, remainingTTL), true
}

func (s *prefetchScheduler) nextPolicyPrefetchTime(now time.Time, remainingTTL uint32) time.Time {
	expiry := now.Add(time.Duration(remainingTTL) * time.Second)
	window := time.Duration(remainingTTL) * time.Second
	if maxWindow := time.Duration(PREFETCH_INTERVAL) * time.Second; window > maxWindow {
		window = maxWindow
	}
	slots := int(window / PREFETCH_SLOT_INTERVAL)
	if slots < 1 {
		return s.batchAtOrAfter(now)
	}
	lead := time.Duration(rand.IntN(slots)+1) * PREFETCH_SLOT_INTERVAL
	due := s.batchAtOrAfter(expiry.Add(-lead))
	earliest := now
	if remainingTTL > PREFETCH_INTERVAL {
		earliest = now.Add(time.Duration(remainingTTL-PREFETCH_INTERVAL) * time.Second)
	}
	if due.Before(earliest) {
		due = s.batchAtOrAfter(earliest)
	}
	if due.After(expiry) {
		if previousBatch, ok := s.batchAtOrBefore(expiry); ok {
			due = previousBatch
		}
	}
	if due.Before(now) {
		return s.batchAtOrAfter(now)
	}
	return due
}

func hadPolicyWithin(c *CacheStruct, now time.Time, window time.Duration) bool {
	if c == nil {
		return false
	}
	return branchHadPolicyWithin(c.Dane, now, window) || branchHadPolicyWithin(c.MtaSts, now, window)
}

func branchHadPolicyWithin(branch PolicyBranch, now time.Time, window time.Duration) bool {
	if branch.Policy == "" {
		return false
	}
	if branch.RemainingTTL(now) != 0 {
		return true
	}
	return now.Before(branch.ExpiresAt.Add(window))
}

func shouldRetryCachedPolicyPrefetch(c *CacheStruct, now time.Time) bool {
	if c == nil || c.Age(now) >= CACHE_MAX_AGE {
		return false
	}
	if prefetchDaneIndependently(c, now) {
		return c.Dane.HasData() || !c.DaneLastAttempt.IsZero()
	}
	if c.RemainingTTL(now) == 0 {
		return false
	}
	policy, _, _, usable := selectCachedPolicy(c, now)
	return !usable || policy != "" || hadPolicyWithin(c, now, POLICY_BRANCH_RECHECK)
}

func (s *prefetchScheduler) nextPrefetchTimeAfterMiss(c *CacheStruct, now time.Time) (time.Time, bool) {
	policy, _, remainingTTL, usable := selectPrefetchPolicy(c, now)
	if !usable || remainingTTL == 0 {
		return time.Time{}, false
	}
	if policy == "" && !prefetchDaneIndependently(c, now) && !hadPolicyWithin(c, now, POLICY_BRANCH_RECHECK) {
		return time.Time{}, false
	}
	return s.batchAtOrAfter(now.Add(time.Duration(remainingTTL) * time.Second)), true
}

func scheduleFailedPolicyPrefetch(scheduler *prefetchScheduler, key string, c *CacheStruct, result domainResult, now time.Time) {
	if !prefetchActive(prefetchEntry(key, c), now) {
		scheduler.stopUnusedPrefetch(key, now)
		return
	}
	observePrefetch("failure")
	if due, attempts, delay, ok := scheduler.scheduleRetryUntil(key, now, failedPolicyGraceDeadline(c, result)); ok {
		slog.Debug("Scheduled policy prefetch retry", "domain", key, "attempts", attempts, "delay", delay, "due", due)
		return
	}
	if result.DanePartial {
		// Partial address lookups must never turn into cached "no DANE",
		// even after the usual failure window. Retain the independent STS
		// branch and retry; normal cache expiry still applies.
		scheduler.schedule(key, now.Add(PREFETCH_RETRY_MAX_INTERVAL))
		return
	}
	if updated, ok := cacheAfterFailedBranchDiscard(c, result, now); ok {
		current, replaced := replaceCacheEntryIfCurrent(key, c, updated)
		if !replaced {
			if current != nil {
				scheduler.scheduleCachedPolicy(key, current, now)
			}
			return
		}
		observePrefetch("discard")
		logPrefetchedPolicyDowngrade(key, c, updated, now)
		if due, ok := scheduler.nextPrefetchTime(updated, now); ok {
			scheduler.schedule(key, due)
		}
		if err := polCache.Save(false); err != nil {
			slog.Error("Could not save cache after failed branch discard", "domain", key, "error", err)
		}
		slog.Debug("Cleared failed cached policy branch after repeated prefetch failures", "domain", key, "retry_window", PREFETCH_RETRY_MAX_AGE)
		return
	}
	current, discarded := discardCachedPolicyStateIfCurrent(key, c)
	if !discarded {
		if current != nil {
			scheduler.scheduleCachedPolicy(key, current, now)
		}
		return
	}
	logPrefetchedPolicyDowngrade(key, c, nil, now)
	observePrefetch("discard")
	if err := polCache.Save(false); err != nil {
		slog.Error("Could not save cache after failed prefetch discard", "domain", key, "error", err)
	}
	slog.Debug("Removed cached policy after repeated prefetch failures", "domain", key, "retry_window", PREFETCH_RETRY_MAX_AGE)
}

func failedPolicyGraceDeadline(c *CacheStruct, result domainResult) time.Time {
	if c == nil {
		return time.Time{}
	}
	var deadline time.Time
	if result.DaneAttempted && !result.Dane.HasData() && c.Dane.Policy != "" {
		deadline = c.Dane.ExpiresAt.Add(POLICY_BRANCH_RECHECK)
	}
	if result.MtaStsAttempted && !result.MtaSts.HasData() && c.MtaSts.Policy != "" {
		mtaStsDeadline := c.MtaSts.ExpiresAt.Add(POLICY_BRANCH_RECHECK)
		if mtaStsDeadline.After(deadline) {
			deadline = mtaStsDeadline
		}
	}
	return deadline
}

func cacheAfterFailedBranchDiscard(c *CacheStruct, result domainResult, now time.Time) (*CacheStruct, bool) {
	if c == nil {
		return nil, false
	}
	cs := cloneCacheStruct(c)
	switch {
	case result.DaneAttempted && !result.Dane.HasData() && c.MtaSts.Policy != "" && c.MtaSts.RemainingTTL(now) != 0:
		cs.Dane = expireBranch(PolicyBranch{TTL: policyBranchRecheckTTL()}, now)
		cs.DaneLastAttempt = now
	case result.MtaStsAttempted && !result.MtaSts.HasData() && c.Dane.Policy != "" && c.Dane.RemainingTTL(now) != 0:
		cs.MtaSts = expireBranch(PolicyBranch{TTL: policyBranchRecheckTTL()}, now)
		cs.MtaStsLastAttempt = now
	default:
		return nil, false
	}
	policy, report, ttl, ok := selectCachedPolicy(cs, now)
	if !ok {
		return nil, false
	}
	cs.Policy = policy
	cs.Report = report
	cs.TTL = ttl
	cs.Expirable.ExpiresAt = now.Add(time.Duration(ttl) * time.Second)
	return cs, true
}

func prefetchDuePolicies(scheduler *prefetchScheduler) {
	prefetchDuePoliciesContext(bgCtx, scheduler)
}

func prefetchDuePoliciesContext(ctx context.Context, scheduler *prefetchScheduler) {
	var wg sync.WaitGroup
	var counter atomic.Uint32
	now := time.Now()
	keys := scheduler.popDue(now)
	itemsCount := len(keys)
	for _, key := range keys {
		if ctx.Err() != nil {
			wg.Wait()
			return
		}
		value, found := polCache.Get(key)
		if !found {
			continue
		}
		entry := cache.Entry[*CacheStruct]{Key: key, Value: value}
		if !prefetchActive(prefetchEntry(key, value), now) {
			scheduler.stopUnusedPrefetch(key, now)
			continue
		}
		policy, _, remainingTTL, usable := selectPrefetchPolicy(entry.Value, now)
		if !usable {
			if !shouldRetryCachedPolicyPrefetch(entry.Value, now) {
				itemsCount--
				current, discarded := discardCachedPolicyStateIfCurrent(entry.Key, entry.Value)
				if discarded {
					logPrefetchedPolicyDowngrade(entry.Key, entry.Value, nil, now)
					scheduler.remove(entry.Key)
				} else if current != nil {
					scheduler.scheduleCachedPolicy(entry.Key, current, now)
				}
				continue
			}
		} else if policy == "" && !prefetchDaneIndependently(entry.Value, now) {
			itemsCount--
			if remainingTTL == 0 {
				current, discarded := discardCachedPolicyStateIfCurrent(entry.Key, entry.Value)
				if discarded {
					scheduler.remove(entry.Key)
				} else if current != nil {
					scheduler.scheduleCachedPolicy(entry.Key, current, now)
				}
			} else {
				scheduler.scheduleCachedPolicy(entry.Key, entry.Value, now)
			}
			continue
		}
		if entry.Value.Age(now) >= CACHE_MAX_AGE {
			itemsCount--
			current, discarded := discardCachedPolicyStateIfCurrent(entry.Key, entry.Value)
			if discarded {
				logPrefetchedPolicyDowngrade(entry.Key, entry.Value, nil, now)
				scheduler.remove(entry.Key)
			} else if current != nil {
				scheduler.scheduleCachedPolicy(entry.Key, current, now)
			}
			continue
		}
		if remainingTTL > PREFETCH_INTERVAL {
			scheduler.scheduleCachedPolicy(entry.Key, entry.Value, now)
			continue
		}
		sem := semaphore
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Go(func() {
			defer func() {
				<-sem
			}()
			// Admission can wait behind other work. Recheck activity and the
			// latest branch before starting another network request.
			current, found := polCache.Get(entry.Key)
			if !found || !prefetchActive(prefetchEntry(entry.Key, current), time.Now()) {
				scheduler.stopUnusedPrefetch(entry.Key, time.Now())
				return
			}
			entry.Value = current
			// Refresh the cached policy
			refreshed := prefetchDomain(entry.Key, entry.Value)
			refreshedAt := time.Now()
			hasRefreshedData := refreshed.Dane.HasData() || refreshed.MtaSts.HasData()
			hasFailedAttempt := (refreshed.DaneAttempted && !refreshed.Dane.HasData()) ||
				(refreshed.MtaStsAttempted && !refreshed.MtaSts.HasData())
			if hasRefreshedData || refreshed.DaneAttempted || refreshed.MtaStsAttempted {
				previous, merged := storeMergedDomainResult(entry.Key, refreshed, refreshedAt, 0)
				_, _, _, selected := selectPrefetchPolicy(merged, refreshedAt)
				if selected {
					logPrefetchedPolicyDowngrade(entry.Key, previous, merged, refreshedAt)
				}
				if selected {
					if hasRefreshedData {
						counter.Add(1)
					}
					if hasFailedAttempt {
						scheduleFailedPolicyPrefetch(scheduler, entry.Key, merged, refreshed, refreshedAt)
						return
					}
					if hasRefreshedData {
						observePrefetch("success")
					}
					scheduler.resetFailures(entry.Key)
					scheduler.scheduleCachedPolicy(entry.Key, merged, refreshedAt)
				} else {
					scheduleFailedPolicyPrefetch(scheduler, entry.Key, merged, refreshed, refreshedAt)
				}
			} else if _, _, _, ok := selectPrefetchPolicy(entry.Value, refreshedAt); ok {
				scheduler.resetFailures(entry.Key)
				if due, ok := scheduler.nextPrefetchTimeAfterMiss(entry.Value, refreshedAt); ok {
					scheduler.schedule(entry.Key, due)
				} else {
					scheduler.scheduleCachedPolicy(entry.Key, entry.Value, refreshedAt)
				}
			} else {
				scheduleFailedPolicyPrefetch(scheduler, entry.Key, entry.Value, refreshed, refreshedAt)
			}
		})
	}
	wg.Wait()
	count := counter.Load()
	if count > 0 {
		slog.Debug("Prefetched policies", "count", count, "total", itemsCount)
	}
}
