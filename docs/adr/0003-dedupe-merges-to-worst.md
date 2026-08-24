# 3. Deduplication merges to the worst enrichment, never the first

Date: 2026-08-24
Status: Accepted

## Context
Collapsing duplicate alerts is essential for volume, but naive dedupe (keep the
first, drop the rest) can discard the copy that carried the incriminating IOC —
turning a real signal into a closed duplicate.

## Decision
When alerts share a dedupe key, merge their enrichment pessimistically: max IOC
hits, min asset-criticality (most critical wins), OR of known-bad, AND of
known-good, max prior-TP count. The merged alert is at least as suspicious as its
most suspicious member.

## Consequences
- Dedupe can never hide a true-positive signal — tested by
  `test_dedupe_merges_to_worst_enrichment` (an IOC-bearing duplicate prevents
  auto-close of the group).
- The collapsed-duplicate count is reported so operators see how much volume was
  reduced.
