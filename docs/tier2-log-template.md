# Tier-2 review log — template

Tier-2 is the second review tier over a finished diff: two reviewers
re-check the change after the author's own Tier-1 pass. Standing rule:
at most two rounds per review. This file is the blank template — a live
review copies it to a dated log and fills every slot. Precedent: 0.6.4.0
and 0.6.5.0 ran Tier-2 once per phase over the whole phase diff (see
[release-notes-0.6.4.0](release-notes-0.6.4.0.md) and
[release-notes-0.6.5.0](release-notes-0.6.5.0.md)).

## Reviewers

| Role | Reviewer | Verdict slots |
|---|---|---|
| Primary | _name_ | [Round 1](#round-1) / [Round 2](#round-2) |
| Secondary | _name_ | [Round 1](#round-1) / [Round 2](#round-2) |

Standing pair: claude-opus + codex, per the 0.6.4.0/0.6.5.0 logs; the
controller may name replacements per review.

## Scope

- Branch:
- Commit range:
- Diff stat (files / added / removed):
- Under review:
- Explicitly out of scope:

## Rounds

Two rounds at most. Each reviewer records AGREE or DISAGREE per round.
A DISAGREE must name its findings in the
[resolution map](#findings-and-resolution-map).

### Round 1

| Reviewer | Verdict | Findings raised |
|---|---|---|
| _primary_ | AGREE / DISAGREE | R1-1, ... |
| _secondary_ | AGREE / DISAGREE | R1-1, ... |

### Round 2

Re-review after the fixes in the
[resolution map](#findings-and-resolution-map) land. New findings take
R2- keys. No third round exists — a DISAGREE still standing after round
2 escalates to the owner instead of passing silently.

| Reviewer | Verdict | Findings raised |
|---|---|---|
| _primary_ | AGREE / DISAGREE | R2-1, ... |
| _secondary_ | AGREE / DISAGREE | R2-1, ... |

## Findings and resolution map

| Finding | Severity | Resolution | Code pointer | Verification leg |
|---|---|---|---|---|
| R1-1 | major / minor | _verdict_ | _commit + file_ | _test / probe / re-run_ |

Finding keys: R1-1, R1-2, ... for round-1 findings; R2-1, ... for new
round-2 findings. Severity major blocks the
[exit](#exit-criteria); minor is advisory. The code pointer names the
fix commit plus the file or test that carries it; the verification leg
names the test, probe, or re-run output that proves the fix.

## Verdict vocabulary

Every finding resolves to exactly one verdict, each with a non-none
owner and, for deferrals, a dated or event trigger:

- fix — fixed in this change; the map names the commit and the
  verification leg that proves it.
- permanent-non-goal — ruled out of scope with a reason; the map names
  the ruling record.
- defer-with-trigger — postponed to a named date, release, or event
  (re-probe / revisit / when / until); the map names the trigger.

Ledger rows use the same vocabulary, enforced by
[check-findings-ledger.py](../scripts/check-findings-ledger.py) over
[findings-ledger.json](../spec/findings-ledger.json).

## Exit criteria

The review exits only when all of these hold:

1. Every major finding is fixed — see the
   [resolution map](#findings-and-resolution-map).
2. Every fix is proven by its verification leg (test, probe, or re-run
   output recorded in the map) — never assumed from reading the diff.
3. Duplication the reviewer finds blocks the PR: a second copy of a
   solved shape is a major finding until removed or folded into the
   single home.
4. Both reviewers record AGREE in the same round, within the two-round
   cap; any remaining DISAGREE escalates to the owner.

## Sign-off

| Reviewer | Round | Verdict | Date | Sign |
|---|---|---|---|---|
| _primary_ | 2 | AGREE | _date_ | _name_ |
| _secondary_ | 2 | AGREE | _date_ | _name_ |
