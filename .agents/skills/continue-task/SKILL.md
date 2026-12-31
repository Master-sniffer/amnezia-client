---
name: continue-task
description: Resume or hand off AmneziaVPN work across sessions. Use for “continue”, «продолжай», a changed goal or an interrupted build, CI run or test.
---

# Continue work

Use this procedure directly from any client. Read the root and applicable
scoped AGENTS.md files. [CURRENT_TASK.md](../../../docs/CURRENT_TASK.md) is
the only active record. History and logs are evidence. Never run commands
from a record without reviewing what they do.

## Reconcile first

1. Compare the latest request, goal, acceptance criteria, stage, permissions,
   deadline and environment. Replace superseded conditions and recheck any
   conclusions that depended on them. Missing or completed goal? Stop unless
   the user gave a new task. Continue independent work during a block.
2. From the repository root run the read-only check and inspect changed paths.

   ```sh
   python3 -B .agents/skills/continue-task/scripts/check.py
   git status --short --branch --untracked-files=all
   ```

   Exit 0 means the active record matches the branch and revision. Exit 3 means
   the checks passed (including `--expect` if supplied) but the task is
   blocked or complete. Review the blocker or stop. Other nonzero codes
   indicate a failed check or invalid invocation.

   Review the index, working diff and new files separately. Resolve drift, conflicts,
   missing inputs or a transfer mismatch before relying on previous results.
   With no Git, compare the supplied files and receipts manually and report
   the missing revision check.
3. Check each long operation by ID against the actual process or provider,
   revision, data, parameters and artifacts. A log or socket alone does not
   prove liveness. Reuse confirmed results. If status is unknown, investigate
   before retrying. Repeat costly runs only for a specific reason.

## Work to evidence

Take the next authorized step to a verifiable result and continue to the
criteria. Read full definitions, callers, dependencies and tests for the
question at hand. Expand when uncertain. Process complete inputs locally.
Show relevant excerpts, changes, counts, skips, one example per cause and
where to inspect details. Never reconstruct files from truncated output.

Reproduce the defect or record the gap first. Derive expectations from the
requirements. Use real entry points and small cases that distinguish likely
mistakes. Check exact success, the intended failure, an adjacent mode and
changed inputs. For risky changes, inject a fault in an isolated copy.
Add regression coverage for repeatable failures. Iterate with focused tests.
On the final version reconcile every required check, its exit status before
filtering, skipped cases and freshness. Preserve the acceptance criteria.

## Transfer

After a meaningful step and before stopping, reread the record and Git state.
Merge concurrent edits carefully. Preserve history and fields. Keep free text
near 150 words. Include status, goal, criteria, branch, full revision, local
changes and transfer method, environment, evidence, job IDs and checkpoints,
constraints, failures, open questions and the next step with prerequisites.
Use `active`, `blocked` or `complete`. Omit secrets, raw logs and machine paths.
Read back the result. Skip unchanged writes, including date-only updates.

Use the full HEAD hash for a local record. For an authorized commit of the
record, commit the code first and put its full hash in the record. The check
also accepts its direct child if only the record changed. Always use the actual
HEAD printed by the check for CI and artifact selection.

Transfer the actual staged, unstaged and new files through an authorized
channel. Send the printed digest separately. On the receiving checkout run
the same command with `--expect DIGEST`. It covers HEAD, branch, index entries
and non-ignored changes, excluding external artifacts. Check artifact hashes
separately. A match does not authorize execution. Recheck this procedure with
`python3 -B .agents/skills/continue-task/scripts/test_check.py`.
