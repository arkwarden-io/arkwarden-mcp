---
description: Write a Conventional Commit message for the staged diff, following this repo's COMMIT_CONVENTION.md
allowed-tools: Bash(git status *), Bash(git diff *), Bash(git log *), Read
---

Write a commit message for the currently STAGED changes in **infraweaver-mcp**.

1. Read `.github/COMMIT_CONVENTION.md` and follow it exactly — type semantics,
   the scope list, body rules, accuracy rules, house style, and the
   "This repository" section at the end. It is the source of truth; do not
   substitute your own defaults for it.
2. Run `git diff --cached --stat` and `git diff --cached` to see what is
   actually staged. If nothing is staged, say so and stop — do not invent a
   message for unstaged work, and do not stage anything yourself.
3. Describe only what the staged diff changes. Pick the type from the EFFECT of
   the change, not from the size of the diff.
4. Output the finished message in a single fenced code block, ready to paste.
   No commentary before or after the block.
5. Under the block, note in one line anything the convention told you to flag
   that you could not confirm from the diff alone — an unsynced counterpart
   file, a regenerated file, an unapplied migration, an invalidated i18n stamp.
   Say it is unconfirmed rather than asserting it either way.

Never mention Claude, Copilot or AI assistance in the message, and never add a
`Co-Authored-By` trailer for an assistant.
