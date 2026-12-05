# Preserve useful history and shared design inputs

Blame skips the repository-wide formatter pass in PR #1492 so it can identify the last substantive edit. The revision lives in [.git-blame-ignore-revs](../../.git-blame-ignore-revs).

Impeccable workspaces can be nested. The unanchored [.gitignore](../../.gitignore) patterns leave local state out of Git at every depth while allowing shared design and configuration inputs to be tracked.
