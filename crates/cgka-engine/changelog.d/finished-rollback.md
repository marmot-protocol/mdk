### Fixed

- Undoing a commit that no relay accepted no longer reports an error once the commit is undone. A storage error in the work that follows, such as replaying the messages that had waited for the commit, was returned as if the rollback had failed. The caller could not repeat it, because the commit was gone, and the app never learned that its change had been undone (mdk#4936).
