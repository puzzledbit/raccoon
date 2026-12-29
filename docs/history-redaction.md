# Repository history cleanup

Before the first public release, repository history was rewritten to remove
internal planning notes and identifying local workspace paths. Application code
was preserved. Commit and tag identifiers changed.

If you have an older clone, save any uncommitted work outside it and clone the
repository again. Do not merge or push branches or tags from the old clone: that
can restore the removed history. Reapply needed changes as reviewed patches to
the fresh clone.

Keep local planning under the ignored `docs/product/` directory or outside the
repository. Check new documentation, screenshots and generated artifacts for
personal paths and private information before committing them.

Release assets, source checksums and Homebrew formulas prepared against the old
history are superseded and must be regenerated from the sanitized revision.
