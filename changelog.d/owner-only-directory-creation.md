### Security

- On Unix, the user-directory cache, the legacy projection import, the agent connector's allowlist store, and `wn`'s private data and log directories now create missing directories at mode 0700. As before, the allowlist directory, `wn`'s own layout and a directory passed to `--logs-dir` are tightened to 0700 if they already exist. Other existing directories keep their mode.
- The agent connector's send-idempotency store no longer follows untrusted symlinks when creating its directories on Unix.
