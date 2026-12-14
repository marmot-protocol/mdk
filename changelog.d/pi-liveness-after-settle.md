### Fixed

- **Pi runner:** Treat only `agent_settled` as the end of a run, and resume presentation-idle liveness reporting when Pi starts another run in the same process, such as a deferred `triggerTurn` message from a settled extension.
