### Fixed

- Bound ordinary account catch-up sync drains to a resumable work quantum (elapsed time and delivery/skip count, checked on every loop path including already-received skips) and yield early at the next drain turn when a host command, due durable local submission, or shutdown arrives. Yielded slices flush dirty projections and routes without settling the transport cursor or replying early to catch-up callers, and managed-worker drain catch-ups skip inline outbound-fanout resumption so retries stay on the existing per-group convergence and detached tail schedulers.
