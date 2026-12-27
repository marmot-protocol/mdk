### Fixed

- Deferred automatic push-registration gossip retries behind account startup drain and worker reconnect durable-send handoff so pending push gossip cannot preempt or stall durable local sends (`#2188`).
