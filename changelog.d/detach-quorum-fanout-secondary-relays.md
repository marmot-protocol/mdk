### Fixed

- Detached quorum-met secondary relay publishes for frozen `OutboundFanout` commits and application messages into background completion tasks in `marmot-session` and `marmot-app` instead of cancelling them at quorum, preventing spurious `publish_acknowledgement_unknown` failures, secondary relay socket teardowns, and 30-second retries.
