### Fixed

- **Pi runner:** Stop reporting presentation-idle liveness as unknown after Pi emits a terminal `agent_end` or `agent_settled` event while its completed process is still winding down.
