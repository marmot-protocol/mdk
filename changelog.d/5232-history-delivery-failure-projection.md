### Breaking changes

- `cgka-traits` and `marmot-session`: `SendResult::ApplicationMessage`, `OutboundApplicationMessage`, and
  `PublishWork::ApplicationMessage` gain `await_failure_projection: bool`. The engine sets it for sealed history
  deliveries (`kind:473`) so terminal 0-ack publish failures keep their durable `OutboundFanout` until the app
  acknowledges handling the failure via `AccountDeviceRuntime::acknowledge_failed_app_messages`. Rust code that builds
  one of them must set the field (`false` keeps immediate retirement on terminal failure), and exhaustive patterns must
  name or ignore it. Stored fanouts written before this field existed deserialize with `false` and are upgraded in place
  for recorded history deliveries on account open (`#5232`).
