### Breaking changes

- `cgka-traits` and `marmot-session`: `SendResult::ApplicationMessage`, `OutboundApplicationMessage` and
  `PublishWork::ApplicationMessage` gain `gives_way: bool`. The engine sets it for push-token gossip, which goes out after
  the other messages its group owes. Rust code that builds one of them must set the field (`false` keeps the order as it
  was), and a pattern that names every field must name or ignore it. A stored message without it reads as `false`
  (`#5091`).
