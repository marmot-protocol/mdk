### Breaking changes

- Size checks read cached relay limits and never fetch (mdk#3499). `TransportAdapter` loses
  `size_class_over_known_limits` and `size_class_over_event_len`, and `event_size_class` becomes `event_len`, the
  event's length in bytes. It gains `warm_event_limits`, which looks up and caches the limits of the given endpoints,
  and `event_size_limits`, which returns the new `EventSizeLimits`: a cached limit per endpoint
  (`max_event_bytes`), the endpoints a publish reaches (`publish_endpoints`), and `size_class_over` to judge an event
  against them. The defaults do nothing and know no limit. `WelcomeSizeCheck::oversized_welcome` is no longer async.
