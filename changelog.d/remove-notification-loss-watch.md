### Breaking changes

- `transport-nostr-adapter`: removed the notification-loss watch, which nothing but tests read: `notification_loss` and
  `notification_loss_for_account` on `NostrRelayClient` and `NostrTransportAdapter`,
  `NostrSdkRelayClient::record_notification_gap`, and the types `NostrNotificationLoss`, `NostrNotificationLossError`
  and `NostrNotificationLossScope`. A gap still arrives as `NotificationUpdate::Lagged` on the client's notification
  stream, and `NostrSdkRelayClient::notification_loss_bounds` still gives its bounds (mdk#4936).
