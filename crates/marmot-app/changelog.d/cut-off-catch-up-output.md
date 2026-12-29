### Fixed

- When the 15 second limit cuts off a KeyPackage catch-up, the messages and group changes that it has already saved are
  announced. The ones from before the current step could stay unannounced until the app read its storage again.
