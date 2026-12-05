### Fixed

- Sending a message or group update in a healthy group no longer blocks behind unrelated groups' failed subscription repacks, pending route reissues, or stalled unsubscribes. Pre-send subscription sync now checks account activation and ensures only the target group's own routes are subscribed, leaving background refresh armed to retry unrelated dirty groups (mdk#4012).
