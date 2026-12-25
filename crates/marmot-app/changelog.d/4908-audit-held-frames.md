### Added

- The v5 audit log records when a group's new messages are held back behind missing history: how many, how old the oldest is, which relay the history is owed from, until when that relay is left alone and when the hold ends (`recovery_runner_held`, `#4908`). It holds no message content. An audit receiver that does not know this kind refuses the batch that holds it, so update the receiver before shipping an app with this version.
