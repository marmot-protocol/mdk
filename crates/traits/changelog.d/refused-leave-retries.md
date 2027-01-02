### Breaking changes

- `storage::LeaveRequest` gains `last_proposal: Option<MessageId>`, the SelfRemove the leave waits on, and
  `retry: Option<LeaveRetry>`, which counts how often every relay refused the leave at one epoch. Struct literals add
  both. Stored requests without them still decode.
