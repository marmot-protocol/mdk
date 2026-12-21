### Breaking changes

- Received application messages carry the signature key of the leaf that sent them in `GroupEvent::MessageReceived::sender_signature_key`, from direct ingest and from convergence replay (a message read after later commits is read from its epoch's retained anchor, never from the live tree), and `OpenMlsReplayObservation::ApplicationProcessed` adds `sender_signature_key` to carry it (mdk#3682).
