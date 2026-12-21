### Breaking changes

- `GroupEvent::MessageReceived` adds `sender_signature_key`, the signature key of the MLS leaf that sent the message at its epoch (mdk#3682). An account can hold several leaves and `sender` names only the account, so the key is what tells this device's leaves, its linked devices' and an unapproved sign-in apart. It is `None` exactly where `sender_leaf_index` is, and reads as absent from older stored JSON.
