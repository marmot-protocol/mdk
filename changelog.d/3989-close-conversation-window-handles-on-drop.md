### Fixed

- Close surviving `ConversationWindowHandle`s immediately when `RuntimeConversationWindowSubscription` is dropped, instead of waiting for the background window actor task to be scheduled and observe channel closure.
