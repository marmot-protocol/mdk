### Fixed

- A conversation opened while its account worker is busy no longer stays unable to send for as long as the worker keeps a queue. The window waits only 50 ms for each request before it shows stored messages, and the worker used to throw away the live state it could have given a request it reached later than that. The window now gets it.
