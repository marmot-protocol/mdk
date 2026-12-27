### Fixed

- One account that cannot be opened no longer stops `wnd` from serving the others. Every command used to fail with "relay URL is required", for healthy accounts too. Now only commands for that account fail, and they say why.
