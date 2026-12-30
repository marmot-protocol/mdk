### Fixed

- Missed messages now load on slow connections. A history request was cut after 5 seconds even while messages were still arriving, what had arrived was thrown away, and the relay was put on hold for up to an hour after three of them. A request now goes on while messages keep coming, up to 7.5 seconds; what arrived is kept, and the next request is smaller. Time spent waiting for the app's other requests no longer counts against a relay (`#5118`).
