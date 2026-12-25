### Fixed

- An account can log in again after `wn logout`. Logout left files behind that made every later login for that account fail, and a running `wnd` kept using the deleted database. The daemon now removes the account itself, so `wn logout --socket` works too. For an account that is already stuck, run `wn logout` once more and then log in.
