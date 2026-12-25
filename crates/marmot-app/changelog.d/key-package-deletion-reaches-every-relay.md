### Fixed

- Deleting a KeyPackage by hand now reaches every relay. The first relay to accept used to cancel the requests to the
  others, which could keep offering the KeyPackage. The number returned is how many relays accepted, where it used to be
  1 at most.
