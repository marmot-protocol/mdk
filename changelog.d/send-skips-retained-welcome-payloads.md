### Breaking changes

- Account schema 237 adds a `schedule` column to `cgka_transport_fanout`. Older MDK binaries cannot open upgraded
  account databases.

### Fixed

- A message send no longer waits for the account to decode every Welcome it still retains. Before answering, the
  read-state publish after a send listed every stored transport fanout, gift-wrapped Welcome events included, and
  kept only those of a group; after it, working out when maintenance was next due decoded them all again for their
  retry times. On a 36-group account in the large-account recovery scorecard, each cost about 60 ms per send. The
  publish now reads only group fanouts, and fanouts keep their retry schedule in a column of its own (migration 0237),
  so the median send there fell from 96 ms to 35 ms and the maintenance read from 61 ms to 4 ms (mdk#3952).
