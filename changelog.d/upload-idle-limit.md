### Fixed

- `marmot-app`: in-memory Blossom attachment uploads now stop when a server goes silent; before, a silent server held them until the 15-minute deadline. Slow file uploads are no longer cut off after a 30-second pause. In-memory and file uploads share an idle limit of 61-124 seconds depending on bytes handed over. File uploads to a stalled server take that long to move to the next server.
