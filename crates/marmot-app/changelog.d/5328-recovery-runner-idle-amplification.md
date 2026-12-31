### Changed

- Skip redundant idle recovery runner live-fence snapshot rebuilds, `fence_live_frames` pushes, rejoin and epoch-gap
  housekeeping rescans, and session maintenance dirtying when recovery inputs have not changed (`#5328`).
