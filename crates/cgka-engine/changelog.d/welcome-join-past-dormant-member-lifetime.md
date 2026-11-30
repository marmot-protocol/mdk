### Fixed

- A Welcome now joins a group in which a member never committed after being added and the KeyPackage lifetime that
  member's leaf still carries has ended. The join no longer judges the lifetimes of leaves already in the tree (RFC
  9420 §7.3); each was judged when its Add was committed and applied. Before, every Welcome into such a group failed
  for every invitee, and the delivery was ignored as `invalid_encoding`.
