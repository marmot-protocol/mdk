### Breaking changes

- `cgka-engine`: `RatchetTreeFetchInspection::Ready` gained `reinit_predecessor`, the group a `ReInit` Welcome succeeds
  (#4224).

### Security

- An invitation's ratchet tree is fetched automatically only from the deployment's own Blossom servers
  (`MarmotDeployment::new_group_media_endpoints`). Before, MDK fetched it from whatever host the Welcome named as soon
  as the Welcome arrived, before the user accepted, so anyone who could send an invite learned the recipient's IP
  address and when they were online. An invite whose tree is on any other host is now dropped without contacting it,
  with the KeyPackage untouched. Re-add and rejoin Welcomes follow the same rule; only a `ReInit` successor of a group
  the user accepted still uses any host (#4224).
