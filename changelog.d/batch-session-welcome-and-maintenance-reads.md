### Changed

- Reduce Welcome publication, delivery-status, hydration, and maintenance queries as accounts grow; acknowledge published application messages and check sibling Welcome carriers without repeatedly decoding unrelated fanouts. Expired Welcome status reads fetch only their selected retry records, so unrelated malformed records do not block them.
