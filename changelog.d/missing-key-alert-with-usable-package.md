### Fixed

- `storage-sqlite`, `marmot-app`: Stop raising a peer key alert for a contact's KeyPackage that carries no post-quantum key when another of the contact's KeyPackages is used. An old install or a device not yet updated no longer warns about a contact whose invite went through. The KeyPackage without the key is still left out, a contact left with no usable KeyPackage still alerts, and a changed key always does.
