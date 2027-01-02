### Fixed

- Creating a group no longer refuses an account only because its devices share no ciphersuite. When no suite covers every device of every invited account, MDK picks one that reaches every account and leaves out the devices that have no fresh KeyPackage in it, or joins an account with its best stale one if it has nothing fresh there. An account that no common suite reaches is still refused or left out as before (marmot#548).
