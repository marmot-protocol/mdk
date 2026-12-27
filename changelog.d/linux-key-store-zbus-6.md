### Security

- On Linux and the BSDs, account keys are now stored through `zbus-secret-service-keyring-store` 2, whose `zbus` 6.9 is
  past RUSTSEC-2026-0724: any program on the same D-Bus session could cut MDK off from the desktop's key store with a
  single message, so that keys could no longer be read or saved until a restart. Keys that are already stored stay where
  they are and are found as before.
