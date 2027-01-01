### Breaking changes

- `SqliteAppStorage::imported_media_file_key` and `imported_media_file_key_for_ciphertext` are replaced by
  `imported_media_file_keys_for_ciphertext`, which returns each imported message of the chat that holds a key for the
  ciphertext, with that key. The caller checks which of them names its file.
