### Security

- Plain CLI and daemon text rendering (`terminal_safe_text` / `terminal_safe_json_display`) now also strips the
  unconditionally invisible Unicode `Default_Ignorable_Code_Point` nonspacing marks (`U+034F`, `U+17B4`–`U+17B5`)
  as well as standalone or misplaced Mongolian free variation selectors (`U+180B`–`U+180D`, `U+180F`), while
  preserving Mongolian selectors attached to a Mongolian letter, visible combining marks, and emoji/text variation
  selectors (`#4475`).
