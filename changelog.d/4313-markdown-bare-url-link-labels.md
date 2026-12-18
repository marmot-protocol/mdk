### Fixed

- `marmot-markdown`: stop bare-URL autolink scanning before an unmatched `]` and flatten autolink nodes inside explicit Markdown link labels to text, so spoofed links like `[https://trusted.example](https://evil.example)` and `[www.trusted.example](https://evil.example)` parse as `Inline::Link` and run through `marmot-app`'s link-safety label-mismatch check (#4313).
