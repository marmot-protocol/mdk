### Breaking changes

- `MarkdownInlineFfi::Link` and `MarkdownInlineFfi::Autolink` gained a required `verdict: MarkdownLinkVerdictFfi`
  field, and the C `MarmotMarkdownInline` `Link` and `Autolink` tags end with an owned `MarmotMarkdownLinkVerdict *`
  `verdict`, which changes the inline union stride. Regenerate bindings and rebuild against the matching header
  (#4222).

### Added

- One link-safety verdict for every rendered Markdown link and autolink, in message text and in event text rendered
  through `parse_markdown`: inert, an in-app route, or an external canonical URL with typed confirmation reasons
  (label is not the URL, hidden characters in the label, internationalized host, IP literal, non-public host,
  userinfo, non-default port) and the display host in ASCII and Unicode form. Only `http`, `https`, `mailto` and the
  app's own routes open; `marmot_app::markdown_link_verdict` and `markdown_autolink_verdict` compute it (#4222).
