use nostr::prelude::Tag;

const PACK_FORMAT: &str = "sonar-sticker-pack-v1";

pub fn pack_tags(identifier: &str, title: &str, shortcode: &str) -> Vec<Tag> {
    let hash = "11".repeat(32);
    let url = format!("https://cdn.example/{hash}.png");
    vec![
        Tag::custom("d", [identifier]),
        Tag::custom("title", [title]),
        Tag::custom("pack_format", [PACK_FORMAT]),
        Tag::custom("t", [PACK_FORMAT]),
        Tag::custom(
            "sticker",
            [shortcode, &url, &hash, "image/png", "32x32", ""],
        ),
        Tag::custom("emoji", [shortcode, &url]),
    ]
}
