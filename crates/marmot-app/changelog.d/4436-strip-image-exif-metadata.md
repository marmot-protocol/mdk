### Security

- Losslessly strip EXIF, XMP, IPTC, comment, thumbnail, and trailing container metadata from outbound JPEG, PNG/APNG, WebP, and GIF images across profile images, group avatars, chat media byte/file/draft uploads, and composer draft staging, retaining only a canonical non-default `Orientation` tag (`2..=8`) when present and failing closed on malformed supported image containers. HEIC/AVIF and non-raster chat attachments pass through unchanged (`#4436`).
