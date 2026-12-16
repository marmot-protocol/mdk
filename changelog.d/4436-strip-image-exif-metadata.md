### Security

- Strip EXIF, XMP, IPTC, comment, thumbnail, and trailing container metadata losslessly from outbound JPEG, PNG/APNG, WebP, and GIF images before encryption or upload across profile images, group avatars, chat media uploads (byte, file-backed, and draft), and composer draft staging; only a canonical non-default display `Orientation` (`2..=8`) is retained when needed so rotated photos keep their intended orientation, and malformed supported image containers fail closed. HEIC/AVIF and non-raster chat attachments pass through unchanged (`#4436`).
