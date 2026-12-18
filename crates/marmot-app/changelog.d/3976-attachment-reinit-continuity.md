### Changed

- `download_media` resolves a stitched chat's head and opens each file with the media epoch secret of the `ReInit` hop whose attachment history names it, so a predecessor's files no longer try the head's secret for the same epoch number (`Part of #3976`).
