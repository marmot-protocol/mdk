### Added

- `Marmot::abandon_uploaded_media` releases the staging of uploaded references a host will not admit after a Cancel or a terminal refusal. Without it, about 256 such uploads within a week blocked every media upload on the account until they expired (`#4102`).
