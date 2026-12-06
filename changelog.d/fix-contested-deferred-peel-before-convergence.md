### Fixed

- Prevent contested fork convergence from freezing and applying a rival branch (such as an un-witnessed member removal) before unattempted `PeelDeferred` messages in the current peel context are swept and admitted into the collecting convergence pass (#4049).
