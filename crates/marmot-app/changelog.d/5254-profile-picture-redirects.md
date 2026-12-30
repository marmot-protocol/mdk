### Fixed

- When a picture qualifies for automatic fetching solely because its URL matches a deployment-trusted origin, a redirect can now stay on the same registrable domain, scheme and port. This lets `blossom.primal.net` redirect to `r2a.primal.net`. In this case a redirect to a different domain still requires a deployment-trusted destination (`#5254`).
