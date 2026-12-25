### Fixed

- Fixed an up-to-one-hour stall in automatic attachment work by having a worker pass resume permitted, eligible jobs after a live lease expires. Once permission returns, a repeat call requeues only parked, eligible jobs, and both paths keep retry delays and attempt limits (#5002).
