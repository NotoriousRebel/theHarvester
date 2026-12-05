# Keep HTTP session policy with the session owner

A borrowed session carries its connector's TLS policy unless the caller explicitly overrides verification. The owner also observes teardown failures separately from request failures.

Later pages can need cookies set by earlier responses. DarkEye's two products use independent sessions so their credentials and cookies remain separate. Cookie-dependent local fixtures use a hostname because aiohttp's default jar rejects cookies from numeric IP hosts.
