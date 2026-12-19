Known-bad input for the sensitive-information screen in the publication gate
(infrastructure/schemas/gitleaks.toml): a CIDR block, an IP address and an
email address outside the allowed domains, all from documentation ranges and
domains. The gate must exit 1 on this directory. A credential is built at test
time instead of committed.
