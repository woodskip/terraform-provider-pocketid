# Pocket ID provider

A deliberately small OpenTofu provider for [Pocket ID](https://pocket-id.org): OIDC clients and their secrets, nothing else. Pocket ID is often the identity provider for everything else, so the code that holds its admin key keeps the smallest reasonable attack surface:

- Go standard library plus HashiCorp's plugin framework only. No SDK, no third-party HTTP or JSON libraries.
- Reproducible builds; release checksums are GPG-signed.
- Client secrets are write-only and never stored in OpenTofu state.
- Redirects are refused, so the API key is never sent to another host.

```hcl
terraform {
  required_providers {
    pocketid = { source = "woodskip/pocketid", version = "~> 0.1" }
  }
}

provider "pocketid" {
  base_url = "https://id.example.com"
  # api_token from POCKETID_API_TOKEN
}
```

## Provider arguments

- `base_url`: Pocket ID origin, or `POCKETID_BASE_URL`. `https://` only (`http://` for loopback); no path.
- `api_token` (sensitive): an admin API key, or `POCKETID_API_TOKEN`. Sent as `X-API-Key`.

## Resources

- [pocketid_oidc_client](resources/oidc_client.md)
- [pocketid_oidc_client_secret](resources/oidc_client_secret.md)

Checked against Pocket ID 2.19.3. Acceptance tests need a disposable Pocket ID started with `STATIC_API_KEY`; never run them against production.
