# terraform-provider-pocketid

A small OpenTofu provider for [Pocket ID](https://pocket-id.org): OIDC clients and their secrets, nothing else. Documentation: [docs/index.md](docs/index.md).

```hcl
terraform {
  required_providers {
    pocketid = { source = "woodskip/pocketid", version = "~> 0.1" }
  }
}
```

Why a separate provider: Pocket ID is usually the identity provider for every other service, so the code holding its admin key is kept to HashiCorp's plugin framework plus the Go standard library, built reproducibly, with signed releases.

## Development

- `go test ./...`: unit tests (acceptance tests are skipped unless `TF_ACC=1`).
- Acceptance tests: `TF_ACC=1 POCKETID_BASE_URL=... POCKETID_API_TOKEN=... go test ./...` against a **disposable** Pocket ID started with `STATIC_API_KEY`. Never run them against production.

## License

[MPL-2.0](LICENSE).
