// Package main serves the Pocket ID OpenTofu provider.
package main

import (
	"context"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/woodskip/terraform-provider-pocketid/internal/provider"
)

// Public registry address. Only used when the provider runs in debug mode;
// mirrors may serve the same binaries under another address.
const providerAddress = "registry.opentofu.org/woodskip/pocketid"

// version is set at build time via -ldflags "-X main.version=X.Y.Z".
var version = "dev"

func main() {
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{Address: providerAddress})
	if err != nil {
		log.Fatal(err)
	}
}
