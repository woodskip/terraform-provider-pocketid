package provider

import (
	"fmt"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

var factories = map[string]func() (tfprotov6.ProviderServer, error){
	"pocketid": providerserver.NewProtocol6WithError(New("test")()),
}

func TestValidSecret(t *testing.T) {
	for s, want := range map[string]bool{
		"short": false, "0123456789abcdef": true, "with space 0123456789": false, "tab\t0123456789abcdef": false, "ünicode0123456789ab": false,
	} {
		if validSecret(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

func TestClientIDPattern(t *testing.T) {
	for s, want := range map[string]bool{"example-app": true, "edge-oauth2-proxy": true, "a": false, "has space": false, "x/y": false} {
		if clientIDPattern.MatchString(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

// Acceptance: runs only with TF_ACC=1 against a disposable Pocket ID
// (POCKETID_BASE_URL, POCKETID_API_TOKEN). Never point it at production.
func TestAccClientAndSecret(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set")
	}
	cfg := func(name, version string, cb string) string {
		return fmt.Sprintf(`
resource "pocketid_oidc_client" "t" {
  client_id     = "acc-test"
  name          = %q
  callback_urls = [%q]
}
resource "pocketid_oidc_client_secret" "t" {
  client_id        = pocketid_oidc_client.t.client_id
  value_wo         = "acc-secret-%s-0123456789abcdef"
  value_wo_version = %s
}`, name, cb, version, version)
	}
	var firstSecret string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{Config: cfg("Acc", "1", "https://acc.example/cb"), Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("pocketid_oidc_client.t", "id", "acc-test"),
				resource.TestCheckResourceAttr("pocketid_oidc_client.t", "allowed_user_groups.#", "0"),
				resource.TestCheckNoResourceAttr("pocketid_oidc_client_secret.t", "value_wo"),
				resource.TestMatchResourceAttr("pocketid_oidc_client_secret.t", "prefix", regexp.MustCompile(`^acc-`)),
				func(s *terraform.State) error {
					firstSecret = s.RootModule().Resources["pocketid_oidc_client_secret.t"].Primary.ID
					return nil
				},
			)},
			// In-place update keeps the secret; rotation replaces only the secret.
			{Config: cfg("Acc renamed", "1", "https://acc.example/cb2"), Check: resource.TestCheckResourceAttr("pocketid_oidc_client.t", "name", "Acc renamed")},
			{Config: cfg("Acc renamed", "2", "https://acc.example/cb2"), Check: func(s *terraform.State) error {
				if s.RootModule().Resources["pocketid_oidc_client_secret.t"].Primary.ID == firstSecret {
					return fmt.Errorf("secret was not rotated")
				}
				return nil
			}},
			{ResourceName: "pocketid_oidc_client.t", ImportState: true, ImportStateVerify: true, ImportStateId: "acc-test"},
		},
	})
}
