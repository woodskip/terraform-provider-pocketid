package provider

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
)

// TestDocsCoverEverySchemaAttribute keeps docs/ (the published wiki) in step
// with the schema.
func TestDocsCoverEverySchemaAttribute(t *testing.T) {
	ctx := context.Background()
	p := &pocketidProvider{}
	for _, newR := range p.Resources(ctx) {
		r := newR()
		var md resource.MetadataResponse
		r.Metadata(ctx, resource.MetadataRequest{ProviderTypeName: "pocketid"}, &md)
		var sr resource.SchemaResponse
		r.Schema(ctx, resource.SchemaRequest{}, &sr)
		b, err := os.ReadFile(filepath.Join("..", "..", "docs", "resources", strings.TrimPrefix(md.TypeName, "pocketid_")+".md"))
		if err != nil {
			t.Errorf("%s: no docs page", md.TypeName)
			continue
		}
		for a := range sr.Schema.Attributes {
			if !strings.Contains(string(b), "`"+a+"`") {
				t.Errorf("%s.%s undocumented", md.TypeName, a)
			}
		}
	}
}
