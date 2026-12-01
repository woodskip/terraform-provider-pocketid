// Package provider implements the Pocket ID OpenTofu provider.
package provider

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/woodskip/terraform-provider-pocketid/internal/pocketid"
)

type pocketidProvider struct{ version string }

type providerModel struct {
	BaseURL  types.String `tfsdk:"base_url"`
	APIToken types.String `tfsdk:"api_token"`
}

// New returns the provider factory.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &pocketidProvider{version: version} }
}

func (p *pocketidProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "pocketid"
	resp.Version = p.version
}

func (p *pocketidProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages OIDC clients and their secrets in a Pocket ID instance. Set base_url and api_token, or POCKETID_BASE_URL and POCKETID_API_TOKEN.",
		Attributes: map[string]schema.Attribute{
			"base_url":  schema.StringAttribute{Optional: true, Description: "Pocket ID origin, e.g. https://id.example.com. https:// only (http:// for loopback); no path; redirects are refused."},
			"api_token": schema.StringAttribute{Optional: true, Sensitive: true, Description: "Pocket ID API key, sent as X-API-Key."},
		},
	}
}

func value(v types.String, env string) string {
	if !v.IsNull() && !v.IsUnknown() {
		return v.ValueString()
	}
	return os.Getenv(env)
}

func (p *pocketidProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := pocketid.New(value(m.BaseURL, "POCKETID_BASE_URL"), value(m.APIToken, "POCKETID_API_TOKEN"), p.version, pocketid.DefaultTimeout)
	if err != nil {
		resp.Diagnostics.AddError("Invalid Pocket ID provider configuration", err.Error())
		return
	}
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *pocketidProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewClientResource, NewSecretResource}
}

func (p *pocketidProvider) DataSources(context.Context) []func() datasource.DataSource {
	return nil
}

// base holds the configured client.
type base struct{ client *pocketid.Client }

func (b *base) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*pocketid.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("expected *pocketid.Client, got %T", req.ProviderData))
		return
	}
	b.client = c
}

func (b *base) ready(d *diag.Diagnostics) bool {
	if b.client == nil {
		d.AddError("Pocket ID provider not configured", "Configure base_url and api_token first.")
		return false
	}
	return true
}

// apiError adds err under a summary. The API key is never part of an error.
func apiError(d *diag.Diagnostics, summary string, err error) {
	var a *pocketid.APIError
	if errors.As(err, &a) && a.Status == 401 {
		d.AddError(summary, "Pocket ID rejected the API key (HTTP 401). Check it exists, has not expired, and belongs to an admin.")
		return
	}
	d.AddError(summary, err.Error())
}
