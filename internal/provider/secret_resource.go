package provider

import (
	"context"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/woodskip/terraform-provider-pocketid/internal/pocketid"
)

var (
	_ resource.Resource                   = (*secretResource)(nil)
	_ resource.ResourceWithConfigure      = (*secretResource)(nil)
	_ resource.ResourceWithValidateConfig = (*secretResource)(nil)
)

// secretResource owns exactly one client secret. The value is write-only: it
// is sent to Pocket ID on create and never stored in plans or state. Rotation
// is replacement: a new version creates the new secret before the old one is
// revoked, so a service reading the vault in between keeps working.
type secretResource struct{ base }

type secretModel struct {
	ID           types.String `tfsdk:"id"`
	ClientID     types.String `tfsdk:"client_id"`
	ValueWO      types.String `tfsdk:"value_wo"`
	ValueVersion types.Int64  `tfsdk:"value_wo_version"`
	Prefix       types.String `tfsdk:"prefix"`
}

// NewSecretResource returns pocketid_oidc_client_secret.
func NewSecretResource() resource.Resource { return &secretResource{} }

func (r *secretResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oidc_client_secret"
}

func (r *secretResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		Description: "One secret of a confidential OIDC client. The caller generates the value and also writes it to wherever the service reads it (for example a secrets manager). The value is write-only and never stored in plans or state. Change value_wo_version to rotate: the new secret is created before the old one is revoked.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, Description: "Pocket ID's secret ID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"client_id": schema.StringAttribute{Required: true, PlanModifiers: replace, Description: "Client the secret belongs to."},
			"value_wo": schema.StringAttribute{Required: true, WriteOnly: true, Sensitive: true,
				Description: "The secret: 16 to 256 printable ASCII characters. Write-only; requires OpenTofu 1.11 or later."},
			"value_wo_version": schema.Int64Attribute{Required: true,
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
				Description:   "Change to rotate. OpenTofu cannot see value_wo, so this is how a new value is sent."},
			"prefix": schema.StringAttribute{Computed: true, Description: "First characters of the secret, as Pocket ID shows them.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		},
	}
}

func validSecret(s string) bool {
	if len(s) < 16 || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c > unicode.MaxASCII || !unicode.IsPrint(c) || c == ' ' {
			return false
		}
	}
	return true
}

func (r *secretResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var v types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("value_wo"), &v)...)
	if v.IsNull() || v.IsUnknown() {
		return
	}
	if !validSecret(v.ValueString()) {
		resp.Diagnostics.AddAttributeError(path.Root("value_wo"), "Invalid secret", "value_wo must be 16-256 printable ASCII characters without spaces.")
	}
}

func (r *secretResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config secretModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	if config.ValueWO.IsNull() || config.ValueWO.IsUnknown() || !validSecret(config.ValueWO.ValueString()) {
		resp.Diagnostics.AddAttributeError(path.Root("value_wo"), "Missing secret", "value_wo must be set to 16-256 printable ASCII characters.")
		return
	}
	s, err := r.client.CreateSecret(ctx, plan.ClientID.ValueString(), config.ValueWO.ValueString())
	s.Value = "" // never kept
	if err != nil {
		apiError(&resp.Diagnostics, "Create Pocket ID client secret failed", err)
		return
	}
	plan.ID = types.StringValue(s.ID)
	plan.Prefix = types.StringValue(s.Prefix)
	plan.ValueWO = types.StringNull()
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *secretResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state secretModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	secrets, err := r.client.ListSecrets(ctx, state.ClientID.ValueString())
	if pocketid.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiError(&resp.Diagnostics, "Read Pocket ID client secrets failed", err)
		return
	}
	for _, s := range secrets {
		if s.ID == state.ID.ValueString() {
			state.Prefix = types.StringValue(s.Prefix)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	// Revoked outside OpenTofu: plan a new one.
	resp.State.RemoveResource(ctx)
}

// Update never runs: every attribute either replaces the secret or is computed.
func (r *secretResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("Unexpected update", "pocketid_oidc_client_secret is replaced, never updated in place.")
}

func (r *secretResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state secretModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	err := r.client.DeleteSecret(ctx, state.ClientID.ValueString(), state.ID.ValueString())
	if err != nil && !pocketid.IsNotFound(err) {
		apiError(&resp.Diagnostics, "Revoke Pocket ID client secret failed", err)
	}
}
