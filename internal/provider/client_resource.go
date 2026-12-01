package provider

import (
	"context"
	"regexp"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/woodskip/terraform-provider-pocketid/internal/pocketid"
)

var (
	_ resource.Resource                = (*clientResource)(nil)
	_ resource.ResourceWithConfigure   = (*clientResource)(nil)
	_ resource.ResourceWithImportState = (*clientResource)(nil)
)

// clientIDPattern mirrors Pocket ID's own validation (2-128 of [a-zA-Z0-9._-]).
var clientIDPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,128}$`)

type clientResource struct{ base }

type clientModel struct {
	ID                       types.String `tfsdk:"id"`
	ClientID                 types.String `tfsdk:"client_id"`
	Name                     types.String `tfsdk:"name"`
	CallbackURLs             types.List   `tfsdk:"callback_urls"`
	LogoutCallbackURLs       types.List   `tfsdk:"logout_callback_urls"`
	IsPublic                 types.Bool   `tfsdk:"is_public"`
	PKCEEnabled              types.Bool   `tfsdk:"pkce_enabled"`
	RequiresReauthentication types.Bool   `tfsdk:"requires_reauthentication"`
	LaunchURL                types.String `tfsdk:"launch_url"`
	AllowedUserGroups        types.Set    `tfsdk:"allowed_user_groups"`
}

// NewClientResource returns pocketid_oidc_client.
func NewClientResource() resource.Resource { return &clientResource{} }

func (r *clientResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oidc_client"
}

type clientIDValidator struct{}

func (clientIDValidator) Description(context.Context) string {
	return "2-128 characters of letters, digits, '.', '_' or '-'."
}
func (v clientIDValidator) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }
func (clientIDValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if !clientIDPattern.MatchString(req.ConfigValue.ValueString()) {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid client_id", "client_id must be 2-128 characters of letters, digits, '.', '_' or '-'.")
	}
}

func (r *clientResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	emptyList := listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{}))
	resp.Schema = schema.Schema{
		Description: "An OIDC client in Pocket ID. Secrets are managed separately by pocketid_oidc_client_secret, so this resource never holds or stores a secret. A secret Pocket ID creates automatically for a new confidential client is revoked immediately.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, Description: "Same as client_id.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"client_id": schema.StringAttribute{Required: true, Description: "The OIDC client ID. Changing it replaces the client.",
				Validators:    []validator.String{clientIDValidator{}},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"name":                 schema.StringAttribute{Required: true, Description: "Display name (at most 50 characters)."},
			"callback_urls":        schema.ListAttribute{Required: true, ElementType: types.StringType, Description: "Allowed redirect URIs."},
			"logout_callback_urls": schema.ListAttribute{Optional: true, Computed: true, ElementType: types.StringType, Default: emptyList, Description: "Allowed post-logout redirect URIs."},
			"is_public":            schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false), Description: "Public client (no secret). Pocket ID forces PKCE on for public clients."},
			"pkce_enabled":         schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true), Description: "Require PKCE."},
			"requires_reauthentication": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				Description: "Ask the user to authenticate again for every authorization."},
			"launch_url": schema.StringAttribute{Optional: true, Description: "Link shown on the user's Pocket ID apps page."},
			"allowed_user_groups": schema.SetAttribute{Optional: true, Computed: true, ElementType: types.StringType,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				Description: "Pocket ID user group IDs allowed to sign in. Empty means every Pocket ID user."},
		},
	}
}

func listStrings(ctx context.Context, l types.List, d *diag.Diagnostics) []string {
	out := []string{}
	if l.IsNull() || l.IsUnknown() {
		return out
	}
	d.Append(l.ElementsAs(ctx, &out, false)...)
	return out
}

func setStrings(ctx context.Context, s types.Set, d *diag.Diagnostics) []string {
	out := []string{}
	if s.IsNull() || s.IsUnknown() {
		return out
	}
	d.Append(s.ElementsAs(ctx, &out, false)...)
	sort.Strings(out)
	return out
}

func (m *clientModel) api(ctx context.Context, d *diag.Diagnostics) (pocketid.OIDCClient, []string) {
	groups := setStrings(ctx, m.AllowedUserGroups, d)
	c := pocketid.OIDCClient{
		ID: m.ClientID.ValueString(), Name: m.Name.ValueString(),
		CallbackURLs: listStrings(ctx, m.CallbackURLs, d), LogoutCallbackURLs: listStrings(ctx, m.LogoutCallbackURLs, d),
		IsPublic: m.IsPublic.ValueBool(), PkceEnabled: m.PKCEEnabled.ValueBool(),
		RequiresReauthentication: m.RequiresReauthentication.ValueBool(), IsGroupRestricted: len(groups) > 0,
	}
	if !m.LaunchURL.IsNull() && !m.LaunchURL.IsUnknown() {
		u := m.LaunchURL.ValueString()
		c.LaunchURL = &u
	}
	return c, groups
}

func (m *clientModel) from(ctx context.Context, c pocketid.OIDCClient, d *diag.Diagnostics) {
	m.ID = types.StringValue(c.ID)
	m.ClientID = types.StringValue(c.ID)
	m.Name = types.StringValue(c.Name)
	cb, diags := types.ListValueFrom(ctx, types.StringType, nonNil(c.CallbackURLs))
	d.Append(diags...)
	m.CallbackURLs = cb
	lcb, diags := types.ListValueFrom(ctx, types.StringType, nonNil(c.LogoutCallbackURLs))
	d.Append(diags...)
	m.LogoutCallbackURLs = lcb
	m.IsPublic = types.BoolValue(c.IsPublic)
	m.PKCEEnabled = types.BoolValue(c.PkceEnabled)
	m.RequiresReauthentication = types.BoolValue(c.RequiresReauthentication)
	if c.LaunchURL != nil && *c.LaunchURL != "" {
		m.LaunchURL = types.StringValue(*c.LaunchURL)
	} else {
		m.LaunchURL = types.StringNull()
	}
	groups := []string{}
	for _, g := range c.AllowedUserGroups {
		groups = append(groups, g.ID)
	}
	gs, diags := types.SetValueFrom(ctx, types.StringType, groups)
	d.Append(diags...)
	m.AllowedUserGroups = gs
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// revokeAll revokes every secret on the client. Used right after creation:
// Pocket ID may auto-create one, and only pocketid_oidc_client_secret owns secrets.
func (r *clientResource) revokeAll(ctx context.Context, id string, d *diag.Diagnostics) {
	secrets, err := r.client.ListSecrets(ctx, id)
	if err != nil {
		apiError(d, "List Pocket ID client secrets failed", err)
		return
	}
	for _, s := range secrets {
		if err := r.client.DeleteSecret(ctx, id, s.ID); err != nil {
			apiError(d, "Revoke auto-created Pocket ID client secret failed", err)
			return
		}
	}
}

func (r *clientResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan clientModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	in, groups := plan.api(ctx, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	created, err := r.client.CreateClient(ctx, in)
	created.CreatedSecret = nil // never kept, logged or stored
	if err != nil {
		apiError(&resp.Diagnostics, "Create Pocket ID OIDC client failed", err)
		return
	}
	// Track the client before anything else can fail, so it is never orphaned.
	plan.ID = types.StringValue(created.ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	r.revokeAll(ctx, created.ID, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() && len(groups) > 0 {
		if err := r.client.SetAllowedGroups(ctx, created.ID, groups); err != nil {
			apiError(&resp.Diagnostics, "Set Pocket ID allowed user groups failed", err)
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	r.readInto(ctx, created.ID, &plan, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *clientResource) readInto(ctx context.Context, id string, m *clientModel, d *diag.Diagnostics) bool {
	c, err := r.client.GetClient(ctx, id)
	if pocketid.IsNotFound(err) {
		return false
	}
	if err != nil {
		apiError(d, "Read Pocket ID OIDC client failed", err)
		return true
	}
	m.from(ctx, c, d)
	return true
}

func (r *clientResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state clientModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	if !r.readInto(ctx, state.ID.ValueString(), &state, &resp.Diagnostics) {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *clientResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan clientModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	in, groups := plan.api(ctx, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// The update sets is_group_restricted from the configured groups; Pocket ID
	// clears the group list itself when a client is opened to everyone.
	if _, err := r.client.UpdateClient(ctx, in); err != nil {
		apiError(&resp.Diagnostics, "Update Pocket ID OIDC client failed", err)
		return
	}
	if len(groups) > 0 {
		if err := r.client.SetAllowedGroups(ctx, in.ID, groups); err != nil {
			apiError(&resp.Diagnostics, "Set Pocket ID allowed user groups failed", err)
			return
		}
	}
	r.readInto(ctx, in.ID, &plan, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *clientResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state clientModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || !r.ready(&resp.Diagnostics) {
		return
	}
	if err := r.client.DeleteClient(ctx, state.ID.ValueString()); err != nil {
		apiError(&resp.Diagnostics, "Delete Pocket ID OIDC client failed", err)
	}
}

// ImportState adopts an existing client by its client ID. Its secrets are
// left untouched: import never revokes or rotates anything.
func (r *clientResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("client_id"), req.ID)...)
}
