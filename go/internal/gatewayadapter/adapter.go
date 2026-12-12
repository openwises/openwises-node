// Package gatewayadapter implements the gateway seams of the instance web
// slice (go/internal/instanceweb on claude/go-instanceweb-20261108) on top of
// go/internal/gateway and go/internal/usersdata.
//
// The instanceweb seams are declared there as unexported interfaces with
// unexported row types (usrGateway = usrGatewayKeys + usrGatewayPolicy +
// usrGatewayUsage, usrKeyRow, usrKeyUsage) plus the exported AdmGatewayStats.
// This package cannot import that branch, so it provides method sets with the
// identical names, parameters and field layouts:
//
//	UserGateway  satisfies usrGateway    once instanceweb aliases
//	             usrKeyRow   = gatewayadapter.KeyRow
//	             usrKeyUsage = gatewayadapter.KeyUsage
//	             UsageRow    = gatewayadapter.UsageRow
//	AdminStats   satisfies AdmGatewayStats once instanceweb aliases
//	             AdmUsageSummary = gatewayadapter.UsageSummary
//	             AdmDailyRow     = gatewayadapter.DailyRow
//	             AdmKeyWindow    = gatewayadapter.KeyWindow
//	             AdmKeyUsage     = gatewayadapter.KeyWindows
//
// Every error is passed through Options.WrapError, so instanceweb can map
// gateway errors to its own kindErr("GatewayError", msg) /
// ErrGatewayUnavailable semantics (usrIsGatewayErr). Without a WrapError the
// errors are *gateway.Error (GatewayError) and *gateway.ValueError.
package gatewayadapter

import (
	"context"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/usersdata"
)

// KeyRow is instanceweb.usrKeyRow (gateway.KeyRow).
type KeyRow struct{ ID, Name, State string }

// KeyUsage is instanceweb.usrKeyUsage (gateway.KeyUsage scalar summary).
type KeyUsage struct {
	Name, ID, State string
	TokensUsed      int64
	TokensCap       any // int64 or nil
	CostUsed        float64
	CostCap         any // float64 or nil
}

// UsageRow is instanceweb.UsageRow (one gateway.LimitUsage).
type UsageRow struct {
	Window     string
	Period     string
	TokensUsed int64
	TokensCap  any // int64 or nil
	CostUsed   float64
	CostCap    any // float64 or nil
}

// UsageSummary is instanceweb.AdmUsageSummary.
type UsageSummary struct {
	Requests, Tokens    int64
	Cost                float64
	UnknownCostRequests int64
	Available           bool
}

// DailyRow is instanceweb.AdmDailyRow.
type DailyRow struct {
	Day              string
	Requests, Tokens int64
	Cost             float64
}

// KeyWindow is instanceweb.AdmKeyWindow.
type KeyWindow struct {
	PeriodCode, Period, Window string
	TokensUsed                 int64
	TokensCap                  any
	CostUsed                   float64
	CostCap                    any
}

// KeyWindows is instanceweb.AdmKeyUsage.
type KeyWindows struct {
	Name, MeasurementState string
	Windows                []KeyWindow
}

// Options configures both adapters.
type Options struct {
	// WrapError maps a gateway error to the caller's error type (nil keeps it).
	WrapError func(error) error
}

func (o Options) wrap(err error) error {
	if err == nil || o.WrapError == nil {
		return err
	}
	return o.WrapError(err)
}

func capInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func capFloat(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

// UserGateway implements instanceweb's usrGateway seam.
type UserGateway struct {
	C   *gateway.Client
	Opt Options
}

// NewUserGateway returns the usrGateway implementation for c.
func NewUserGateway(c *gateway.Client, opt Options) *UserGateway { return &UserGateway{C: c, Opt: opt} }

// ListKeys is gateway.list_keys.
func (g *UserGateway) ListKeys(context.Context) ([]KeyRow, error) {
	rows, err := g.C.ListKeys()
	if err != nil {
		return nil, g.Opt.wrap(err)
	}
	out := make([]KeyRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, KeyRow{r.ID, r.Name, r.State})
	}
	return out, nil
}

// FindKey is gateway.find_key.
func (g *UserGateway) FindKey(_ context.Context, name string) (*KeyRow, error) {
	r, err := g.C.FindKey(name)
	if err != nil || r == nil {
		return nil, g.Opt.wrap(err)
	}
	return &KeyRow{r.ID, r.Name, r.State}, nil
}

// NewSecret is gateway.new_secret.
func (g *UserGateway) NewSecret(context.Context) (string, error) {
	if g.C.NewSecret != nil {
		return g.C.NewSecret(), nil
	}
	return gateway.NewSecretValue(), nil
}

// AddKey is gateway.add_key (secret "" makes a new value).
func (g *UserGateway) AddKey(_ context.Context, name, secret string) (string, string, error) {
	id, value, err := g.C.AddKey(name, secret)
	return id, value, g.Opt.wrap(err)
}

// RemoveKey is gateway.remove_key (idempotent).
func (g *UserGateway) RemoveKey(_ context.Context, keyID string) error {
	return g.Opt.wrap(g.C.RemoveKey(keyID))
}

// SetLimits is gateway.set_limits for validated Limit.Args() lists. The lists
// are re-validated here; an invalid list never reaches the CLI executor.
func (g *UserGateway) SetLimits(_ context.Context, keyID string, args [][]string) error {
	return g.Opt.wrap(g.C.SetLimitArgs(keyID, args))
}

// SetModels is gateway.set_models.
func (g *UserGateway) SetModels(_ context.Context, keyID string, patterns []string) error {
	return g.Opt.wrap(g.C.SetModels(keyID, patterns))
}

// Usage is gateway.usage(key) (the legacy non-strict read web.py uses).
func (g *UserGateway) Usage(_ context.Context, keyID string) ([]UsageRow, error) {
	us, err := g.C.Usage(keyID, false)
	if err != nil {
		return nil, g.Opt.wrap(err)
	}
	out := make([]UsageRow, 0, len(us))
	for _, u := range us {
		out = append(out, UsageRow{u.Window, u.Period, u.TokensUsed, capInt(u.TokensCap), u.CostUsed, capFloat(u.CostCap)})
	}
	return out, nil
}

// KeyUsageAll is gateway.key_usage_all (scalar summary per key).
func (g *UserGateway) KeyUsageAll(context.Context) ([]KeyUsage, error) {
	ks, err := g.C.KeyUsageAll()
	if err != nil {
		return nil, g.Opt.wrap(err)
	}
	out := make([]KeyUsage, 0, len(ks))
	for _, k := range ks {
		out = append(out, KeyUsage{k.Name, k.ID, k.State, k.TokensUsed, capInt(k.TokensCap), k.CostUsed, capFloat(k.CostCap)})
	}
	return out, nil
}

// AdminStats implements instanceweb's AdmGatewayStats seam.
type AdminStats struct {
	C   *gateway.Client
	Opt Options
}

// NewAdminStats returns the AdmGatewayStats implementation for c.
func NewAdminStats(c *gateway.Client, opt Options) *AdminStats { return &AdminStats{C: c, Opt: opt} }

// Healthy is gateway.healthy.
func (s *AdminStats) Healthy(context.Context) bool { return s.C.Healthy() }

// Providers is gateway.providers.
func (s *AdminStats) Providers(context.Context) (string, error) {
	out, err := s.C.Providers()
	return out, s.Opt.wrap(err)
}

// UsageSummary is gateway.usage_summary(period).
func (s *AdminStats) UsageSummary(_ context.Context, period string) (UsageSummary, error) {
	u, err := s.C.UsageSummaryFor(period)
	if err != nil {
		return UsageSummary{}, s.Opt.wrap(err)
	}
	return UsageSummary{u.Requests, u.Tokens, u.Cost, u.UnknownCostRequests, u.Available}, nil
}

// UsageDaily is gateway.usage_daily(days) with the per-day unknown-cost counts.
func (s *AdminStats) UsageDaily(_ context.Context, days int) ([]DailyRow, map[string]int64, error) {
	d, err := s.C.UsageDaily(days)
	if err != nil {
		return nil, nil, s.Opt.wrap(err)
	}
	rows := make([]DailyRow, 0, len(d.Rows))
	for _, r := range d.Rows {
		rows = append(rows, DailyRow{r.Date, r.Requests, r.Tokens, r.Cost})
	}
	return rows, d.UnknownCostByDay, nil
}

// KeyUsageAll is gateway.key_usage_all with every native window.
func (s *AdminStats) KeyUsageAll(context.Context) ([]KeyWindows, error) {
	ks, err := s.C.KeyUsageAll()
	if err != nil {
		return nil, s.Opt.wrap(err)
	}
	out := make([]KeyWindows, 0, len(ks))
	for _, k := range ks {
		kw := KeyWindows{Name: k.Name, MeasurementState: k.MeasurementState, Windows: []KeyWindow{}}
		for _, w := range k.Windows {
			kw.Windows = append(kw.Windows, KeyWindow{w.PeriodCode, w.Period, w.Window, w.TokensUsed,
				capInt(w.TokensCap), w.CostUsed, capFloat(w.CostCap)})
		}
		out = append(out, kw)
	}
	return out, nil
}

// Writers exposes the users.py quota writers (usersdata.Store) with the
// form-map signatures the instanceweb admin handlers already use. Routing
// set_user_limits / edit_user / change_plan / apply_plan / save_plan /
// delete_plan here replaces any duplicate writer logic in instanceweb.
type Writers struct {
	S   *usersdata.Store
	Opt Options
}

// NewWriters returns writers over store whose native layer is c.
func NewWriters(store *usersdata.Store, c *gateway.Client, opt Options) *Writers {
	if store.Gateway == nil {
		store.Gateway = c
	}
	return &Writers{S: store, Opt: opt}
}

func formAny(form map[string]string) map[string]any {
	out := make(map[string]any, len(form))
	for k, v := range form {
		out[k] = v
	}
	return out
}

// SetUserLimits is users.set_user_limits.
func (w *Writers) SetUserLimits(ctx context.Context, userID int64, form map[string]string, actor string) error {
	return w.wrap(w.S.SetUserLimits(ctx, userID, formAny(form), actor))
}

// EditUser is users.edit_user; it returns gateway_synced.
func (w *Writers) EditUser(ctx context.Context, userID int64, form map[string]string, actor string) (bool, error) {
	r, err := w.S.EditUser(ctx, userID, formAny(form), actor)
	return r.GatewaySynced, w.wrap(err)
}

// ChangePlan is users.change_plan.
func (w *Writers) ChangePlan(ctx context.Context, userID, planID int64, actor string) (bool, error) {
	r, err := w.S.ChangePlan(ctx, userID, planID, actor)
	return r.GatewaySynced, w.wrap(err)
}

// ApplyPlan is users.apply_plan.
func (w *Writers) ApplyPlan(ctx context.Context, userID int64) error {
	return w.wrap(w.S.ApplyPlan(ctx, userID))
}

// SavePlan is users.save_plan (planID 0 creates); it returns the plan id and
// the per-user gateway error texts.
func (w *Writers) SavePlan(ctx context.Context, form map[string]string, actor string, planID int64) (int64, []string, error) {
	id, errs, err := w.S.SavePlan(ctx, formAny(form), actor, planID)
	return id, errs, w.wrap(err)
}

// DeletePlan is users.delete_plan.
func (w *Writers) DeletePlan(ctx context.Context, planID int64, actor string) error {
	return w.wrap(w.S.DeletePlan(ctx, planID, actor))
}

// wrap leaves *usersdata.UserError untouched (it already carries the
// template and params instanceweb translates) and maps gateway errors.
func (w *Writers) wrap(err error) error {
	if err == nil || usersdata.IsUserError(err) {
		return err
	}
	return w.Opt.wrap(err)
}
