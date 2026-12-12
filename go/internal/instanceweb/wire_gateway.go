package instanceweb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"openwises/platform/internal/gateway"
	"openwises/platform/internal/gatewayadapter"
	"openwises/platform/internal/legacybrand"
	"openwises/platform/internal/usersdata"
)

// Release wiring of the gateway slice (go/internal/gateway,
// gatewayadapter, usersdata) into the instance web seams. Converters are
// used instead of type aliases so instanceweb row types keep fields the
// adapter does not carry (UsageRow.Spent, read by the Codex status).

// wireErr maps gateway errors to instanceweb error kinds:
// gateway.Error -> GatewayError (shown as "操作失败：{e}" etc.),
// usersdata.UserError -> UserError with its template and params.
func wireErr(err error) error {
	if err == nil {
		return nil
	}
	var ue *usersdata.UserError
	if errors.As(err, &ue) {
		p := map[string]string{}
		for k, v := range ue.Params {
			p[k] = fmt.Sprint(v)
		}
		if len(p) == 0 {
			p = nil
		}
		return &I18nError{Kind: "UserError", Template: ue.Template, Params: p}
	}
	if gateway.IsGatewayError(err) {
		return kindErr("GatewayError", err.Error())
	}
	return err
}

var wireOpts = gatewayadapter.Options{WrapError: wireErr}

// wireUserGateway implements usrGateway (and the slice-1 Gateway) over
// gatewayadapter.UserGateway.
type wireUserGateway struct {
	g *gatewayadapter.UserGateway
	c *gateway.Client
}

func (w wireUserGateway) ListKeys(ctx context.Context) ([]usrKeyRow, error) {
	rows, err := w.g.ListKeys(ctx)
	out := make([]usrKeyRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, usrKeyRow{ID: r.ID, Name: r.Name, State: r.State})
	}
	return out, err
}

func (w wireUserGateway) FindKey(ctx context.Context, name string) (*usrKeyRow, error) {
	r, err := w.g.FindKey(ctx, name)
	if r == nil || err != nil {
		return nil, err
	}
	return &usrKeyRow{ID: r.ID, Name: r.Name, State: r.State}, nil
}

func (w wireUserGateway) NewSecret(ctx context.Context) (string, error) { return w.g.NewSecret(ctx) }
func (w wireUserGateway) AddKey(ctx context.Context, name, secret string) (string, string, error) {
	return w.g.AddKey(ctx, name, secret)
}
func (w wireUserGateway) RemoveKey(ctx context.Context, id string) error {
	return w.g.RemoveKey(ctx, id)
}
func (w wireUserGateway) SetLimits(ctx context.Context, id string, args [][]string) error {
	return w.g.SetLimits(ctx, id, args)
}
func (w wireUserGateway) SetModels(ctx context.Context, id string, p []string) error {
	return w.g.SetModels(ctx, id, p)
}

// Usage is gateway.usage(key) (non-strict), keeping LimitUsage.spent.
func (w wireUserGateway) Usage(_ context.Context, keyID string) ([]UsageRow, error) {
	us, err := w.c.Usage(keyID, false)
	if err != nil {
		return nil, wireErr(err)
	}
	out := make([]UsageRow, 0, len(us))
	for _, u := range us {
		row := UsageRow{Window: u.Window, Period: u.Period, TokensUsed: u.TokensUsed, CostUsed: u.CostUsed, Spent: u.Spent}
		if u.TokensCap != nil {
			row.TokensCap = *u.TokensCap
		}
		if u.CostCap != nil {
			row.CostCap = *u.CostCap
		}
		out = append(out, row)
	}
	return out, nil
}

func (w wireUserGateway) KeyUsageAll(ctx context.Context) ([]usrKeyUsage, error) {
	ks, err := w.g.KeyUsageAll(ctx)
	out := make([]usrKeyUsage, 0, len(ks))
	for _, k := range ks {
		out = append(out, usrKeyUsage{Name: k.Name, ID: k.ID, State: k.State, TokensUsed: k.TokensUsed,
			TokensCap: k.TokensCap, CostUsed: k.CostUsed, CostCap: k.CostCap})
	}
	return out, err
}

// wireAdminStats implements AdmGatewayStats over gatewayadapter.AdminStats.
type wireAdminStats struct{ s *gatewayadapter.AdminStats }

func (w wireAdminStats) Healthy(ctx context.Context) bool { return w.s.Healthy(ctx) }
func (w wireAdminStats) Providers(ctx context.Context) (string, error) {
	return w.s.Providers(ctx)
}
func (w wireAdminStats) UsageSummary(ctx context.Context, period string) (AdmUsageSummary, error) {
	u, err := w.s.UsageSummary(ctx, period)
	return AdmUsageSummary{Requests: u.Requests, Tokens: u.Tokens, Cost: u.Cost,
		UnknownCostRequests: u.UnknownCostRequests, Available: u.Available}, err
}
func (w wireAdminStats) UsageDaily(ctx context.Context, days int) ([]AdmDailyRow, map[string]int64, error) {
	rows, unknown, err := w.s.UsageDaily(ctx, days)
	out := make([]AdmDailyRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, AdmDailyRow{Day: r.Day, Requests: r.Requests, Tokens: r.Tokens, Cost: r.Cost})
	}
	return out, unknown, err
}
func (w wireAdminStats) KeyUsageAll(ctx context.Context) ([]AdmKeyUsage, error) {
	ks, err := w.s.KeyUsageAll(ctx)
	out := make([]AdmKeyUsage, 0, len(ks))
	for _, k := range ks {
		ku := AdmKeyUsage{Name: k.Name, MeasurementState: k.MeasurementState, Windows: []AdmKeyWindow{}}
		for _, x := range k.Windows {
			ku.Windows = append(ku.Windows, AdmKeyWindow{PeriodCode: x.PeriodCode, Period: x.Period, Window: x.Window,
				TokensUsed: x.TokensUsed, TokensCap: x.TokensCap, CostUsed: x.CostUsed, CostCap: x.CostCap})
		}
		out = append(out, ku)
	}
	return out, err
}

// wireDeskUsage implements DeskGatewayUsage: gateway.usage(key, strict=True).
type wireDeskUsage struct{ c *gateway.Client }

func (w wireDeskUsage) UsageStrict(_ context.Context, keyID string) ([]DeskLimit, error) {
	us, err := w.c.Usage(keyID, true)
	if err != nil {
		return nil, wireErr(err)
	}
	out := make([]DeskLimit, 0, len(us))
	for _, u := range us {
		out = append(out, DeskLimit{Period: u.Period, Window: u.Window, TokensUsed: u.TokensUsed,
			TokensCap: u.TokensCap, CostUsed: u.CostUsed, CostCap: u.CostCap, Spent: u.Spent})
	}
	return out, nil
}

// ---------- quota writers (users.py managed writers via usersdata) ----------

var (
	wireMu      sync.Mutex
	wireWriters = map[*App]*usersdata.Store{}
)

// WireWriters routes users.set_user_limits / edit_user (and change_plan,
// which is edit_user over the current row) / apply_plan / save_plan /
// delete_plan through the gateway slice's usersdata.Store. nil restores
// the instanceweb implementation.
func WireWriters(a *App, s *usersdata.Store) {
	wireMu.Lock()
	defer wireMu.Unlock()
	if s == nil {
		delete(wireWriters, a)
		return
	}
	wireWriters[a] = s
}

func wireWritersOf(a *App) *usersdata.Store {
	wireMu.Lock()
	defer wireMu.Unlock()
	return wireWriters[a]
}

// The six managed quota writers always run through usersdata.Store, the
// port of the live pilot node users.py (769d4dd8: legacy-gateway writer with an
// operation id in the audit detail, localized plan columns). Its native
// layer is the usr gateway seam, i.e. the real gateway.Client once
// WireGateway has run, and the operation id comes from the same
// secrets.token_hex source as invite tokens.
func init() {
	appInits = append(appInits, func(a *App) {
		WireWriters(a, &usersdata.Store{DB: a.Store.DB, Gateway: wireSeamNative{a},
			Now: func() int64 { return a.Now().Unix() }, Token: func() string { return a.usrTokenHex(16) }})
	})
}

// wireSeamNative adapts the usr gateway seam to usersdata.Gateway.
type wireSeamNative struct{ a *App }

func (w wireSeamNative) SetLimits(keyID string, limits []gateway.Limit) error {
	args := make([][]string, 0, len(limits))
	for _, l := range limits {
		x, err := l.Args()
		if err != nil {
			return err
		}
		args = append(args, x)
	}
	return wireNative(w.a.usrGW().SetLimits(context.Background(), keyID, args))
}

func (w wireSeamNative) SetModels(keyID string, patterns []string) error {
	return wireNative(w.a.usrGW().SetModels(context.Background(), keyID, patterns))
}

// wireNative turns a seam GatewayError back into *gateway.Error, the type
// usersdata recognizes (and which gateway.Client returns natively).
func wireNative(err error) error {
	var ie *I18nError
	if errors.As(err, &ie) && ie.Kind == "GatewayError" {
		return &gateway.Error{Msg: ie.Error()}
	}
	return err
}

// wireForm mirrors dict(form) of a Starlette FormData (last value wins).
func wireForm(f usrForm) map[string]any {
	out := make(map[string]any, len(f))
	for k, v := range f {
		if len(v) > 0 {
			out[k] = v[len(v)-1]
		}
	}
	return out
}

// GatewayWiring describes the production gateway wiring.
type GatewayWiring struct {
	Client *gateway.Client
	// ModproxyAddr is the moderation listener (host:port) the desktop
	// resources call; empty keeps the desktop default (127.0.0.1:<port>).
	ModproxyAddr string
}

// WireGateway installs every gateway seam on a: user/admin gateway
// operations, admin statistics, portal usage, desktop strict usage, the
// managed quota writers and (optionally) the moderation listener address.
func WireGateway(a *App, w GatewayWiring) {
	c := w.Client
	ug := wireUserGateway{g: gatewayadapter.NewUserGateway(c, wireOpts), c: c}
	UsrSetGateway(a, ug)
	a.Gateway = ug
	AdmSetGatewayStats(a, wireAdminStats{gatewayadapter.NewAdminStats(c, wireOpts)})
	SetDeskGatewayUsage(a, wireDeskUsage{c})
	GwaWire(a, c)       // /admin/upstream-auth*, /admin/upstreams*, /admin/channels*
	MdpSetGateway(a, c) // /admin/requests
	if w.ModproxyAddr != "" {
		SetDeskModproxy(a, wireLoopbackTransport(w.ModproxyAddr))
	}
}

// wireLoopbackTransport dials addr for every request (no proxy, 5 s
// connect timeout), matching the desktop default but at a configured
// address (live pilot node binds the Go modproxy on 172.17.0.1:3426).
func wireLoopbackTransport(addr string) http.RoundTripper {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", addr)
	}}
}

// ModproxyAddrFromEnv mirrors the modproxy listen address the shared
// .env configures (MODPROXY_HOST, MODPROXY_PORT default 3426).
func ModproxyAddrFromEnv(getenv func(string) string) string {
	host := getenv("MODPROXY_HOST")
	if host == "" {
		return ""
	}
	port := 3426
	if p, err := strconv.Atoi(getenv("MODPROXY_PORT")); err == nil && p > 0 {
		port = p
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// legacyGatewayCmd is config.py's PLATFORM_GATEWAY_CMD default: the gateway
// container and CLI names on existing hosts (shared, unchanged at cutover).
const legacyGatewayCmd = legacybrand.GatewayContainerCmd

// GatewayClientFromEnv mirrors settings().gateway_cmd (shlex.split of
// PLATFORM_GATEWAY_CMD) and gateway_timeout (PLATFORM_GATEWAY_TIMEOUT, s).
func GatewayClientFromEnv(getenv func(string) string) (*gateway.Client, error) {
	raw := strings.TrimSpace(getenv("PLATFORM_GATEWAY_CMD"))
	if raw == "" {
		raw = legacyGatewayCmd
	}
	timeout := 20.0
	if t := strings.TrimSpace(getenv("PLATFORM_GATEWAY_TIMEOUT")); t != "" {
		f, err := strconv.ParseFloat(t, 64)
		if err != nil {
			return nil, fmt.Errorf("PLATFORM_GATEWAY_TIMEOUT: %w", err)
		}
		timeout = f
	}
	cmd := usrShlex(raw)
	if len(cmd) == 0 {
		return nil, errors.New("PLATFORM_GATEWAY_CMD is empty")
	}
	return gateway.NewClient(cmd, time.Duration(timeout*float64(time.Second))), nil
}
