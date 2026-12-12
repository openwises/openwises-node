package liveentry

// admin_live_preview_test.go — admin pages over the real customer
// assembly (hub, node admin, node tasks, relays, directory, software
// payments) for the visual audit (batch 6 B: the portal-only preview has
// no business channel for them). OW_ADMIN_LIVE_SERVE=127.0.0.1:PORT,
// OW_ADMIN_LIVE_SERVE_SECONDS=N; skipped otherwise. SQLite in a temp dir,
// synthetic rows only (example.invalid, documentation addresses), a fake
// Cloudflare transport; nothing leaves the process.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"openwises/platform/internal/adminpages"
	"openwises/platform/internal/configchannel"
	"openwises/platform/internal/identityedge"
	"openwises/platform/internal/imcenter"
	"openwises/platform/internal/portal"
)

type livePreviewTransport struct {
	customer *portal.Accounts
	asm      *Assembly
}

func (t livePreviewTransport) Request(ctx context.Context, operation string, payload map[string]any, actor string) (map[string]any, error) {
	return configchannel.Dispatch(ctx, t.customer, t.asm.Business, t.asm.businessAccounts,
		map[string]any{"operation": operation, "payload": payload, "actor": actor})
}

type livePreviewRecorder struct {
	header http.Header
	code   int
	body   strings.Builder
}

func (r *livePreviewRecorder) Header() http.Header         { return r.header }
func (r *livePreviewRecorder) WriteHeader(c int)           { r.code = c }
func (r *livePreviewRecorder) Write(b []byte) (int, error) { return r.body.Write(b) }

func TestAdminLivePreviewServe(t *testing.T) {
	addr := os.Getenv("OW_ADMIN_LIVE_SERVE")
	if addr == "" {
		t.Skip("set OW_ADMIN_LIVE_SERVE to serve the admin live preview")
	}
	h := livePreviewHandler(t)
	srv := &http.Server{Addr: addr, Handler: h}
	go func() { _ = srv.ListenAndServe() }()
	secs, _ := strconv.Atoi(os.Getenv("OW_ADMIN_LIVE_SERVE_SECONDS"))
	if secs <= 0 {
		secs = 600
	}
	t.Logf("admin live preview on http://%s/admin for %d s", addr, secs)
	time.Sleep(time.Duration(secs) * time.Second)
	_ = srv.Close()
}

// livePreviewHandler is the live admin preview (also used by the
// every-route test): the real customer assembly with synthetic rows.
func livePreviewHandler(t *testing.T) http.Handler {
	t.Helper()
	probe, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "visual_probe.js"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(plane portal.Plane, origin string) *portal.Accounts {
		root := filepath.Join(t.TempDir(), "state")
		if err := os.MkdirAll(root, 0o700); err != nil {
			t.Fatal(err)
		}
		a, err := portal.Open(root, plane, origin)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		return a
	}
	customer := open(portal.PlaneCustomer, portal.CustomerOrigin)
	admin := open(portal.PlaneAdmin, portal.AdminOrigin)
	now := int64(2_000_000_000)
	customer.Clock = func() int64 { return now }
	admin.Clock = customer.Clock
	if err := admin.InsertAccount("preview-admin", "preview-admin@example.invalid", "", "admin", true); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		uid := "preview-sharer-" + strconv.Itoa(i)
		if err := customer.InsertAccount(uid, uid+"@example.invalid", "synthetic-preview-credential", "buyer", true); err != nil {
			t.Fatal(err)
		}
	}
	if err := customer.InsertAccount("managed-member-01", "managed-member-01@example.invalid", "synthetic-preview-credential", "buyer", true); err != nil {
		t.Fatal(err)
	}
	_, _ = customer.DB().Exec(`INSERT INTO account_roles(uid,use_ai,share_ai,active,chosen_at,updated) VALUES('managed-member-01',1,0,'user',?,?)`, now, now)
	asm, err := BuildCustomerAssembly(customer, writeCFRuntime(t), true, Options{HubEnabled: true, VerifyTokenScope: true, CFTransport: &cfModeTransport{mode: "ok"}})
	if err != nil {
		t.Fatal(err)
	}
	if asm.Hub != nil && asm.Hub.Registry != nil {
		t.Cleanup(func() { asm.Hub.Registry.Close() })
	}
	db := customer.DB()
	_, _ = db.Exec(`INSERT INTO partner_sites(id,owner,domain,country,city,city_en,plan,featured,enabled,deployed,updated) VALUES('site-p1','preview-sharer-0','hanoi.example.com','VN','河内','Hanoi','',0,1,1,?)`, now-3600)
	_, _ = db.Exec(`INSERT INTO partner_sites(id,owner,domain,country,city,city_en,plan,featured,enabled,deployed,updated) VALUES('site-p2','preview-sharer-1','tokyo.example.com','JP','东京','Tokyo','',1,1,1,?)`, now-7200)
	// Relay detail (batch 6 E): one synthetic relay on a documentation host.
	_, _ = db.Exec(`INSERT INTO relays(id,url,region,state,test_only,created,updated) VALUES('r-de-1','wss://relay-de-1.example.invalid/ws','eu','active',1,?,?)`, now-86400, now-3600)
	_, _ = db.Exec(`INSERT INTO relay_meta(id,name,ip) VALUES('r-de-1','Frankfurt 1','192.0.2.10')`)
	// Detail pages (batch 6 E): one synthetic node, feedback ticket, seat
	// order and software payment order, so the real detail pages render.
	if _, err := db.Exec(`INSERT INTO instance_registrations(issuer,site_id,instance_id,device_id,owner_id,order_id,license_id,binding_revision,sequence,last_issued_at,last_receipt_id) VALUES('iss','site-p1','preview-node-1','preview-dev-1','preview-sharer-0','preview-order-1','preview-lic-1',1,1,?,NULL)`, now-300); err != nil {
		t.Logf("preview seed instance_registrations: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO license_authority_bindings(instance_id,owner_id,order_id,license_id,revision,entitlement_end,status) VALUES('preview-node-1','preview-sharer-0','preview-order-1','preview-lic-1',1,?,'active')`, now+30*86400); err != nil {
		t.Logf("preview seed license_authority_bindings: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO node_plans(ref,instance_id,plan_id,name,ai_category,seats,price_minor,currency,period,enabled,position,limits,max_seats_total,created,updated) VALUES('np_preview1','preview-node-1',1,'Claude Max seat','Claude',1,2000,'USD','month',1,0,'{}',4,?,?)`, now-3600, now-3600); err != nil {
		t.Logf("preview seed node_plans: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO feedback_tickets(id,owner_id,category,title,body,state,revision,created_at,updated_at) VALUES('0123456789abcdef0123456789abcdef','preview-sharer-1','bug','Seat list does not refresh','After buying a seat the list shows the old count until reload.','new',1,?,?)`, now-7200, now-3600); err != nil {
		t.Logf("preview seed feedback_tickets: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO platform_orders(order_id,buyer_ref,sharer_uid,instance_id,plan,gross_minor,currency,paid_at,tier,fee_bps,fee_minor,net_minor,due_at,payout_status,created,updated) VALUES('ord-preview-1','b-preview','preview-sharer-0','preview-node-1','Claude Max seat',4500,'USD',?,'a',0,0,4500,?,'pending',1,1)`, now-2*86400, now+8*86400); err != nil {
		t.Logf("preview seed platform_orders: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO platform_order_fees(order_id,status,settle_currency,settle_minor,stripe_fee_minor,exchange_rate,created,updated) VALUES('ord-preview-1','recorded','USD',4500,160,'1',?,?)`, now-86400, now-86400); err != nil {
		t.Logf("preview seed platform_order_fees: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO central_payment_orders(id,owner_id,offer_id,product_ref,plan_name,amount,currency,kind,interval,days,max_instances,provider,state,created,updated,provider_account,environment,offer_revision,context_hash) VALUES('spo-preview-1','preview-sharer-0','offer-1','node-license','Annual',4900,'usd','subscription','year',365,3,'stripe','verified',?,?,'acct_preview','test','rev-1','hash-1')`, now-86400, now-86400); err != nil {
		t.Logf("preview seed central_payment_orders: %v", err)
	}
	// Promotions refuse a bounded pool (adminpages.DirectoryPromotionManagement);
	// the preview database is private to this test.
	db.SetMaxOpenConns(0)
	asm.businessAccounts.DB().SetMaxOpenConns(0)
	if _, err := asm.Support.Send("managed-member-01", "member", "Hello support, checking seat status.", nil, false); err != nil {
		t.Fatal(err)
	}
	custPortal := &portal.Portal{Accounts: customer, NodeConfig: asm.Hub.NodeConfig}
	customer.ViewAsRender = custPortal.ViewAsPage
	transport := livePreviewTransport{customer: customer, asm: asm}
	managed, err := adminpages.NewManagedBusiness(managedAccess{a: admin}, transport)
	if err != nil {
		t.Fatal(err)
	}
	managed.SupportPort = imcenter.TransportSupport{Transport: transport}
	p := &portal.Portal{Accounts: admin, ManagedBusiness: managed}
	boundary := identityedge.AdminBoundaryWithForumSSO(func(w http.ResponseWriter, r *http.Request) error {
		p.ServeHTTP(w, r)
		return nil
	}, false)
	_, tok, err := admin.NewSession("preview-admin")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: admin.CookieName, Value: tok}
	origin, _ := url.Parse(portal.AdminOrigin)
	head := `<script>try{var q=new URLSearchParams(location.search);localStorage.setItem('ow-color-mode',q.get('ow_dark')==='1'?'dark':'light')}catch(e){}</script>`
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__frame" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><body style="margin:0"><iframe style="border:0;display:block;width:` + url.QueryEscape(r.URL.Query().Get("w")) + `px;height:` + url.QueryEscape(r.URL.Query().Get("h")) +
				`px" src="` + strings.ReplaceAll(r.URL.Query().Get("u"), `"`, "") + `"></iframe><script>addEventListener('message',function(e){document.body.setAttribute('data-ow-overflow',e.data.o);document.body.setAttribute('data-ow-wide',e.data.b);document.body.setAttribute('data-ow-facts',e.data.f||'')})</script></body>`))
			return
		}
		req := r.Clone(r.Context())
		req.URL.Scheme, req.URL.Host, req.Host = origin.Scheme, origin.Host, origin.Host
		req.RequestURI = ""
		if q := req.URL.Query(); q.Has("ow_dark") || q.Has("ow_anon") {
			q.Del("ow_dark")
			q.Del("ow_anon")
			req.URL.RawQuery = q.Encode()
		}
		req.AddCookie(cookie)
		rec := &livePreviewRecorder{header: http.Header{}, code: 200}
		boundary.ServeHTTP(rec, req)
		for k, v := range rec.header {
			if k != "Content-Length" && k != "Content-Security-Policy" && k != "X-Frame-Options" {
				w.Header()[k] = v
			}
		}
		body := rec.body.String()
		if strings.Contains(rec.header.Get("Content-Type"), "text/html") {
			if i := strings.Index(body, "<head>"); i >= 0 {
				body = body[:i+6] + head + body[i+6:]
			}
			if i := strings.LastIndex(body, "</body>"); i >= 0 {
				body = body[:i] + "<script>" + string(probe) + "</script>" + body[i:]
			}
		}
		w.WriteHeader(rec.code)
		_, _ = w.Write([]byte(body))
	})
	return h
}

// livePreviewRoutes are the admin inventory pages served by the live
// preview (scripts: visual-audit inventory fixture TestAdminLivePreviewServe).
var livePreviewRoutes = []string{"/admin/nodes", "/admin/nodes/detail?instance_id=preview-node-1&tab=overview", "/admin/seats?view=orders", "/admin/seat-issues",
	"/admin/manual-seats?status=&q=", "/admin/node-alerts", "/admin/node-tasks", "/admin/relays?find=%233", "/admin/relays/detail?id=r-de-1&range=24h",
	"/admin/payouts?status=due", "/admin/payouts/queue", "/admin/payouts/seats?filter=all", "/admin/payouts/refund?order=ord-preview-1", "/admin/finance",
	"/admin/software-payments?view=orders&state=all", "/admin/software-payments/order?id=spo-preview-1", "/admin/affiliates?kind=commissions&status=all",
	"/admin/affiliates/manage", "/admin/free-review", "/admin/api-access?q=email", "/admin/directory", "/admin/feedback?offset=0",
	"/admin/directory/promotions", "/admin/nodes/plans?instance_id=preview-node-1", "/admin/messages", "/admin/messages/thread?account=managed-member-01", "/admin/users/view-as?uid=managed-member-01&page=account", "/admin/feedback/ticket?id=0123456789abcdef0123456789abcdef", "/admin/settings/payram", "/admin/settings/service-fee"}

// Batch 6 E: every live-preview admin route answers without an error in
// all 8 languages (no 4xx/5xx, no error page).
func TestAdminLiveRoutesEveryLanguage(t *testing.T) {
	h := livePreviewHandler(t)
	for _, path := range livePreviewRoutes {
		for _, lang := range []string{"zh", "en", "vi", "fr", "de", "es", "id", "th"} {
			sep := "?"
			if strings.Contains(path, "?") {
				sep = "&"
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path+sep+"lang="+lang, nil))
			if w.Code >= 400 || w.Header().Get("X-OW-Error-Page") == "1" {
				t.Errorf("%s (%s): status %d, error page %q", path, lang, w.Code, w.Header().Get("X-OW-Error-Page"))
			}
		}
	}
}
