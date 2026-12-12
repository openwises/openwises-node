package forumidentity

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"openwises/platform/internal/storage/pgcompat"
)

const (
	pgCustomerAcceptanceSchema = "ow_forum_customer_acceptance"
	pgAdminAcceptanceSchema    = "ow_forum_admin_acceptance"
)

// This test is opt-in and refuses every database outside the disposable
// acceptance namespace before pgcompat can bootstrap or write any schema.
// The caller supplies the DSN through the child environment, never argv.
func TestPostgresProfilesAcceptance(t *testing.T) {
	dsn := os.Getenv("FORUM_IDENTITY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set FORUM_IDENTITY_TEST_POSTGRES_DSN to a disposable forum_acceptance_ database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	guard, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("acceptance PostgreSQL connection unavailable")
	}
	defer guard.Close(context.Background())
	var database string
	if err := guard.QueryRow(ctx, "SELECT current_database()").Scan(&database); err != nil || !strings.HasPrefix(database, "forum_acceptance_") {
		t.Fatal("refusing database outside disposable forum_acceptance_ namespace")
	}

	open := func(profile Profile, schema string) *fixture {
		t.Helper()
		// Both fixed schema names are private to this guarded test database.
		if schema != pgCustomerAcceptanceSchema && schema != pgAdminAcceptanceSchema {
			t.Fatal("refusing non-acceptance schema")
		}
		db, err := pgcompat.Open(ctx, dsn, schema)
		if err != nil {
			t.Fatal("acceptance PostgreSQL compatibility adapter unavailable")
		}
		t.Cleanup(func() { _ = db.Close() })
		db.SetMaxOpenConns(4)
		f := newFixture(t)
		if profile == AdminProfile {
			f.s.Profile = AdminProfile
			f.parent.Customer, f.parent.Administrator = false, true
		}
		f.db = db
		// fixture.run uses the same pinned-connection BEGIN/BEGIN IMMEDIATE,
		// COMMIT/ROLLBACK protocol as Accounts.withPlane. pgcompat supplies
		// production SQL translation and PostgreSQL writer serialization.
		if err := f.run(true, EnsureSchema); err != nil {
			t.Fatal("acceptance profile schema creation failed")
		}
		var actualDatabase, actualSchema string
		if err := db.QueryRowContext(ctx, "SELECT current_database(),current_schema()").Scan(&actualDatabase, &actualSchema); err != nil {
			t.Fatal("acceptance adapter PostgreSQL namespace query failed")
		}
		if actualDatabase != database || actualSchema != schema {
			t.Fatal("acceptance adapter is not connected to its guarded PostgreSQL schema")
		}
		var tables int
		if err := guard.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema=$1 AND table_name IN ('forum_identity_requests','forum_identity_grants','forum_identity_codes','forum_identity_tokens')`, schema).Scan(&tables); err != nil || tables != 4 {
			t.Fatal("actual PostgreSQL profile tables were not created")
		}
		return f
	}
	customer := open(CustomerProfile, pgCustomerAcceptanceSchema)
	admin := open(AdminProfile, pgAdminAcceptanceSchema)
	// Equal synthetic uid, session, stamp, and client secrets deliberately
	// exercise boundaries that must come from the fixed profiles themselves.
	admin.s.Secret = customer.s.Secret
	if customer.parent.ID != admin.parent.ID {
		t.Fatal("acceptance fixture must use the same opaque ID across profiles")
	}

	t.Run("fixed-profile-identity-and-exchange", func(t *testing.T) {
		cCode, aCode := customer.code(), admin.code()
		if token, refusal := customer.s.Token(customer.tokenForm(aCode)); token != nil || refusal != ErrInvalidGrant {
			t.Fatal("customer exchanged administrator code on PostgreSQL")
		}
		if token, refusal := admin.s.Token(admin.tokenForm(cCode)); token != nil || refusal != ErrInvalidGrant {
			t.Fatal("administrator exchanged customer code on PostgreSQL")
		}
		wrongCallback := admin.tokenForm(aCode)
		wrongCallback.Set("redirect_uri", RedirectURI)
		if token, refusal := admin.s.Token(wrongCallback); token != nil || refusal != ErrInvalidGrant {
			t.Fatal("administrator exchanged code through customer callback")
		}
		cToken, ce := customer.s.Token(customer.tokenForm(cCode))
		aToken, ae := admin.s.Token(admin.tokenForm(aCode))
		if ce != nil || ae != nil || cToken == nil || aToken == nil {
			t.Fatal("valid profile code exchange failed after cross-profile refusal")
		}
		c, ce := customer.s.Identity(ClientID, customer.s.Secret, cToken.AccessToken)
		a, ae := admin.s.Identity(AdminClientID, admin.s.Secret, aToken.AccessToken)
		if ce != nil || ae != nil || c == nil || a == nil || c.Subject != a.Subject || c.Issuer != Issuer || a.Issuer != AdminIssuer || c.ForumAdmin || !a.ForumAdmin || c.SID == a.SID || c.AuthVersion == a.AuthVersion {
			t.Fatal("PostgreSQL identities crossed issuer, role, or opaque reference boundaries")
		}
		for _, check := range []struct {
			service       *Service
			client, token string
		}{
			{customer.s, AdminClientID, cToken.AccessToken}, {admin.s, ClientID, aToken.AccessToken},
		} {
			if p, refusal := check.service.Identity(check.client, check.service.Secret, check.token); p != nil || refusal != ErrInvalidClient {
				t.Fatal("shared secret bypassed fixed client identity authentication")
			}
			if refusal := check.service.Revoke(check.client, check.service.Secret, check.token); refusal != ErrInvalidClient {
				t.Fatal("shared secret bypassed fixed client revocation authentication")
			}
		}
		if p, refusal := customer.s.Identity(ClientID, customer.s.Secret, aToken.AccessToken); p != nil || refusal != ErrInvalidToken {
			t.Fatal("customer accepted token from administrator store")
		}
		if p, refusal := admin.s.Identity(AdminClientID, admin.s.Secret, cToken.AccessToken); p != nil || refusal != ErrInvalidToken {
			t.Fatal("administrator accepted token from customer store")
		}
		if refusal := admin.s.Revoke(AdminClientID, admin.s.Secret, cToken.AccessToken); refusal != nil {
			t.Fatal("foreign-token revocation was not idempotent")
		}
		if _, refusal := customer.s.Identity(ClientID, customer.s.Secret, cToken.AccessToken); refusal != nil {
			t.Fatal("foreign profile revoked customer grant")
		}
		var storedDigest string
		if err := customer.db.QueryRow(`SELECT digest FROM forum_identity_tokens WHERE digest=? AND client_id=?`, Digest(cToken.AccessToken), ClientID).Scan(&storedDigest); err != nil || storedDigest != Digest(cToken.AccessToken) {
			t.Fatal("PostgreSQL token was not stored as a client-bound digest")
		}
		if err := customer.s.RevokeParent(Digest("main-browser-session-one")); err != nil {
			t.Fatal("durable PostgreSQL parent revocation failed")
		}
		if p, refusal := customer.s.Identity(ClientID, customer.s.Secret, cToken.AccessToken); p != nil || refusal != ErrInvalidToken {
			t.Fatal("revoked PostgreSQL grant resurrected while synthetic parent stayed live")
		}
		if _, refusal := admin.s.Identity(AdminClientID, admin.s.Secret, aToken.AccessToken); refusal != nil {
			t.Fatal("customer parent revocation affected identical administrator ID/session")
		}
		admin.parent.Customer, admin.parent.Administrator = true, false
		if p, refusal := admin.s.Identity(AdminClientID, admin.s.Secret, aToken.AccessToken); p != nil || refusal != ErrInvalidToken {
			t.Fatal("PostgreSQL grant retained removed administrator authority")
		}
		admin.parent.Customer, admin.parent.Administrator = false, true
		if p, refusal := admin.s.Identity(AdminClientID, admin.s.Secret, aToken.AccessToken); p != nil || refusal != ErrInvalidToken {
			t.Fatal("removed administrator grant resurrected after role restoration")
		}
	})

	for _, f := range []*fixture{customer, admin} {
		name := "customer"
		if f.s.Profile == AdminProfile {
			name = "administrator"
		}
		t.Run(name+"-pkce-single-use", func(t *testing.T) {
			code := f.code()
			bad := f.tokenForm(code)
			bad.Set("code_verifier", strings.Repeat("x", 43))
			if token, refusal := f.s.Token(bad); token != nil || refusal != ErrInvalidGrant {
				t.Fatal("PostgreSQL accepted mismatched PKCE proof")
			}
			if token, refusal := f.s.Token(f.tokenForm(code)); token != nil || refusal != ErrInvalidGrant {
				t.Fatal("PostgreSQL reused rejected PKCE code")
			}
			code = f.code()
			type outcome struct {
				token   *TokenResponse
				refusal *Error
			}
			start, results := make(chan struct{}), make(chan outcome, 2)
			for i := 0; i < 2; i++ {
				go func() { <-start; token, refusal := f.s.Token(f.tokenForm(code)); results <- outcome{token, refusal} }()
			}
			close(start)
			winners, refusals := 0, 0
			var token string
			for i := 0; i < 2; i++ {
				result := <-results
				if result.refusal == nil && result.token != nil {
					winners++
					token = result.token.AccessToken
				} else if result.refusal == ErrInvalidGrant && result.token == nil {
					refusals++
				} else {
					t.Fatal("unexpected PostgreSQL concurrent exchange outcome")
				}
			}
			if winners != 1 || refusals != 1 {
				t.Fatal("PostgreSQL authorization code had multiple consumers")
			}
			if p, refusal := f.s.Identity(f.s.profile().clientID, f.s.Secret, token); p != nil || refusal != ErrInvalidToken {
				t.Fatal("PostgreSQL code replay did not revoke the winning grant")
			}
		})
	}
	// No cleanup reaches outside these fixed schemas. The coordinator owns
	// final disposal of the dedicated database and limited acceptance role.
}
