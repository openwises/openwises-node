package configchannel

import (
	"context"
	"errors"
	"testing"
)

var errNoSender = errors.New("no sender")

type mailAccounts struct {
	sent    [][3]string
	refuse  error
	missing bool
}

func (m *mailAccounts) PlaneName() string                                      { return "customer" }
func (m *mailAccounts) PublicSettings() (map[string]any, error)                { return map[string]any{}, nil }
func (m *mailAccounts) SaveSettingsAs(actor string, form map[string]any) error { return nil }
func (m *mailAccounts) MailerMissing(err error) bool                           { return errors.Is(err, errNoSender) }
func (m *mailAccounts) SendAdminPlaneMail(kind, to, value string) error {
	if m.missing {
		return errNoSender
	}
	if m.refuse != nil {
		return m.refuse
	}
	m.sent = append(m.sent, [3]string{kind, to, value})
	return nil
}

// -15r: mail.admin_send relays an administrator mail with the customer sender.
func TestAdminMailOperation(t *testing.T) {
	m := &mailAccounts{}
	req := func(payload map[string]any) (map[string]any, error) {
		return Dispatch(context.Background(), m, nil, nil, map[string]any{"operation": AdminMailOperation, "payload": payload, "actor": "admin-plane-mail"})
	}
	ok := map[string]any{"kind": "stepup", "to": "adm@example.com", "value": "123456"}
	if res, err := req(ok); err != nil || res["sent"] != true || len(m.sent) != 1 {
		t.Fatalf("send %v %v", res, err)
	}
	if _, err := req(map[string]any{"kind": "stepup", "to": "adm@example.com", "value": "123456", "extra": "x"}); err == nil {
		t.Fatal("extra field accepted")
	}
	if _, err := req(map[string]any{"kind": "stepup", "to": "adm@example.com"}); err == nil {
		t.Fatal("missing field accepted")
	}
	m.missing = true
	if res, err := req(ok); err != nil || res["sent"] != false {
		t.Fatalf("no sender %v %v", res, err)
	}
	m.missing, m.refuse = false, errors.New("bad value")
	if _, err := req(ok); err == nil {
		t.Fatal("refusal not reported")
	}
}
