package hub

// Q19/CW02 post-fix provenance controls: the marker only counts when
// the broker itself raises it; a provider returning a marked value,
// wrapped markers and markers on other codes stay transient.

import (
	"errors"
	"fmt"
	"testing"

	"openwises/platform/internal/connectivity"
	"openwises/platform/internal/identity"
)

func TestCW02MarkerProvenance(t *testing.T) {
	marked := func(code string) error {
		return connectivity.MarkTunnelAuthorityRefusal(identity.NewPairingError(code, 403))
	}
	cases := []struct {
		name string
		arm  func(w *cw02World)
	}{
		{"provider_returns_marker_device_revoked", func(w *cw02World) { w.provider.err = marked("device_revoked") }},
		{"provider_returns_marker_binding_changed", func(w *cw02World) { w.provider.err = marked("binding_changed") }},
		{"provider_returns_marker_consent", func(w *cw02World) { w.provider.err = marked("network_consent_required") }},
		{"wrapped_marker_untrusted_port", func(w *cw02World) {
			w.tunnel = &cw02FixedTunnel{err: fmt.Errorf("x: %w", marked("device_revoked"))}
		}},
		{"unmarked_code_via_mark", func(w *cw02World) {
			w.tunnel = &cw02FixedTunnel{err: marked("license_inactive")}
		}},
		{"mark_status_401_unchanged", func(w *cw02World) {
			w.tunnel = &cw02FixedTunnel{err: connectivity.MarkTunnelAuthorityRefusal(identity.NewPairingError("device_revoked", 401))}
		}},
		{"mark_plain_error_unchanged", func(w *cw02World) {
			w.tunnel = &cw02FixedTunnel{err: connectivity.MarkTunnelAuthorityRefusal(errors.New("device_revoked"))}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newCW02World(t, "tunnel")
			w.publishFirst(t)
			tc.arm(w)
			res, err := w.reconcile()
			expectTransientRetry(t, w, res, err)
		})
	}
}

func TestCW02BrokerErrorSemanticsPreserved(t *testing.T) {
	w := newCW02World(t, "tunnel")
	w.publishFirst(t)
	w.exec(w.store.SQL(`UPDATE desktop_devices SET revoked_at=1 WHERE id='dev-1'`))
	row := map[string]any{"instance_id": "inst-1", "owner_id": "owner-1", "hostname": w.host}
	_, err := w.broker.Ensure(row, "op")
	var pe *identity.PairingError
	if !errors.As(err, &pe) || pe.Code != "device_revoked" || pe.Status != 403 || err.Error() != "device_revoked" {
		t.Fatalf("broker refusal = %T %v, want unwrappable device_revoked/403 same text", err, err)
	}
	w2 := newCW02World(t, "tunnel")
	perr := errors.New("dial tcp: i/o timeout")
	w2.provider.err = perr
	_, err = w2.broker.Ensure(map[string]any{"instance_id": "inst-1", "owner_id": "owner-1", "hostname": w2.host}, "op")
	if !errors.Is(err, perr) || err.Error() != perr.Error() {
		t.Fatalf("provider error = %v, want same text and errors.Is", err)
	}
}
