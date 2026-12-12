package paymentconfig

import (
	"fmt"
	"strings"
	"testing"
)

func TestTransactionStandardFormatDoesNotExposeSnapshot(t *testing.T) {
	key := "SYNTHETIC_TRANSACTION_API_VALUE_NOT_REAL"
	tx := &Transaction{current: Snapshot{valid: true, key: key, secret: "SYNTHETIC_TRANSACTION_WEBHOOK_NOT_REAL"}, write: true}
	tx.active.Store(true)
	for _, format := range []string{"%v", "%+v", "%#v"} {
		t.Run(format, func(t *testing.T) {
			out := fmt.Sprintf(format, tx)
			if strings.Contains(out, key) || strings.Contains(out, "SYNTHETIC_TRANSACTION_WEBHOOK_NOT_REAL") {
				t.Fatal("transaction standard formatting exposed synthetic provider values")
			}
		})
	}
	if tx.current.key != key || !tx.active.Load() {
		t.Fatal("formatting modified private state")
	}
}
