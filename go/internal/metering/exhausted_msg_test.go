package metering

import (
	"strings"
	"testing"
	"time"
)

func TestExhaustedMessageWording(t *testing.T) {
	until := time.Now().Add(50 * time.Hour)
	m := ExhaustedMessage(until)
	at := resumeLabel(until)
	if !strings.Contains(m, "weekly upstream allowance is used up; it resumes "+at+".") ||
		!strings.Contains(m, "节点本周总额度已用完，"+zhResume(at)+"恢复。") || !strings.Contains(at, until.Local().Format("01-02 15:04")) {
		t.Fatalf("exhausted: %q", m)
	}
	if strings.Contains(strings.ToLower(m), "model") || strings.Contains(strings.ToLower(ExhaustedNoDateMessage), "model") {
		t.Fatalf("names a model: %q", m)
	}
	p := PausedMessage(until)
	if !strings.Contains(p, "节点本周总额度已接近上限，已暂停，"+zhResume(at)+"恢复。") || !strings.Contains(p, "paused until "+at+".") {
		t.Fatalf("paused wording changed: %q", p)
	}
}
