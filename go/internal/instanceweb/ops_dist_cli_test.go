package instanceweb

import (
	"bytes"
	"context"
	"net/http"
	"testing"
)

func TestOpsDistExpireCheckCLI(t *testing.T) {
	ctx := context.Background()
	a := opsTestApp(t, "ops_vendor_tok")
	now := a.nowUnix()
	if _, err := a.Store.DB.Exec(`INSERT INTO distributions(id,order_id,buyer_name,delivery_mode,repo_url,deploy_key_id,gh_download_url,status,expires_at,created_at)
	 VALUES(1,'O1','a','repo','https://github.com/o/dist-o1.git',5,'','active',?,1),
	       (2,'O2','b','repo','https://github.com/o/dist-o2.git',6,'','active',?,1)`, now-1, now+100); err != nil {
		t.Fatal(err)
	}
	rt := &opsDeleteRT{}
	OpsSetGitHubHTTP(a, &http.Client{Transport: rt})
	var out, errw bytes.Buffer
	if code := OpsDistExpireCheckCLI(ctx, a, &out, &errw); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errw.String())
	}
	if out.String() != "处理 1 个到期\n" {
		t.Errorf("stdout %q", out.String())
	}
	if len(rt.paths) != 1 || rt.paths[0] != "DELETE /repos/o/dist-o1" {
		t.Errorf("github calls %v", rt.paths)
	}
	var st1, st2 string
	a.Store.DB.QueryRow("SELECT status FROM distributions WHERE id=1").Scan(&st1)
	a.Store.DB.QueryRow("SELECT status FROM distributions WHERE id=2").Scan(&st2)
	if st1 != "expired" || st2 != "active" {
		t.Errorf("statuses %s %s", st1, st2)
	}
	// Second run: nothing left to expire, still exit 0.
	out.Reset()
	errw.Reset()
	if code := OpsDistExpireCheckCLI(ctx, a, &out, &errw); code != 0 || out.String() != "处理 0 个到期\n" || errw.Len() != 0 {
		t.Errorf("rerun: %d %q %q", code, out.String(), errw.String())
	}

	// Customer instance: refused with exit 2, nothing on stdout.
	c := opsTestApp(t, "base")
	out.Reset()
	errw.Reset()
	if code := OpsDistExpireCheckCLI(ctx, c, &out, &errw); code != 2 || out.Len() != 0 || errw.String() != opsVendorOnly+"\n" {
		t.Errorf("customer: %d %q %q", code, out.String(), errw.String())
	}

	// Query failure: exit 1 with the Python error prefix.
	b := opsTestApp(t, "ops_vendor_tok")
	if _, err := b.Store.DB.Exec("ALTER TABLE distributions RENAME TO distributions_gone"); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errw.Reset()
	if code := OpsDistExpireCheckCLI(ctx, b, &out, &errw); code != 1 || out.Len() != 0 || !bytes.HasPrefix(errw.Bytes(), []byte("错误：")) {
		t.Errorf("broken db: %d %q %q", code, out.String(), errw.String())
	}
}
