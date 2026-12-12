package instanceweb

import (
	"context"
	"fmt"
	"io"
)

// OpsDistExpireCheckCLI is the one-shot behind `openwises-instance-web
// -dist-expire-check` (Python `python -m app.admin dist-expire-check`, run
// daily by a systemd timer). It returns the process exit code:
//   - 2 on an instance without distribution (PLATFORM_DISTRIBUTE off), with
//     Python's vendor-only text on errw and nothing done;
//   - 1 when the expiry query fails ("错误：..." on errw);
//   - 0 otherwise, printing "处理 N 个到期" on out. A distribution whose
//     teardown fails is logged on errw and stays active for the next run, as
//     in distribute.check_expiry.
func OpsDistExpireCheckCLI(ctx context.Context, a *App, out, errw io.Writer) int {
	if !a.distVendor() {
		fmt.Fprintln(errw, opsVendorOnly)
		return 2
	}
	n, err := OpsDistCheckExpiry(ctx, a, func(f string, v ...any) { fmt.Fprintf(errw, f+"\n", v...) })
	if err != nil {
		fmt.Fprintf(errw, "错误：%v\n", err)
		return 1
	}
	fmt.Fprintf(out, "处理 %d 个到期\n", n)
	return 0
}
