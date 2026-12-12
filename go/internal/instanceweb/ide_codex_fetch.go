package instanceweb

// ide_codex_fetch.go — the Codex IDE extension on first use (owner
// 2026-11-13). While cloud workspaces are on, the instance web makes sure
// the extension cache in the data directory holds the pinned file
// (ideextensions.PinnedCodex): it downloads it once, as the service
// account, into ~/.cache, checks the sha256 and only then moves it into
// the cache, where the provision and extensions jobs (root) install it
// from after checking the digest again. The download stays out of the
// root jobs: they never touch the network and only read the account's
// own verified cache. A file that does not match is refused, audited once
// in plain words, and retried later.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"openwises/platform/internal/ideextensions"
)

// codexFetchClient downloads the pinned extension; codexPin is the pin
// (tests replace both).
var (
	codexFetchClient = &http.Client{Timeout: 30 * time.Minute}
	codexPin         = ideextensions.PinnedCodex
)

// FetchCodexExtension runs one fetch pass; it reports what happened.
func FetchCodexExtension(ctx context.Context, a *App) (ideextensions.FetchResult, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	cache := filepath.Join(a.Settings.DataDir, "ide-extension-cache")
	tmp := filepath.Join(home, ".cache", "openwises-ide-fetch")
	return ideextensions.FetchPinned(ctx, codexFetchClient, codexPin(), cache, tmp, ideextensions.MaxVSIXBytes)
}

// RunCodexExtensionFetch fetches the pinned extension while workspaces are
// on, retrying every interval until the cache holds it.
func RunCodexExtensionFetch(ctx context.Context, a *App, interval time.Duration) {
	refused := false
	for {
		if a.Settings.IDEEnabled {
			res, err := FetchCodexExtension(ctx, a)
			switch {
			case err == nil:
				if res == ideextensions.FetchDownloaded {
					a.logf("instance: Codex IDE extension %s downloaded and verified", codexPin().Version)
					_ = a.audit(ctx, nil, "system", "ide.codex_extension_fetched", codexPin().Version, "")
				}
				return
			case errors.Is(err, ideextensions.ErrFetchMismatch):
				a.logf("instance: %v", err)
				if !refused {
					refused = true
					_ = a.audit(ctx, nil, "system", "ide.codex_extension_refused", codexPin().Version,
						"downloaded file did not match the pinned sha256; not installed")
				}
			default:
				a.logf("instance: Codex IDE extension download failed, will retry: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
