package ideextensions

// fetch.go — the Codex IDE extension on first use (owner 2026-11-13: fresh
// nodes get it without anyone copying files). The pinned version, its
// official public download address and its sha256 are in pinned.json
// (also published in the node release metadata). FetchPinnedCodex
// downloads it once into the extension cache: the bytes are hashed while
// they are written to a private file under the download directory, and
// only a file of exactly the pinned digest is moved into the cache. A
// mismatch is refused and nothing reaches the cache. The jobs that
// install it check the digest again from the cache.

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

//go:embed pinned.json
var pinnedJSON []byte

// PinnedFile is one pinned download.
type PinnedFile struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	File    string `json:"file"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
}

// PinnedCodex is the Codex IDE extension pin.
func PinnedCodex() PinnedFile {
	var doc struct {
		Codex PinnedFile `json:"codex"`
	}
	if err := json.Unmarshal(pinnedJSON, &doc); err != nil {
		panic("ideextensions: pinned.json: " + err.Error())
	}
	return doc.Codex
}

// ErrFetchMismatch: the downloaded bytes are not the pinned ones.
var ErrFetchMismatch = errors.New("the downloaded Codex extension does not match the pinned version; it was not installed")

// FetchResult says what FetchPinned did.
type FetchResult string

const (
	FetchPresent    FetchResult = "present"    // the cache already held the pinned file
	FetchDownloaded FetchResult = "downloaded" // downloaded, verified, moved into the cache
)

// FetchPinned makes sure cacheDir holds p.File with p.SHA256: an existing
// verified file is kept; otherwise p.URL is downloaded into a private file
// under tmpDir (created 0700), hashed while written, at most max bytes,
// and moved into cacheDir only when the digest matches.
func FetchPinned(ctx context.Context, client *http.Client, p PinnedFile, cacheDir, tmpDir string, max int64) (FetchResult, error) {
	if p.File == "" || filepath.Base(p.File) != p.File || len(p.SHA256) != 64 || !strings.HasPrefix(p.URL, "https://") {
		return "", fmt.Errorf("ideextensions: invalid pin")
	}
	dst := filepath.Join(cacheDir, p.File)
	if ok, err := fileHasDigest(dst, p.SHA256); err != nil {
		return "", err
	} else if ok {
		return FetchPresent, nil
	}
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return "", err
	}
	part, err := os.CreateTemp(tmpDir, p.File+".*.part")
	if err != nil {
		return "", err
	}
	partName := part.Name()
	defer os.Remove(partName)
	defer part.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return "", err
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("ideextensions: download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ideextensions: download: HTTP %d", resp.StatusCode)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(part, h), io.LimitReader(resp.Body, max+1))
	if err != nil {
		return "", fmt.Errorf("ideextensions: download: %w", err)
	}
	if n > max || hex.EncodeToString(h.Sum(nil)) != p.SHA256 {
		return "", ErrFetchMismatch
	}
	if err := part.Sync(); err != nil {
		return "", err
	}
	if err := part.Chmod(0o600); err != nil {
		return "", err
	}
	if err := part.Close(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", err
	}
	if err := os.Rename(partName, dst); err != nil {
		// another filesystem: copy next to the destination, then rename
		if err := copyThenRename(partName, dst); err != nil {
			return "", err
		}
	}
	if ok, err := fileHasDigest(dst, p.SHA256); err != nil || !ok {
		os.Remove(dst)
		return "", ErrFetchMismatch
	}
	return FetchDownloaded, nil
}

func fileHasDigest(path, want string) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == want, nil
}

func copyThenRename(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".part"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
