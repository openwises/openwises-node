package ideextensions

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// VSIX is one bundled extension package, byte-identical in entry names,
// order, compression method and contents to the source install_layout /
// install_claude_startup archives (zip timestamps are not part of the
// contract).
type VSIX struct {
	TempPrefix   string // the source mkstemp prefix (".vsix" suffix)
	Manifest     string
	ContentTypes string
	Entries      []VSIXEntry
	Archive      []byte
}

type VSIXEntry struct {
	Name string
	Data []byte
}

type vsixKind struct {
	prefix, id, publisher, display, description, contentTypes string
	files                                                     []string
}

var vsixKinds = map[string]vsixKind{
	"layout": {
		prefix: "openwises-ide-layout-", id: "ide-layout", publisher: "OpenWises", display: "OpenWises IDE Layout", description: "Codex primary sidebar",
		contentTypes: `<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="json" ContentType="application/json"/><Default Extension="js" ContentType="application/javascript"/><Default Extension="vsixmanifest" ContentType="text/xml"/></Types>`,
		files:        []string{"package.json", "main.js"},
	},
	"claude_startup": {
		prefix: "openwises-claude-startup-", id: "claude-startup", publisher: "OpenWises", display: "OpenWises Claude Startup", description: "Open Claude on startup",
		contentTypes: `<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="json" ContentType="application/json"/><Default Extension="js" ContentType="application/javascript"/><Default Extension="py" ContentType="application/octet-stream"/><Default Extension="vsixmanifest" ContentType="text/xml"/></Types>`,
		files:        []string{"package.json", "main.js", "history.js", "history.py", "ai-status.js", "history-entry.js", "history-tree.js", "files.js", "seat.js", "i18n.js", "package.nls.json", "package.nls.zh-cn.json"},
	},
}

// ErrVSIX reports an unusable bundled resource.
var ErrVSIX = errors.New("bundled IDE extension resource is unavailable")

// BuildVSIX builds the "layout" or "claude_startup" package from its resource
// directory (platform/app/ide_layout or ide_startup). The version is read
// from package.json and injected verbatim, as the source does.
func BuildVSIX(kind, resourceDir string) (VSIX, error) {
	k, ok := vsixKinds[kind]
	if !ok {
		return VSIX{}, fmt.Errorf("%w: unknown kind %q", ErrVSIX, kind)
	}
	raw, err := os.ReadFile(filepath.Join(resourceDir, "package.json"))
	if err != nil {
		return VSIX{}, fmt.Errorf("%w: %v", ErrVSIX, err)
	}
	pkg, err := pyLoadsText(string(raw))
	if err != nil || pkg.kind != pyDict {
		return VSIX{}, fmt.Errorf("%w: package.json", ErrVSIX)
	}
	version, ok := pkg.get("version")
	if !ok || version.kind != pyStr {
		return VSIX{}, fmt.Errorf("%w: package.json version", ErrVSIX)
	}
	manifest := `<?xml version="1.0" encoding="utf-8"?>` +
		`<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">` +
		`<Metadata><Identity Language="en-US" Id="` + k.id + `" Version="` + string(version.s) + `" Publisher="` + k.publisher + `"/>` +
		`<DisplayName>` + k.display + `</DisplayName><Description xml:space="preserve">` + k.description + `</Description></Metadata>` +
		`<Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>` +
		`<Dependencies/><Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/></Assets></PackageManifest>`
	v := VSIX{TempPrefix: k.prefix, Manifest: manifest, ContentTypes: k.contentTypes,
		Entries: []VSIXEntry{{"extension.vsixmanifest", []byte(manifest)}, {"[Content_Types].xml", []byte(k.contentTypes)}}}
	for _, name := range k.files {
		data, err := os.ReadFile(filepath.Join(resourceDir, name))
		if err != nil {
			return VSIX{}, fmt.Errorf("%w: %v", ErrVSIX, err)
		}
		v.Entries = append(v.Entries, VSIXEntry{"extension/" + name, data})
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range v.Entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.Name, Method: zip.Deflate})
		if err != nil {
			return VSIX{}, err
		}
		if _, err := w.Write(e.Data); err != nil {
			return VSIX{}, err
		}
	}
	if err := zw.Close(); err != nil {
		return VSIX{}, err
	}
	v.Archive = buf.Bytes()
	return v, nil
}
