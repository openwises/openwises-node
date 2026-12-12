package sitekit

import (
	_ "embed"
	"strings"
)

// design.go: the OpenWises design system on node pages (redesign phase 3,
// 2026-12-11; rules in docs/design-system.md). chrome/design-system.css is
// a byte-for-byte copy of shared/ui/chrome/design-system.css (the centre's
// file; TestDesignCSSMatchesCentre fails on any drift). chrome/node-design.css
// maps the node's own class names and --ow-* tokens onto --ds-*.

//go:embed chrome/design-system.css
var designCSS string

//go:embed chrome/node-design.css
var nodeDesignCSS string

// darkCentre is the dark selector of the centre file; node pages mark dark
// mode on data-ow-color-scheme (platform/app/static/color-mode.js), so the
// node head widens it to both attributes. The embedded file stays identical.
const darkCentre = `html[data-openwises-color-scheme="dark"]`

const darkNode = `html:is([data-openwises-color-scheme="dark"],[data-ow-color-scheme="dark"])`

var designHead = `<style data-ow-ds="css">` + strings.ReplaceAll(designCSS, darkCentre, darkNode) + "\n" + nodeDesignCSS + `</style>`

// DesignCSS is the shared design system file as embedded (centre copy).
func DesignCSS() string { return designCSS }

// DesignHead is the inline design system for a node page: the shared file
// (dark selectors widened to the node attribute) and the node adapter. It
// is part of ChromeHead, so it is the last stylesheet in <head>.
func DesignHead() string { return designHead }
