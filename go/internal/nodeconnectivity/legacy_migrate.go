package connectivity

// Phase A of the brand rename (node side): a connector unit or web-origin
// drop-in that an older release applied under the pre-rename names is moved
// to the openwises names the next time the agent applies it. Nothing moves
// unless the old manifest exists and the new one does not, so nodes
// installed by the one-command installer never take this path.
//
// Order (no gap in service): the new connector unit is written, enabled and
// started by the normal start path while the old unit keeps running (both
// serve the same tunnel for a moment); only when the new unit is active is
// the old one disabled and its files removed. If the new unit does not come
// up, the new files are removed again and the old unit stays in charge, so
// the next apply simply retries.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// adoptLegacyConnector writes the openwises manifest for a connector applied
// under legacy (phase "pending", the legacy context), so the start path
// rewrites and starts the unit under its new name. It refuses (false) when
// the legacy state is not this agent's (the start path then reports it as
// before) or when anything already sits under the new name.
func (s *ConnectorService) adoptLegacyConnector(legacy, instanceID, binary, tokenFile string) bool {
	unit := connectorUnitPrefix + sha256Hex([]byte(instanceID)) + ".service"
	for _, p := range []string{unit, unit + ".json"} {
		if _, err := os.Lstat(filepath.Join(s.dir, p)); err == nil {
			return false
		}
	}
	raw, err := s.serviceFile(filepath.Join(s.dir, legacy+".json"), true)
	if err != nil {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	ctx, ok := m["context"].(map[string]any)
	if !ok {
		return false
	}
	if u, err := s.serviceFile(filepath.Join(s.dir, legacy), true); err == nil {
		if string(u) != connectorUnitContent(binary, tokenFile) && string(u) != legacyConnectorUnitContent(binary, tokenFile) {
			return false
		}
	} else if _, statErr := os.Lstat(filepath.Join(s.dir, legacy)); statErr == nil {
		return false
	}
	ctxJSON, err := json.Marshal(ctx)
	if err != nil {
		return false
	}
	digest, _ := m["digest"].(string)
	return s.writeServiceFile(filepath.Join(s.dir, unit+".json"), connectorManifest(string(ctxJSON), digest, "pending", "")) == nil
}

// dropConnectorAdoption undoes adoptLegacyConnector after a failed start:
// the new unit is stopped and its files removed; the legacy unit (never
// touched) keeps serving.
func (s *ConnectorService) dropConnectorAdoption(instanceID string) {
	unit := connectorUnitPrefix + sha256Hex([]byte(instanceID)) + ".service"
	deadline := time.Now().Add(connectorServiceTimeout)
	_, _ = s.serviceCommand([]string{"disable", "--now", unit}, deadline, false)
	_ = os.Remove(filepath.Join(s.dir, unit))
	_ = os.Remove(filepath.Join(s.dir, unit+".json"))
	_, _ = s.serviceCommand([]string{"daemon-reload"}, deadline, false)
}

// retireLegacyConnector disables the legacy connector unit and removes its
// unit file and manifest, once the openwises unit runs. Best effort: what
// is left is retried on the next apply (both manifests exist then).
func (s *ConnectorService) retireLegacyConnector(legacy string) {
	deadline := time.Now().Add(connectorServiceTimeout)
	_, _ = s.serviceCommand([]string{"disable", "--now", legacy}, deadline, false)
	_ = os.Remove(filepath.Join(s.dir, legacy))
	_ = os.Remove(filepath.Join(s.dir, legacy+".json"))
	_, _ = s.serviceCommand([]string{"daemon-reload"}, deadline, false)
}

// legacyConnectorFor is the legacy connector unit name for instanceID when
// its manifest is still on disk ("" otherwise).
func legacyConnectorFor(dir, instanceID string) string {
	if dir == "" {
		return ""
	}
	legacy := legacyConnectorUnitPrefix + sha256Hex([]byte(instanceID)) + ".service"
	if _, err := os.Lstat(filepath.Join(dir, legacy+".json")); err != nil {
		return ""
	}
	return legacy
}

// adoptLegacyWebOrigin moves a web-origin drop-in and manifest applied under
// the legacy names to the openwises names: the drop-in is renamed (same
// content, so the web unit's effective settings do not change) and the
// manifest is written under the new name in phase "pending", so the apply
// path rewrites the drop-in and restarts the web unit once. It returns the
// legacy manifest path to remove after a successful apply ("" = nothing
// adopted).
func (s *WebOriginService) adoptLegacyWebOrigin() string {
	h := sha256Hex([]byte(s.Unit))
	newManifest := filepath.Join(s.dir, webOriginManifestPrefix+h+".json")
	oldManifest := filepath.Join(s.dir, legacyWebOriginManifestPrefix+h+".json")
	dropDir := filepath.Join(s.dir, s.Unit+".d")
	newDrop := filepath.Join(dropDir, webOriginDropIn)
	oldDrop := filepath.Join(dropDir, legacyWebOriginDropIn)
	if _, err := os.Lstat(newManifest); err == nil {
		return ""
	}
	if _, err := os.Lstat(newDrop); err == nil {
		return ""
	}
	raw, err := s.serviceFile(oldManifest, true)
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	if _, ok := m["context"].(map[string]any); !ok {
		return ""
	}
	if _, err := os.Lstat(oldDrop); err == nil {
		if _, err := s.serviceFile(oldDrop, true); err != nil {
			return ""
		}
		if os.Rename(oldDrop, newDrop) != nil {
			return ""
		}
	}
	m["phase"] = "pending"
	out, err := json.Marshal(m)
	if err != nil || s.writeServiceFile(newManifest, out) != nil {
		if _, e := os.Lstat(newDrop); e == nil {
			_ = os.Rename(newDrop, oldDrop)
		}
		return ""
	}
	return oldManifest
}

// dropWebOriginAdoption undoes adoptLegacyWebOrigin after a failed apply.
func (s *WebOriginService) dropWebOriginAdoption() {
	h := sha256Hex([]byte(s.Unit))
	dropDir := filepath.Join(s.dir, s.Unit+".d")
	newDrop := filepath.Join(dropDir, webOriginDropIn)
	oldDrop := filepath.Join(dropDir, legacyWebOriginDropIn)
	if _, err := os.Lstat(oldDrop); err != nil {
		if _, err := os.Lstat(newDrop); err == nil {
			_ = os.Rename(newDrop, oldDrop)
		}
	}
	_ = os.Remove(filepath.Join(s.dir, webOriginManifestPrefix+h+".json"))
}
