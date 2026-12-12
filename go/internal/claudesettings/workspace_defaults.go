package claudesettings

// Workspace defaults (owner 2026-11-14), applied with the managed profile:
//
//   - Claude Code's permission mode is "acceptEdits" (owner 2026-11-21; it
//     was "default"). Without a setting the
//     current extension starts in "auto", whose safety check cannot run
//     through the OpenWises gateway, so WebSearch/WebFetch failed. A user's
//     own non-auto choice is kept.
//   - ~/workspace is trusted in ~/.claude.json, so the folder code-server
//     opens does not ask "Trust this folder?" in every window.

const (
	keyExtPermission    = "claudeCode.initialPermissionMode"
	keyNativePermission = "permissions"
	// acceptEdits (owner 2026-11-21, was "default"): file edits go through
	// without a prompt, commands still ask. Never auto, never bypass.
	permissionDefault = `"acceptEdits"`
	// the seat's default model (owner 2026-11-21): Claude Code's alias for
	// the current Sonnet; users can still pick Opus (/model).
	keyNativeModel = "model"
	modelDefault   = `"sonnet"`
)

// userChoiceKept: a value the user set is kept; auto (cannot run through
// the gateway), null and the node's previous default "default" are
// replaced.
func userChoiceKept(val []byte) bool {
	v := string(compact(val))
	return v != `"auto"` && v != `null` && v != `"default"`
}

// ExtensionPermissionDefault sets claudeCode.initialPermissionMode to
// "default" in a code-server settings object unless the user picked a
// non-auto mode.
func ExtensionPermissionDefault(existing []byte) ([]byte, error) {
	if !strict(existing) {
		return nil, ErrMalformedSettings
	}
	if firstByte(existing) != '{' {
		return nil, ErrNotObjects
	}
	top := objectMembers(existing)
	if i := find(top, keyExtPermission); i >= 0 && userChoiceKept(top[i].val) {
		return existing, nil
	}
	return encodeObject(set(top, keyExtPermission, []byte(permissionDefault))), nil
}

// NativePermissionDefault sets permissions.defaultMode to "acceptEdits" in
// ~/.claude/settings.json unless the user picked a non-auto mode, and the
// seat's default model to Sonnet (owner 2026-11-21, was Claude Code's own
// default, Opus) unless the file already names a model: a user's own
// choice (Opus included) is kept.
func NativePermissionDefault(existing []byte) ([]byte, error) {
	if !strict(existing) {
		return nil, ErrMalformedSettings
	}
	if firstByte(existing) != '{' {
		return nil, ErrNotObjects
	}
	top := objectMembers(existing)
	changed := false
	if i := find(top, keyNativeModel); i < 0 {
		top = set(top, keyNativeModel, []byte(modelDefault))
		changed = true
	}
	var perms []member
	keepPerms := false
	if i := find(top, keyNativePermission); i >= 0 {
		if firstByte(top[i].val) != '{' {
			keepPerms = true // not ours to reshape
		} else {
			perms = objectMembers(top[i].val)
			if j := find(perms, "defaultMode"); j >= 0 && userChoiceKept(perms[j].val) {
				keepPerms = true
			}
		}
	}
	if !keepPerms {
		perms = set(perms, "defaultMode", []byte(permissionDefault))
		top = set(top, keyNativePermission, encodeObject(perms))
		changed = true
	}
	if !changed {
		return existing, nil
	}
	return encodeObject(top), nil
}

// TrustProject marks dir as trusted in ~/.claude.json
// (projects[dir].hasTrustDialogAccepted = true), keeping everything else.
func TrustProject(existing []byte, dir string) ([]byte, error) {
	if !strict(existing) {
		return nil, ErrMalformedSettings
	}
	if firstByte(existing) != '{' {
		return nil, ErrNotObjects
	}
	top := objectMembers(existing)
	var projects, project []member
	if i := find(top, "projects"); i >= 0 {
		if firstByte(top[i].val) != '{' {
			return existing, nil
		}
		projects = objectMembers(top[i].val)
		if j := find(projects, dir); j >= 0 {
			if firstByte(projects[j].val) != '{' {
				return existing, nil
			}
			project = objectMembers(projects[j].val)
			if k := find(project, "hasTrustDialogAccepted"); k >= 0 && string(compact(project[k].val)) == "true" {
				return existing, nil
			}
		}
	}
	project = set(project, "hasTrustDialogAccepted", []byte("true"))
	projects = set(projects, dir, encodeObject(project))
	return encodeObject(set(top, "projects", encodeObject(projects))), nil
}
