package configchannel

import "context"

// The marker is private to this channel. A caller-supplied actor or browser
// parameter cannot mint the capability. Only a fixed dispatch branch after the
// authenticated local peer and exact customer owner checks may scope a call.
type managementActorKey struct{}

func managementContext(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, managementActorKey{}, actor)
}

// AuthorizeManagementActor is the dependency-injected verifier used by service
// owners that cannot consult the separate administrator database. The admin
// facade authenticates the role and recent session; the Unix boundary verifies
// its peer UID. This verifier binds that invocation to its audited actor.
func AuthorizeManagementActor(ctx context.Context, actor string) error {
	if ctx == nil || ctx.Err() != nil || actor == "" || ctx.Value(managementActorKey{}) != actor {
		return permissionErr("Authenticated administrator management required")
	}
	return nil
}
