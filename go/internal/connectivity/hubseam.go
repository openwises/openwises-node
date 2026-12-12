package connectivity

// Hub seams (Go cutover round 3).

// RouteMode reports the registry's configured route mode ("direct" or
// "tunnel"), which the provider scheduler branches on exactly as
// Python's ProviderScheduler reads registry.route_mode.
func (r *Registry) RouteMode() string { return r.routeMode }
