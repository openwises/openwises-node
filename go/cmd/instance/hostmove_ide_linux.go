package main

import (
	"log"

	"openwises/platform/internal/ide"
	"openwises/platform/internal/instanceweb"
)

// carryIDEConfigs points the IDE job configuration flags at configurations
// for the node's current public origin after a hostname move (the jobs'
// portal_origin / gateway_public_url). Unchanged when nothing names a
// pre-move origin; on an error the configured file is kept.
func carryIDEConfigs(baseURL string, svc, prov, ext *string) {
	move := instanceweb.MoveOrigin(baseURL)
	carry := func(name string, path *string, f func(string, func(string) string) (string, error)) {
		if *path == "" {
			return
		}
		next, err := f(*path, move)
		if err != nil {
			log.Printf("instance: hostname move: %s configuration kept: %v", name, err)
			return
		}
		if next != *path {
			log.Printf("instance: hostname move: %s configuration now %s", name, next)
			*path = next
		}
	}
	carry("ide service job", svc, ide.CarryServiceJobOrigin)
	carry("ide provision job", prov, ide.CarryProvisionJobOrigin)
	carry("ide extensions job", ext, ide.CarryExtensionJobOrigin)
}
