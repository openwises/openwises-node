//go:build !unix

package nodeconfig

func chownToDirOwner(name, dir string) error { return nil }
