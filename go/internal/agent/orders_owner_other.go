//go:build !unix

package agent

func chownLikeDir(path, dir string) error { return nil }
