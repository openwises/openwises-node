//go:build unix

package ops

import "syscall"

const noFollow = syscall.O_NOFOLLOW
