// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package os

import "syscall"

// waitsBeforeIO reports whether a descriptor passed to NewFile in blocking
// mode (such as standard input) should be waited on with the poller before
// each read and write, instead of being switched to non-blocking mode.
//
// The linux/wasm port runs every goroutine on a single thread, so a read
// from a pipe or terminal that blocks in the kernel would stop the whole
// program. Switching the descriptor to non-blocking mode would also change
// it for the other processes that share it (the shell, for one), so the
// descriptor is left as it is and internal/poll asks ppoll(2) first.
func waitsBeforeIO(fd int) bool {
	var st syscall.Stat_t
	if err := ignoringEINTR(func() error { return syscall.Fstat(fd, &st) }); err != nil {
		return false
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFIFO, syscall.S_IFSOCK, syscall.S_IFCHR:
		return true
	}
	return false
}
