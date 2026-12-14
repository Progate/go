// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package poll

import (
	"syscall"
	"unsafe"
)

// The linux/wasm port runs every goroutine on a single thread, so a read or
// write that blocks in the kernel stops the whole program. A descriptor that
// is shared with other processes (such as a standard input pipe) cannot be
// switched to non-blocking mode without changing it for them too. For such a
// descriptor (see WaitBeforeIO) the poller asks the kernel with ppoll(2)
// whether the operation would block, and parks the goroutine on the netpoller
// until it would not.

type pollFd struct {
	Fd      int32
	Events  int16
	Revents int16
}

const (
	_POLLIN  = 0x1
	_POLLOUT = 0x4
)

// ready reports whether a read (or write) on fd would not block.
// POLLHUP and POLLERR count as ready: the call then returns EOF or the error.
func ready(fd int, write bool) bool {
	p := pollFd{Fd: int32(fd), Events: _POLLIN}
	if write {
		p.Events = _POLLOUT
	}
	var zero syscall.Timespec
	for {
		n, _, errno := syscall.RawSyscall6(syscall.SYS_PPOLL_TIME64, uintptr(unsafe.Pointer(&p)), 1, uintptr(unsafe.Pointer(&zero)), 0, 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		return errno != 0 || n != 0
	}
}

// waitReady parks the goroutine until a read (or write) on fd would not block.
func (fd *FD) waitReady(write bool) error {
	if !fd.WaitBeforeIO || !fd.pd.pollable() {
		return nil
	}
	for !ready(fd.Sysfd, write) {
		var err error
		if write {
			err = fd.pd.waitWrite(fd.isFile)
		} else {
			err = fd.pd.waitRead(fd.isFile)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
