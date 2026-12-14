// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build (unix || (js && wasm) || wasip1) && !(linux && wasm)

package poll

func (fd *FD) waitReady(write bool) error { return nil }
