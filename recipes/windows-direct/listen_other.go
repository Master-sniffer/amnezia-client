//go:build !windows

package direct

import "io"

func listen(*Mux, uint64) io.Closer { return nil }
