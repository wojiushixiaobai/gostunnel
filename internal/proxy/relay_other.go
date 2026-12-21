//go:build !unix

package proxy

import (
	"io"
	"net"
)

func copyFromConn(dst io.Writer, src net.Conn) (int64, error) {
	return copyBuffered(dst, src)
}
