//go:build unix

package proxy

import (
	"io"
	"net"
	"sync"
	"syscall"
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Borrow a buffer only during a nonblocking read and its corresponding write.
// Returning false lets Go's poller wait for readability without holding the
// buffer. Do not call dst.Write inside RawConn.Read: it can block on the tunnel.
func copyFromConn(dst io.Writer, src net.Conn) (int64, error) {
	tcp, ok := src.(*net.TCPConn)
	if !ok {
		return copyBuffered(dst, src)
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return 0, err
	}

	var buf *[]byte
	var n int
	var readErr error
	read := func(fd uintptr) bool {
		buf = copyBufPool.Get().(*[]byte)
		for {
			n, readErr = syscall.Read(int(fd), *buf)
			if readErr != syscall.EINTR {
				break
			}
		}
		if readErr == syscall.EAGAIN || readErr == syscall.EWOULDBLOCK {
			copyBufPool.Put(buf)
			buf = nil
			return false
		}
		return true
	}
	var total int64
	for {
		if err := raw.Read(read); err != nil {
			return total, err
		}
		if n <= 0 {
			copyBufPool.Put(buf)
			return total, readErr
		}
		written, err := dst.Write((*buf)[:n])
		copyBufPool.Put(buf)
		buf = nil
		total += int64(written)
		if err != nil {
			return total, err
		}
		if written != n {
			return total, io.ErrShortWrite
		}
		if readErr != nil {
			return total, readErr
		}
	}
}
