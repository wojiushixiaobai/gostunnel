package tunnel

import (
	"io"
	"sync"
)

const (
	initialRecvSlots = 16
	maxRecvSlots     = streamRecvBufCount + streamOverflowCount
)

// One session reader supplies whole frames. Stream.readMu serializes consumers.
// Never hold mu while copying a payload or writing to a socket.
type receiveQueue struct {
	mu         sync.Mutex
	ready      sync.Cond
	slots      [][]byte
	head, size int
	end        error
}

// push returns the new depth, zero after termination, or -1 on overflow.
func (q *receiveQueue) push(data []byte) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.end != nil {
		return 0
	}
	if q.size == maxRecvSlots {
		return -1
	}
	if q.size == len(q.slots) {
		slots := make([][]byte, min(maxRecvSlots, max(initialRecvSlots, 2*q.size)))
		n := copy(slots, q.slots[q.head:])
		copy(slots[n:], q.slots[:q.head])
		q.slots = slots
		q.head = 0
	}
	q.slots[(q.head+q.size)%len(q.slots)] = data
	q.size++
	if q.size == 1 {
		q.ready.Signal()
	}
	return q.size
}

func (q *receiveQueue) pop() ([]byte, int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.size == 0 && q.end == nil {
		q.ready.Wait()
	}
	if q.size == 0 {
		return nil, 0, q.end
	}
	data := q.slots[q.head]
	q.slots[q.head] = nil
	q.head = (q.head + 1) % len(q.slots)
	q.size--
	if q.size == 0 && len(q.slots) > initialRecvSlots {
		q.slots = nil
		q.head = 0
	}
	return data, q.size, nil
}

func (q *receiveQueue) depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.size
}

// finish preserves queued data and reports whether the peer sent FIN.
func (q *receiveQueue) finish(err error) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.end == nil {
		q.end = err
		q.ready.Signal()
	}
	return q.end == io.EOF
}
