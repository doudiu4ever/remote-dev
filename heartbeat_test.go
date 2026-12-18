package main

import (
	"context"
	"net"
	"remote-dev/internal/workspace"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A silent network accepts writes but delivers nothing to the other end.
// Leave both processes and the connection alive until the Hub decides to close it.
type silentConn struct {
	net.Conn
	drop, blocked atomic.Bool
	closed        chan struct{}
}

func (s *silentConn) Write(p []byte) (int, error) {
	if s.blocked.Load() {
		<-s.closed
		return 0, net.ErrClosed
	}
	if s.drop.Load() {
		return len(p), nil
	}
	return s.Conn.Write(p)
}

func (s *silentConn) Close() error {
	close(s.closed)
	return s.Conn.Close()
}

func heartbeatFixture(t *testing.T, route string) (*registry, *silentConn, *link) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	// Start at attach so the SSH case also runs over an in-memory pipe.
	r := newRegistry(nil)
	s := &hubSession{info: sessionInfo{ID: "original", Host: "edge", Route: route}, ctx: ctx, stop: cancel}
	r.byHost["edge"] = s
	var expected *hubSession
	if route == directRoute {
		expected = s
	}
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close() })
	t.Cleanup(func() { b.Close() })
	conn := &silentConn{Conn: a, closed: make(chan struct{})}
	go worker(t.Context(), stream(b), nil)
	go r.attach("edge", expected, stream(conn))
	synctest.Wait()
	live := r.get("edge")
	if live == nil {
		t.Fatal("initial probe failed")
	}
	return r, conn, live
}

func advanceClock(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestWorkerHeartbeat(t *testing.T) {
	for _, tc := range []struct{ route, offline string }{
		{reverseRoute, "waiting"},
		{directRoute, "retrying"},
	} {
		t.Run(tc.route, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, conn, live := heartbeatFixture(t, tc.route)
				conn.drop.Store(true)
				advanceClock(24 * time.Second) // The 15s probe timed out at 23s.
				if r.get("edge") != live {
					t.Fatal("one failure disconnected the worker")
				}
				conn.drop.Store(false)
				advanceClock(7 * time.Second) // A successful 30s probe resets the counter.
				conn.drop.Store(true)
				advanceClock(36 * time.Second) // At 67s only the 45s probe has timed out.
				if r.get("edge") != live {
					t.Fatal("non-consecutive failures disconnected the worker")
				}
				advanceClock(2 * time.Second) // The 60s probe also timed out at 68s.
				info, err := r.show("original")
				if err != nil || info.State != tc.offline || info.Generation != live.Generation || r.get("edge") != nil {
					t.Fatalf("after two consecutive failures: %+v, %v", info, err)
				}
			})
		})
	}
}

func TestCloseDuringHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, conn, _ := heartbeatFixture(t, reverseRoute)
		conn.blocked.Store(true)
		advanceClock(31 * time.Second) // First timeout, second probe still in flight.
		closed, err := r.closeSession("original")
		if err != nil || closed.State != "closed" {
			t.Fatalf("closing during heartbeat: %+v, %v", closed, err)
		}
		advanceClock(time.Minute)
		info, err := r.show("original")
		if err != nil || info.State != "closed" || r.get("edge") != nil {
			t.Fatalf("closed route came back: %+v, %v", info, err)
		}
	})
}

func TestHeartbeatBlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, conn, live := heartbeatFixture(t, reverseRoute)
		conn.blocked.Store(true)
		advanceClock(24 * time.Second)
		if r.get("edge") != live {
			t.Fatal("one blocked write disconnected the worker")
		}
		advanceClock(15 * time.Second)
		info, err := r.show("original")
		if err != nil || info.State != "waiting" || r.get("edge") != nil {
			t.Fatalf("blocked send left the route online: %+v, %v", info, err)
		}
		select {
		case <-conn.closed:
		default:
			t.Fatal("blocked transport was not closed")
		}
	})
}

func TestWorkspaceBlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, conn, l := heartbeatFixture(t, reverseRoute)
		conn.blocked.Store(true)
		result := make(chan error, 4)
		for range 4 {
			go func() {
				_, err := l.callWorkspace(t.Context(), "read_file", empty{})
				result <- err
			}()
		}
		synctest.Wait()
		if len(l.workspaceCalls) != 4 {
			t.Fatal("expected four blocked calls")
		}
		if _, err := l.callWorkspace(t.Context(), "read_file", empty{}); err != workspace.ErrBusy {
			t.Fatal("blocked calls not bounded", err)
		}
		advanceClock(toolTimeout + time.Second)
		for range 4 {
			select {
			case err := <-result:
				if err != context.DeadlineExceeded {
					t.Fatalf("unexpected error: %v", err)
				}
			default:
				t.Fatal("workspace call outlived deadline")
			}
		}
		if r.get("edge") != l {
			t.Fatal("workspace timeout prematurely revoked route")
		}
		advanceClock(30 * time.Second)
		if r.get("edge") != nil || len(l.workspaceCalls) != 0 {
			t.Fatal("heartbeat failed to release outstanding workspace calls")
		}
	})
}
