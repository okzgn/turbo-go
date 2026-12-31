package server

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// What proxySlots promises: never more than the most of each key, nobody left in the line when there is room, and
// nothing counted once all have left, also when those that wait give up right as they are given their place.
func TestProxySlots(t *testing.T) {
	keysOf := func(client int, most int64) []slotKey {
		return []slotKey{{"h", most, 1024}, {fmt.Sprint("h|", client), most / 4, 256}}
	}
	empty := func(s *slots) {
		t.Helper()
		s.mutex.Lock()
		defer s.mutex.Unlock()
		if len(s.held)+len(s.queued)+len(s.waiting) != 0 {
			t.Errorf("left behind: %v %v %v", s.held, s.queued, s.waiting)
		}
	}

	t.Run("those that wait get their place in order", func(t *testing.T) {
		s := newSlots()
		for i := 0; i < 4; i++ {
			if !s.take(keysOf(1, 16)) {
				t.Fatal("no room for the first four")
			}
		}
		if s.take(keysOf(1, 16)) {
			t.Fatal("a fifth of the same client")
		}
		if !s.take(keysOf(2, 16)) {
			t.Fatal("no room for another client")
		}
		order := make(chan int, 3)
		for i := 0; i < 3; i++ {
			go func() {
				if s.wait(context.Background(), 5*time.Second, keysOf(1, 16)) {
					order <- i
				} else {
					order <- -1
				}
			}()
			for { // In the line before the next one
				s.mutex.Lock()
				in := len(s.waiting["h"])
				s.mutex.Unlock()
				if in == i+1 {
					break
				}
				time.Sleep(time.Millisecond)
			}
		}
		s.free(keysOf(2, 16)) // Another client leaves: there is still no room for this one
		select {
		case got := <-order:
			t.Fatalf("%d passed without room", got)
		case <-time.After(50 * time.Millisecond):
		}
		for want := 0; want < 3; want++ {
			s.free(keysOf(1, 16))
			if got := <-order; got != want {
				t.Fatalf("got its place %d; expected %d", got, want)
			}
		}
		for i := 0; i < 4; i++ {
			s.free(keysOf(1, 16))
		}
		empty(s)
	})

	t.Run("the line has an end, and so does the wait", func(t *testing.T) {
		s := newSlots()
		keys := []slotKey{{"h", 1, 2}}
		s.take(keys)
		results := make(chan time.Duration, 3)
		started := time.Now()
		for i := 0; i < 3; i++ {
			go func() {
				if s.wait(context.Background(), 200*time.Millisecond, keys) {
					t.Error("passed without room")
				}
				results <- time.Since(started)
			}()
		}
		if first := <-results; first > 150*time.Millisecond {
			t.Errorf("the one that doesn't fit in the line waited %v", first)
		}
		for i := 0; i < 2; i++ {
			if waited := <-results; waited < 190*time.Millisecond {
				t.Errorf("one in the line waited %v", waited)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if s.wait(ctx, time.Minute, keys) {
			t.Error("one whose client left has passed")
		}
		s.free(keys)
		empty(s)
	})

	t.Run("many at once, some giving up", func(t *testing.T) {
		s := newSlots()
		var inside, most, passed, refused atomic.Int64
		var perClient [6]atomic.Int64
		var all sync.WaitGroup
		for client := range perClient {
			for worker := 0; worker < 40; worker++ {
				all.Add(1)
				go func() {
					defer all.Done()
					for turn := 0; turn < 60; turn++ {
						keys := keysOf(client, 16)
						if !s.take(keys) {
							limit := time.Duration(1+(turn*7+worker)%5) * time.Millisecond // As short as what they hold it
							if !s.wait(context.Background(), limit, keys) {
								refused.Add(1)
								continue
							}
						}
						now, own := inside.Add(1), perClient[client].Add(1)
						if now > 16 || own > 4 {
							t.Errorf("%d inside, %d of one client", now, own)
						}
						for seen := most.Load(); now > seen && !most.CompareAndSwap(seen, now); seen = most.Load() {
						}
						time.Sleep(time.Duration(worker%3) * 500 * time.Microsecond)
						perClient[client].Add(-1)
						inside.Add(-1)
						s.free(keys)
						passed.Add(1)
					}
				}()
			}
		}
		all.Wait()
		t.Logf("%d passed, %d gave up, %d at most", passed.Load(), refused.Load(), most.Load())
		if most.Load() != 16 || passed.Load() == 0 || refused.Load() == 0 {
			t.Error("the test didn't fill it")
		}
		empty(s)
	})
}
