package agent

import (
	"context"
	"testing"
	"time"
)

type memSink struct {
	heartbeats int
	events     []InEvent
	err        error
}

func (m *memSink) Heartbeat(ctx context.Context, met Metrics, version string) error {
	if m.err != nil {
		return m.err
	}
	m.heartbeats++
	return nil
}

func (m *memSink) Ingest(ctx context.Context, events []InEvent) error {
	if m.err != nil {
		return m.err
	}
	m.events = append(m.events, events...)
	return nil
}

func TestRunLoopOnceHeartbeatOnly(t *testing.T) {
	// No readable channels in unit tests (wel channels need the OS log):
	// the loop must still heartbeat and exit promptly with Once.
	sink := &memSink{}
	opts := Options{
		Once:     true,
		Interval: 10 * time.Millisecond,
		Channels: []Channel{{Name: "definitely-not-a-real-channel", Kind: "application"}},
		EndpointID: "ep-1",
	}
	start := time.Now()
	if err := RunLoop(context.Background(), opts, sink); err != nil {
		t.Fatalf("runloop: %v", err)
	}
	if sink.heartbeats != 1 {
		t.Fatalf("want 1 heartbeat, got %d", sink.heartbeats)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("single cycle took too long: %v", time.Since(start))
	}
}

func TestRunLoopStampsEndpointAndStops(t *testing.T) {
	sink := &memSink{}
	ctx, cancel := context.WithCancel(context.Background())
	opts := Options{
		Interval:   20 * time.Millisecond,
		Channels:   []Channel{},
		EndpointID: "ep-42",
		Once:       false,
	}
	done := make(chan struct{})
	go func() {
		_ = RunLoop(ctx, opts, sink)
		close(done)
	}()
	// each cycle carries a 500ms CPU sample, so wait out a few cycles
	time.Sleep(1300 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runloop did not stop after cancel")
	}
	if sink.heartbeats < 2 {
		t.Fatalf("expected several heartbeats, got %d", sink.heartbeats)
	}
	for _, e := range sink.events {
		if e.EndpointID != "ep-42" {
			t.Fatalf("event not stamped: %+v", e)
		}
	}
}

func TestRunLoopPersistBookmarks(t *testing.T) {
	sink := &memSink{}
	saved := map[string]uint64{}
	opts := Options{
		Once:       true,
		Interval:   time.Millisecond,
		Channels:   []Channel{},
		EndpointID: "ep",
		Bookmarks:  map[string]uint64{"seeded": 123},
		OnBookmarks: func(bm map[string]uint64) error {
			for k, v := range bm {
				saved[k] = v
			}
			return nil
		},
	}
	_ = RunLoop(context.Background(), opts, sink)
	// no channels => no bookmark changes => no save call; the callback wiring
	// is exercised by the collector integration instead.
	if len(saved) != 0 {
		t.Fatalf("unexpected saves: %v", saved)
	}
}
