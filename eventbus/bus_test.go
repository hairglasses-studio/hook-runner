package eventbus

import (
	"testing"
	"time"
)

func TestBus_PublishSubscribe(t *testing.T) {
	t.Parallel()
	bus := NewBus()
	ch := bus.Subscribe("sub-1")
	defer bus.Unsubscribe("sub-1")

	bus.Publish(Event{Type: ToolCalled, RepoName: "demo"})

	select {
	case ev := <-ch:
		if ev.Type != ToolCalled || ev.RepoName != "demo" {
			t.Errorf("got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for published event")
	}
}

func TestBus_FanOutToMultipleSubscribers(t *testing.T) {
	t.Parallel()
	bus := NewBus()
	a := bus.Subscribe("a")
	b := bus.Subscribe("b")
	defer bus.Unsubscribe("a")
	defer bus.Unsubscribe("b")

	bus.Publish(Event{Type: SessionStarted})

	for _, ch := range []<-chan Event{a, b} {
		select {
		case ev := <-ch:
			if ev.Type != SessionStarted {
				t.Errorf("got %v, want %v", ev.Type, SessionStarted)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for fan-out delivery")
		}
	}
}

func TestBus_UnsubscribeClosesChannel(t *testing.T) {
	t.Parallel()
	bus := NewBus()
	ch := bus.Subscribe("sub")
	bus.Unsubscribe("sub")

	// Closed channels drain immediately with ok == false.
	select {
	case _, ok := <-ch:
		if ok {
			t.Error("expected channel to be closed after Unsubscribe")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for closed channel to drain")
	}

	// Publishing after unsubscribe must not panic and must not deliver.
	bus.Publish(Event{Type: HookBlocked})
}

func TestBus_PublishDropsWhenSubscriberBufferFull(t *testing.T) {
	t.Parallel()
	bus := NewBus()
	ch := bus.Subscribe("slow")
	defer bus.Unsubscribe("slow")

	// The buffer is 100; publish well past that without ever reading and
	// confirm Publish never blocks the caller.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 500; i++ {
			bus.Publish(Event{Type: BudgetAlert})
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked instead of dropping once the subscriber buffer filled")
	}
	if len(ch) == 0 {
		t.Error("expected at least some buffered events to have been delivered")
	}
}
