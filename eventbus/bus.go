// Package eventbus is a minimal in-process publish/subscribe bus.
//
// It carries exactly the surface hookrunner's Executor needs to dispatch
// lifecycle events to configured hooks: a typed EventType, an Event envelope,
// and a Bus with Publish/Subscribe/Unsubscribe. It intentionally omits
// persistence, replay, partitioning, and any external transport (e.g. NATS) —
// those are orthogonal concerns a host application can layer on top by
// wrapping Bus.Publish, not something a hook-execution engine needs to own.
package eventbus

import "sync"

// EventType identifies the kind of Event flowing through the bus.
type EventType string

// Event types the hook executor understands out of the box. Host
// applications are free to define and publish additional EventType values;
// the executor dispatches on whatever HookConfig.Hooks is keyed by.
const (
	SessionStarted EventType = "session.started"
	SessionEnded   EventType = "session.ended"
	SessionStopped EventType = "session.stopped"
	ToolCalled     EventType = "tool.called"
	BudgetAlert    EventType = "budget.alert"
	BudgetExceeded EventType = "budget.exceeded"
	HookBlocked    EventType = "hook.blocked"
)

// Event represents something that happened in the host application.
type Event struct {
	Type      EventType
	RepoPath  string
	RepoName  string
	SessionID string
	Provider  string
	Data      map[string]any
}

// Bus is a simple in-process pub/sub event bus. The zero value is not usable;
// construct one with NewBus.
type Bus struct {
	mu          sync.RWMutex
	subscribers map[string]chan Event
}

// NewBus creates an event bus.
func NewBus() *Bus {
	return &Bus{subscribers: make(map[string]chan Event)}
}

// Publish fans the event out to every current subscriber. Subscribers with a
// full buffer (100 events) have the event dropped rather than blocking the
// publisher.
func (b *Bus) Publish(event Event) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.subscribers {
		select {
		case ch <- event:
		default:
		}
	}
}

// Subscribe creates a buffered channel that receives every published event.
func (b *Bus) Subscribe(id string) <-chan Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan Event, 100)
	b.subscribers[id] = ch
	return ch
}

// Unsubscribe removes a subscriber and closes its channel.
func (b *Bus) Unsubscribe(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ch, ok := b.subscribers[id]; ok {
		delete(b.subscribers, id)
		close(ch)
	}
}
