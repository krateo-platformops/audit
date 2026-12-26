package audit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// flushReceiver takes one request at a time: Export says on entered that it began and returns what the
// test puts on answer. It counts the records it accepted before it returns.
type flushReceiver struct {
	entered  chan struct{}
	answer   chan error
	accepted atomic.Int64
}

func newFlushReceiver() *flushReceiver {
	return &flushReceiver{entered: make(chan struct{}, 1), answer: make(chan error)}
}

func (f *flushReceiver) Export(ctx context.Context, recs []sdklog.Record) error {
	select {
	case f.entered <- struct{}{}:
	default:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-f.answer:
		if err == nil {
			f.accepted.Add(int64(len(recs)))
		}
		return err
	}
}
func (f *flushReceiver) Shutdown(context.Context) error   { return nil }
func (f *flushReceiver) ForceFlush(context.Context) error { return nil }

// flushMethod is ForceFlush, or a mutant of it.
type flushMethod func(*Queue, context.Context) error

const (
	flushLong  = 30 * time.Second       // more than any step takes
	flushShort = 100 * time.Millisecond // how long a call that must not return is watched
)

// What the receiver answers: nothing, because it is away, and a refusal, as the HTTP exporter words it.
var (
	errAway    = &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	errRefused = errors.New("failed to send logs to http://receiver.example: 400 Bad Request (refused)")
)

type flushTest struct {
	r    *flushReceiver
	q    *Queue
	emit func(n int)
}

func newFlushTest(t *testing.T) *flushTest {
	r := newFlushReceiver()
	q := NewQueue(r, WithQueueStateLog(false), WithQueueBackoff(time.Millisecond, time.Millisecond))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(q))
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = lp.Shutdown(ctx)
	})
	return &flushTest{r: r, q: q, emit: func(n int) { lp.Logger("flush-test").Emit(context.Background(), qRecord(n, 10)) }}
}

func (f *flushTest) sending() error {
	select {
	case <-f.r.entered:
		return nil
	case <-time.After(flushLong):
		return errors.New("no request reached the receiver")
	}
}

func (f *flushTest) reply(err error) error {
	select {
	case f.r.answer <- err:
		return nil
	case <-time.After(flushLong):
		return errors.New("the receiver was not asked")
	}
}

func (f *flushTest) start(flush flushMethod) <-chan error {
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), flushLong)
		defer cancel()
		done <- flush(f.q, ctx)
	}()
	return done
}

// still reports an error when the call returned although something still waits or is being sent.
func still(done <-chan error, when string) error {
	select {
	case err := <-done:
		return fmt.Errorf("it returned (%v) %s", err, when)
	case <-time.After(flushShort):
		return nil
	}
}

// settled waits for nil, and holds that by then every record was accepted or counted as not sent.
func (f *flushTest) settled(done <-chan error, accepted, notSent int64) error {
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("it returned %v, want nil", err)
		}
	case <-time.After(2 * flushLong):
		return errors.New("it did not return")
	}
	if a, n, w := f.r.accepted.Load(), f.q.NotSent(), f.q.Waiting().Records; a != accepted || n != notSent || w != 0 {
		return fmt.Errorf("at nil %d were accepted, %d counted as not sent and %d waited, want %d, %d and 0", a, n, w, accepted, notSent)
	}
	return nil
}

func firstError(steps ...func() error) error {
	for _, s := range steps {
		if err := s(); err != nil {
			return err
		}
	}
	return nil
}

// flushCases are what ForceFlush promises. Each returns an error when flush does not hold it.
var flushCases = []struct {
	name string
	run  func(*flushTest, flushMethod) error
}{
	{"nil only after the receiver accepted the record", func(f *flushTest, flush flushMethod) error {
		f.emit(0)
		if err := f.sending(); err != nil {
			return err
		}
		done := f.start(flush)
		return firstError(
			func() error { return still(done, "while the record was being sent") },
			func() error { return f.reply(nil) },
			func() error { return f.settled(done, 1, 0) })
	}},
	{"nil only after the record was counted as not sent", func(f *flushTest, flush flushMethod) error {
		f.emit(0)
		if err := f.sending(); err != nil {
			return err
		}
		done := f.start(flush)
		return firstError(
			func() error { return still(done, "before the receiver refused the record") },
			func() error { return f.reply(errRefused) },
			func() error { return f.settled(done, 0, 1) })
	}},
	{"the receiver is away and comes back", func(f *flushTest, flush flushMethod) error {
		f.emit(0)
		if err := f.sending(); err != nil {
			return err
		}
		done := f.start(flush)
		for range 3 {
			if err := f.reply(errAway); err != nil {
				return err
			}
		}
		return firstError(
			func() error { return still(done, "while the receiver was away") },
			func() error { return f.reply(nil) },
			func() error { return f.settled(done, 1, 0) })
	}},
	{"a record added during the call is waited for", func(f *flushTest, flush flushMethod) error {
		f.emit(0)
		if err := f.sending(); err != nil {
			return err
		}
		done := f.start(flush)
		if err := still(done, "while the first record was being sent"); err != nil {
			return err
		}
		f.emit(1)
		return firstError(
			func() error { return f.reply(nil) },
			f.sending,
			func() error { return still(done, "while the added record was being sent") },
			func() error { return f.reply(nil) },
			func() error { return f.settled(done, 2, 0) })
	}},
	{"the context ends while a record still waits", func(f *flushTest, flush flushMethod) error {
		f.emit(0)
		if err := f.sending(); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), flushShort)
		defer cancel()
		if err := flush(f.q, ctx); !errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("it returned %v while a record waited, want the error of the context", err)
		}
		if a, n, w := f.r.accepted.Load(), f.q.NotSent(), f.q.Waiting().Records; a != 0 || n != 0 || w != 1 {
			return fmt.Errorf("after the error %d were accepted, %d counted and %d waited, want 0, 0 and 1", a, n, w)
		}
		// the error said nothing about the record: the queue still sends it, once
		done := f.start(flush)
		return firstError(
			func() error { return f.reply(nil) },
			func() error { return f.settled(done, 1, 0) })
	}},
}

// ForceFlush returns nil only when nothing waits and nothing is being sent, also while the receiver is
// away; an error of its context leaves the record in the queue.
func TestQueue_ForceFlushReturnsNilOnlyWhenEverythingIsSettled(t *testing.T) {
	for _, c := range flushCases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.run(newFlushTest(t), (*Queue).ForceFlush); err != nil {
				t.Error(err)
			}
		})
	}
}

// Every case above sees a ForceFlush that returns nil although a request is still being sent.
func TestQueue_ForceFlushMutantIsSeen(t *testing.T) {
	mutant := func(q *Queue, ctx context.Context) error {
		stop := context.AfterFunc(ctx, func() { q.mu.Lock(); q.cond.Broadcast(); q.mu.Unlock() })
		defer stop()
		q.mu.Lock()
		defer q.mu.Unlock()
		for len(q.items) > 0 && ctx.Err() == nil { // ForceFlush also waits while q.inflight > 0
			q.cond.Wait()
		}
		return ctx.Err()
	}
	for _, c := range flushCases {
		t.Run(c.name, func(t *testing.T) {
			if err := c.run(newFlushTest(t), mutant); err == nil {
				t.Error("the mutant was not seen")
			}
		})
	}
}
