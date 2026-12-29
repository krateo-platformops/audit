package audit

// The export queue (v0.34.0): a log processor that holds records in a queue limited by number and by
// bytes, sends them in requests limited by number and by encoded size, repeats what the receiver did
// not get to see, and counts, in one place, every record it could not send. What is counted is
// reported once, as a Gap, when there is room again.

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// Defaults of the queue. Every one is an option.
const (
	// QueueMaxRecords is the most records in a request: the batch count of the SDK.
	QueueMaxRecords = 512
	// QueueMaxRequestBytes is the most encoded bytes of the records in a request (the collectors take
	// ExportMaxRequestBytes, 8 MiB, and refuse a request above it).
	QueueMaxRequestBytes = 7680 << 10
	// QueueDefaultBytes and QueueDefaultRecords bound what waits in the queue and what is being sent.
	QueueDefaultBytes   = 64 << 20
	QueueDefaultRecords = 100000
	// QueueDefaultUnknownLimit is how long a request is repeated after an error that says nothing about
	// what the receiver did (see WithQueueUnknownLimit) before it is cut in two and counted.
	QueueDefaultUnknownLimit = 5 * time.Minute
	// QueueDefaultWait is how long a caller of OnEmit waits for room before the record is counted as not sent.
	QueueDefaultWait = 2 * time.Second
)

// QueueShutdownMessage is the message of the one line Shutdown writes when it counted records as not
// sent. A program that watches the logs matches this text, so it does not change without notice.
const QueueShutdownMessage = "audit queue: records could not be sent before shutdown"

// recordOverhead is added to the size of every record: its body, resource, scope and the framing.
const recordOverhead = 512

// MetricQueueNotSent counts the records the queue could not send, by reason (one of GapQueueFull,
// GapRefused, GapTooLarge, GapShutdown). The attribute is the reason and nothing else. It starts at 0 for
// each reason.
const MetricQueueNotSent = "krateo.audit.queue.not_sent"

// Gap is what the queue could not send for one Reason since the last Gap of that reason: Count
// records, whose times run from First to Last. Writer is the writer class the queue was made for
// (WithQueueWriter). It holds nothing of the records themselves.
type Gap struct {
	Count       int64
	First, Last time.Time
	Reason      string
	Writer      Writer
}

type queueOptions struct {
	maxBytes, maxRecords int
	wait                 time.Duration
	batchRecords         int
	requestBytes         int
	backoffMin           time.Duration
	backoffMax           time.Duration
	exportTimeout        time.Duration
	final                func(error) bool // nil: the answers of the receiver are classified by classifyAnswer alone
	unknownLimit         time.Duration
	onGap                func(context.Context, Gap)
	writer               Writer
	gapInterval          time.Duration
	meter                metric.MeterProvider
	logger               *slog.Logger
	noStateLog           bool
	now                  func() time.Time // the clock of the state lines and of what waits; time.Now unless a test sets it
}

// QueueOption sets one option of a Queue.
type QueueOption func(*queueOptions)

// WithQueueLimits sets the most bytes and the most records that wait or are being sent.
func WithQueueLimits(maxBytes, maxRecords int) QueueOption {
	return func(o *queueOptions) { o.maxBytes, o.maxRecords = maxBytes, maxRecords }
}

// WithQueueWait sets how long a record waits for room (default QueueDefaultWait). The wait is in the
// goroutine that calls Emit and ends when the context of the call ends; 0 turns it off.
func WithQueueWait(d time.Duration) QueueOption { return func(o *queueOptions) { o.wait = d } }

// WithQueueRequest sets the most records and the most encoded bytes of one request.
func WithQueueRequest(records, bytes int) QueueOption {
	return func(o *queueOptions) { o.batchRecords, o.requestBytes = records, bytes }
}

// WithQueueBackoff sets the wait before a request that has to be repeated is sent again: it starts
// at min and doubles up to max.
func WithQueueBackoff(min, max time.Duration) QueueOption {
	return func(o *queueOptions) { o.backoffMin, o.backoffMax = min, max }
}

// WithQueueExportTimeout sets the time one try of a request may take (default 30 s).
func WithQueueExportTimeout(d time.Duration) QueueOption {
	return func(o *queueOptions) { o.exportTimeout = d }
}

// WithQueueFinalError names errors of the exporter that are final in addition to those the queue
// recognises (see IsFinalRefusal): the receiver looked at the request and refused it, so sending it
// again would be refused again. It can only add: an answer that says "partly accepted" or "taken" is
// never made final by it.
func WithQueueFinalError(f func(error) bool) QueueOption {
	return func(o *queueOptions) { o.final = f }
}

// WithQueueUnknownLimit sets how long a request is repeated after an error that is neither a network
// fault (a refused connection, a reset, no endpoint, a timeout) nor an answer of the receiver
// (default QueueDefaultUnknownLimit, 5 minutes): after that time it is cut in two, as a refused request
// is, so that one record cannot block the queue. Network faults and the answers that say "try again"
// are repeated without a limit. 0 or less: the default.
func WithQueueUnknownLimit(d time.Duration) QueueOption {
	return func(o *queueOptions) { o.unknownLimit = d }
}

// WithQueueGapReporter sets what is called, outside every lock, with the Gap of what the queue could
// not keep. The call should write one record of its own (see GapEvent); it is made with a context
// that lets the queue take that record even when it is full.
func WithQueueGapReporter(f func(context.Context, Gap)) QueueOption {
	return func(o *queueOptions) { o.onGap = f }
}

// WithQueueGapInterval sets the least time between two Gaps of the same reason (default one minute):
// what is counted in between is added up and reported with the next one.
func WithQueueGapInterval(d time.Duration) QueueOption {
	return func(o *queueOptions) { o.gapInterval = d }
}

// WithQueueMeterProvider sets where the queue counts what it could not send (MetricQueueNotSent). The
// default is the global MeterProvider. Set the meter provider before you make the queue, or pass it with
// WithQueueMeterProvider: what is counted before the global provider is set is in Queue.NotSent() and not in
// the metric.
func WithQueueMeterProvider(mp metric.MeterProvider) QueueOption {
	return func(o *queueOptions) { o.meter = mp }
}

// Names of the two gauges of what waits in the queue, with no attributes: the number of records, and the
// age in seconds of the oldest one. Both are 0 when nothing waits.
const (
	MetricQueueWaiting          = "krateo.audit.queue.waiting"
	MetricQueueWaitingOldestAge = "krateo.audit.queue.waiting.oldest_age"
)

// The two lines the queue writes about the receiver. A program that watches the logs matches these
// texts, so they do not change without notice. Both carry signal="audit"; the first also errorClass. Both are at the
// level Warn, so that a program that logs from Warn up shows both: the all-clear as well as the fault.
const (
	QueueExportFailedMessage = "OTLP export failed"
	QueueExportWorksMessage  = "OTLP export works again"
)

// The values of errorClass: a fixed list, never the text of the error.
const (
	ErrorClassRefusedConnection = "refused_connection"
	ErrorClassNoSuchHost        = "no_such_host"
	ErrorClassTimeout           = "timeout"
	ErrorClassUnavailable       = "unavailable"
	ErrorClassOther             = "other"
)

// stateLogEvery is the least time between two lines that say the receiver still cannot be reached.
const stateLogEvery = time.Hour

// WithQueueLogger sets where the queue writes the one line that says how many records it could not
// send at shutdown (default slog.Default()). The line holds a number, never a record.
func WithQueueLogger(l *slog.Logger) QueueOption { return func(o *queueOptions) { o.logger = l } }

// WithQueueStateLog sets whether the queue writes the lines that say that the receiver cannot be
// reached and that it can be again (default true). Turn it off where the program writes them itself.
func WithQueueStateLog(on bool) QueueOption { return func(o *queueOptions) { o.noStateLog = !on } }

// withQueueClock sets the clock of the queue; for tests.
func withQueueClock(f func() time.Time) QueueOption { return func(o *queueOptions) { o.now = f } }

// WithQueueWriter names the writer class the queue is for; it is copied to every Gap.
func WithQueueWriter(w Writer) QueueOption { return func(o *queueOptions) { o.writer = w } }

type queued struct {
	rec  sdklog.Record
	size int
	at   time.Time // when the queue took the record
	gap  *Gap      // the Gap this record reports: its numbers go back to the queue when the record is not sent
}

type gapAcc struct {
	count       int64
	first, last time.Time
}

type gapKeyType struct{}

// gapToken is what the context of a call of the reporter carries: it lets the queue take the record of
// the Gap (it bypasses a full queue) and know which numbers that record holds. Only the first record
// of the call carries them.
type gapToken struct {
	q     *Queue // the queue the Gap is of: a record that reaches another queue is an ordinary record there
	gap   Gap
	taken bool
}

// Queue is a sdklog.Processor with a queue of its own: use it in place of the batch processor,
// sdklog.WithProcessor(audit.NewQueue(exporter, ...)).
type Queue struct {
	exp sdklog.Exporter
	o   queueOptions

	mu        sync.Mutex
	cond      *sync.Cond
	items     []queued
	bytes     int // bytes of what waits and of what is being sent
	count     int // records of what waits and of what is being sent
	inflight  int
	gaps      [4]gapAcc // by reason, in the order of gapReasons
	lastGap   [4]time.Time
	gapWait   [4]time.Duration // after a report was not sent: the time to the next report of the reason
	notSent   int64
	notSentBy [4]int64    // by reason, never reset
	flightAts []time.Time // when the records that are being sent were taken
	failing   bool        // the last answers were of a receiver that cannot be reached
	failSince time.Time
	lastFail  time.Time // the last line that said so
	counter   metric.Int64Counter
	closed    bool
	abort     bool
	done      chan struct{}

	reg         metric.Registration
	abortCtx    context.Context
	abortCancel context.CancelFunc
}

// NewQueue makes a Queue that sends to exp and starts its one goroutine. Shutdown stops it.
func NewQueue(exp sdklog.Exporter, opts ...QueueOption) *Queue {
	o := queueOptions{
		maxBytes: QueueDefaultBytes, maxRecords: QueueDefaultRecords, wait: QueueDefaultWait,
		batchRecords: QueueMaxRecords, requestBytes: QueueMaxRequestBytes,
		backoffMin: 200 * time.Millisecond, backoffMax: 5 * time.Second, exportTimeout: 30 * time.Second,
		unknownLimit: QueueDefaultUnknownLimit, gapInterval: time.Minute,
	}
	for _, f := range opts {
		f(&o)
	}
	if o.unknownLimit <= 0 {
		o.unknownLimit = QueueDefaultUnknownLimit
	}
	if o.now == nil {
		o.now = time.Now
	}
	q := &Queue{exp: exp, o: o, done: make(chan struct{})}
	q.cond = sync.NewCond(&q.mu)
	mp := o.meter
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	q.counter, _ = mp.Meter("github.com/krateo-platformops/audit").Int64Counter(MetricQueueNotSent,
		metric.WithUnit("{record}"), metric.WithDescription("Records the export queue could not send, by reason."))
	q.startCounter()
	m := mp.Meter("github.com/krateo-platformops/audit")
	waiting, err1 := m.Int64ObservableGauge(MetricQueueWaiting,
		metric.WithUnit("{record}"), metric.WithDescription("Records that wait in the export queue, or are being sent."))
	age, err2 := m.Float64ObservableGauge(MetricQueueWaitingOldestAge,
		metric.WithUnit("s"), metric.WithDescription("Age of the oldest record that waits in the export queue; 0 when none waits."))
	if err1 == nil && err2 == nil {
		// The global provider keeps nothing that is added before the program sets its own, so the counter is
		// started once more at the first collection, which only a provider that is set makes.
		var first sync.Once
		q.reg, _ = m.RegisterCallback(func(_ context.Context, ob metric.Observer) error {
			first.Do(q.startCounter)
			w := q.Waiting()
			ob.ObserveInt64(waiting, w.Records)
			a := 0.0
			if !w.Since.IsZero() {
				a = max(0, q.o.now().Sub(w.Since).Seconds())
			}
			ob.ObserveFloat64(age, a)
			return nil
		}, waiting, age)
	}
	q.abortCtx, q.abortCancel = context.WithCancel(context.Background())
	go q.run()
	return q
}

// startCounter adds 0 to the counter for every reason, so that each series exists from the start.
func (q *Queue) startCounter() {
	for _, reason := range gapReasons {
		q.addNotSent(0, reason)
	}
}

// addNotSent adds n to the counter for reason. The attribute is the reason and nothing else.
func (q *Queue) addNotSent(n int64, reason string) {
	if q.counter != nil {
		q.counter.Add(context.Background(), n, metric.WithAttributes(attribute.String("reason", reason)))
	}
}

// NotSentBy is NotSent for one reason (GapQueueFull, GapRefused, GapTooLarge or GapShutdown); any
// other value gives 0.
func (q *Queue) NotSentBy(reason string) int64 {
	i := slices.Index(gapReasons, reason)
	if i < 0 {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.notSentBy[i]
}

// NotSent is how many records the queue could not send since it was made, reported or not.
func (q *Queue) NotSent() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.notSent
}

// Waiting is what the queue holds: the records that wait or are being sent, their bytes as the queue
// counts them, and when the oldest of them was taken (zero when none waits).
type Waiting struct {
	Records, Bytes int64
	Since          time.Time
}

// Waiting says what waits in the queue now.
func (q *Queue) Waiting() Waiting {
	q.mu.Lock()
	defer q.mu.Unlock()
	w := Waiting{Records: int64(q.count), Bytes: int64(q.bytes)}
	if q.count == 0 {
		return w
	}
	if len(q.items) > 0 {
		w.Since = q.items[0].at
	}
	for _, t := range q.flightAts {
		if w.Since.IsZero() || t.Before(w.Since) {
			w.Since = t
		}
	}
	return w
}

// Enabled reports true: the queue takes every record.
func (q *Queue) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }

// recordBytes is the size of a record as it is counted by the queue: what its keys and values weigh,
// and recordOverhead.
func recordBytes(r *sdklog.Record) int {
	n := recordOverhead
	r.WalkAttributes(func(kv attribute.KeyValue) bool {
		n += len(kv.Key) + 8
		switch kv.Value.Type() {
		case attribute.STRING:
			n += len(kv.Value.AsString())
		case attribute.STRINGSLICE:
			for _, s := range kv.Value.AsStringSlice() {
				n += len(s) + 4
			}
		default:
			n += 16
		}
		return true
	})
	if b := r.Body(); b.Type() == attribute.STRING {
		n += len(b.AsString())
	}
	return n
}

func (q *Queue) fullLocked(size int) bool {
	if q.count == 0 {
		return false // a record above the limits still gets its turn when nothing else waits
	}
	return q.bytes+size > q.o.maxBytes || q.count >= q.o.maxRecords
}

// notSentLocked counts n records of time t as not sent, for reason.
func (q *Queue) notSentLocked(n int, t time.Time, reason string) {
	if t.IsZero() {
		t = time.Now()
	}
	i := slices.Index(gapReasons, reason)
	g := &q.gaps[i]
	if g.count == 0 || t.Before(g.first) {
		g.first = t
	}
	if t.After(g.last) {
		g.last = t
	}
	g.count += int64(n)
	q.notSent += int64(n)
	q.notSentBy[i] += int64(n)
	q.addNotSent(int64(n), reason)
	q.cond.Broadcast()
}

// OnEmit puts the record into the queue. When the queue is full it waits, in the goroutine of the
// caller, up to the wait of the queue or until ctx ends for room; a record that still does not fit is
// counted as not sent and reported later as a Gap.
func (q *Queue) OnEmit(ctx context.Context, r *sdklog.Record) error {
	size := recordBytes(r)
	tok, ok := ctx.Value(gapKeyType{}).(*gapToken)
	bypass := ok && tok.q == q
	q.mu.Lock()
	defer q.mu.Unlock()
	var carried *Gap
	if bypass && !tok.taken {
		tok.taken = true
		g := tok.gap
		carried = &g
	}
	if q.closed {
		if carried != nil {
			q.giveBackLocked(*carried)
			return nil
		}
		q.notSentLocked(1, r.Timestamp(), GapShutdown)
		return nil
	}
	if !bypass && q.fullLocked(size) {
		deadline := time.Now().Add(q.o.wait)
		timer := time.AfterFunc(q.o.wait, func() { q.mu.Lock(); q.cond.Broadcast(); q.mu.Unlock() })
		// the wait ends when the context of the caller ends: the record is then counted as not sent
		stop := context.AfterFunc(ctx, func() { q.mu.Lock(); q.cond.Broadcast(); q.mu.Unlock() })
		for q.fullLocked(size) && !q.closed && time.Now().Before(deadline) && ctx.Err() == nil {
			q.cond.Wait()
		}
		stop()
		timer.Stop()
		if q.closed || q.fullLocked(size) {
			reason := GapQueueFull
			if q.closed {
				reason = GapShutdown
			}
			q.notSentLocked(1, r.Timestamp(), reason)
			return nil
		}
	}
	q.items = append(q.items, queued{rec: r.Clone(), size: size, at: q.o.now(), gap: carried})
	q.bytes += size
	q.count++
	q.cond.Broadcast()
	return nil
}

// gapIntervalLocked is the least time between two Gaps of reason i: the interval of the queue, longer
// after a Gap that was not sent (see giveBackLocked).
func (q *Queue) gapIntervalLocked(i int) time.Duration {
	if q.gapWait[i] > q.o.gapInterval {
		return q.gapWait[i]
	}
	return q.o.gapInterval
}

// giveBackLocked puts the numbers of a Gap that was not sent back into the reason they came from: the
// records were counted when they were first not sent, so the metric and NotSent are not raised again,
// and the record of the Gap is not counted as not sent. The next report of that reason waits twice as
// long as the last one, up to an hour (or the interval of the queue when that is longer).
func (q *Queue) giveBackLocked(g Gap) {
	i := slices.Index(gapReasons, g.Reason)
	if i < 0 || g.Count <= 0 {
		return
	}
	acc := &q.gaps[i]
	if acc.count == 0 || g.First.Before(acc.first) {
		acc.first = g.First
	}
	if acc.count == 0 || g.Last.After(acc.last) {
		acc.last = g.Last
	}
	acc.count += g.Count
	limit := max(time.Hour, q.o.gapInterval)
	w := 2 * q.gapIntervalLocked(i)
	if w > limit {
		w = limit
	}
	q.gapWait[i] = w
	q.lastGap[i] = time.Now()
	q.cond.Broadcast()
}

// nextGapLocked is the reason with something to report that is due, or else the one that is due first,
// and how long until it may be reported (zero or less: now). -1 when there is nothing to report.
func (q *Queue) nextGapLocked() (int, time.Duration) {
	best, bestWait := -1, time.Duration(0)
	for i := range q.gaps {
		if q.gaps[i].count == 0 {
			continue
		}
		wait := q.gapIntervalLocked(i) - time.Since(q.lastGap[i])
		if best < 0 || wait < bestWait {
			best, bestWait = i, wait
		}
	}
	return best, bestWait
}

// take waits for work: it returns a request (records up to the limits of a request), or the Gap to
// report, or neither when the queue is closed and empty.
// It is called only by the run loop, in the loop below: the queue holds no record and nothing is in
// flight (the loop sends one request at a time and releases it before it calls take again), and the
// queue is not closed. A Gap is therefore taken only when the queue is empty, and no limit is tested.
func (q *Queue) take() (batch []queued, gap *Gap) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed {
		i, wait := -1, time.Duration(0)
		if q.o.onGap != nil { // nobody to tell: the numbers stay, and Shutdown names them
			i, wait = q.nextGapLocked()
		}
		if i >= 0 && wait <= 0 {
			g := q.gaps[i]
			q.gaps[i] = gapAcc{}
			q.lastGap[i] = time.Now()
			return nil, &Gap{Count: g.count, First: g.first, Last: g.last, Reason: gapReasons[i], Writer: q.o.writer}
		}
		if i >= 0 {
			timer := time.AfterFunc(wait, func() { q.mu.Lock(); q.cond.Broadcast(); q.mu.Unlock() })
			q.cond.Wait()
			timer.Stop()
			continue
		}
		q.cond.Wait()
	}
	if len(q.items) == 0 {
		return nil, nil
	}
	n, bytes := 0, 0
	for n < len(q.items) && n < q.o.batchRecords {
		if n > 0 && bytes+q.items[n].size > q.o.requestBytes {
			break
		}
		bytes += q.items[n].size
		n++
	}
	batch = append([]queued(nil), q.items[:n]...)
	q.items = q.items[n:]
	if len(q.items) == 0 {
		q.items = nil
	}
	q.inflight += n
	for _, it := range batch {
		q.flightAts = append(q.flightAts, it.at)
	}
	return batch, nil
}

// release gives back the room of a request that was sent or counted as not sent.
func (q *Queue) release(batch []queued) {
	q.mu.Lock()
	for _, it := range batch {
		q.bytes -= it.size
	}
	q.count -= len(batch)
	q.inflight -= len(batch)
	for _, it := range batch {
		if i := slices.IndexFunc(q.flightAts, it.at.Equal); i >= 0 {
			q.flightAts = slices.Delete(q.flightAts, i, i+1)
		}
	}
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *Queue) dropBatch(batch []queued, reason string) {
	q.mu.Lock()
	for _, it := range batch {
		if it.gap != nil {
			// the record of a Gap: its numbers go back, it is not counted itself
			q.giveBackLocked(*it.gap)
			continue
		}
		q.notSentLocked(1, it.rec.Timestamp(), reason)
	}
	q.mu.Unlock()
	q.release(batch)
}

// gapsSent notes that the records of Gaps in a request were sent: the next report of their reasons
// waits the interval of the queue again.
func (q *Queue) gapsSent(batch []queued) {
	q.mu.Lock()
	for _, it := range batch {
		if it.gap != nil {
			if i := slices.Index(gapReasons, it.gap.Reason); i >= 0 {
				q.gapWait[i] = 0
			}
		}
	}
	q.mu.Unlock()
}

func (q *Queue) run() {
	defer close(q.done)
	for {
		batch, gap := q.take()
		if gap != nil {
			if q.o.onGap != nil {
				q.o.onGap(context.WithValue(context.Background(), gapKeyType{}, &gapToken{q: q, gap: *gap}), *gap)
			}
			continue
		}
		if batch == nil {
			return
		}
		q.send(batch)
	}
}

func (q *Queue) export(batch []queued) error {
	recs := make([]sdklog.Record, len(batch))
	for i := range batch {
		recs[i] = batch[i].rec
	}
	ctx, cancel := context.WithTimeout(q.abortCtx, q.o.exportTimeout)
	defer cancel()
	return q.exp.Export(ctx, recs)
}

// send resolves a request: it is sent, or repeated until it is, or (the receiver refused it) cut in
// two so that one refused record does not take the others with it, or counted as not sent. An answer
// that says "partly accepted" is never repeated and never cut (see classifyAnswer).
func (q *Queue) send(batch []queued) { q.sendFrom(batch, false) }

// sendFrom is send; late says that a request this one was cut from already passed the limit for
// answers that say nothing: its parts get one more try and are then cut again, so that the time spent
// on a request that is never taken is bounded.
func (q *Queue) sendFrom(batch []queued, late bool) {
	backoff := q.o.backoffMin
	var unknownSince time.Time
	for {
		err := q.export(batch)
		if err == nil {
			q.noteWorking()
			q.gapsSent(batch)
			q.release(batch)
			return
		}
		a := classifyAnswer(err)
		if (a.kind == answerRepeat || a.kind == answerUnknown) && q.o.final != nil && q.o.final(err) {
			a = answer{kind: answerFinal, size: refusedForSize(err)}
		}
		switch a.kind {
		case answerTaken:
			// the receiver took the request, the answer was not readable: sent, never repeated
			q.noteWorking()
			q.gapsSent(batch)
			q.release(batch)
			return
		case answerPartial:
			// the receiver took the request and refused the number of records it names: those are counted,
			// the request is released, never repeated and never cut. The answer does not say which records
			// were refused: when all of them were, the numbers of the Gaps in the request go back to the
			// queue; otherwise those records count as sent, and only records that are not Gaps are counted.
			n := a.rejected
			q.mu.Lock()
			if n >= int64(len(batch)) {
				for _, it := range batch {
					if it.gap != nil {
						q.giveBackLocked(*it.gap)
						continue
					}
					q.notSentLocked(1, it.rec.Timestamp(), GapRefused)
				}
			} else {
				for _, it := range batch {
					if n <= 0 {
						break
					}
					if it.gap != nil {
						continue
					}
					q.notSentLocked(1, it.rec.Timestamp(), GapRefused)
					n--
				}
			}
			q.mu.Unlock()
			q.noteWorking()
			if a.rejected < int64(len(batch)) {
				q.gapsSent(batch)
			}
			q.release(batch)
			return
		case answerUnknown:
			if unknownSince.IsZero() {
				unknownSince = time.Now()
			}
			if late || time.Since(unknownSince) >= q.o.unknownLimit {
				a = answer{kind: answerFinal, unknownLimit: true}
			}
		default:
			unknownSince = time.Time{}
		}
		if a.kind == answerFinal {
			if len(batch) > 1 {
				mid := len(batch) / 2
				q.sendFrom(batch[:mid], late || a.unknownLimit)
				q.sendFrom(batch[mid:], late || a.unknownLimit)
				return
			}
			reason := GapRefused
			if a.size {
				reason = GapTooLarge
			}
			q.dropBatch(batch, reason)
			return
		}
		// repeatable: a network fault, or an answer that says to try again, or one that says nothing
		q.noteFailed(err)
		q.mu.Lock()
		stop := q.abort
		q.mu.Unlock()
		if stop {
			q.dropBatch(batch, GapShutdown)
			return
		}
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-q.abortCtx.Done():
			timer.Stop()
		}
		if backoff *= 2; backoff > q.o.backoffMax {
			backoff = q.o.backoffMax
		}
	}
}

func (q *Queue) stateLogger() *slog.Logger {
	if q.o.logger != nil {
		return q.o.logger
	}
	return slog.Default()
}

// noteFailed is called for every try that the receiver did not answer: the first one after it worked
// writes a line, and one more at most every hour while it lasts. The line holds the class of the fault,
// a number and a time, never the error or a record.
func (q *Queue) noteFailed(err error) {
	if q.o.noStateLog {
		return
	}
	now := q.o.now()
	q.mu.Lock()
	say := false
	if !q.failing {
		q.failing, q.failSince, say = true, now, true
	} else if now.Sub(q.lastFail) >= stateLogEvery {
		say = true
	}
	if say {
		q.lastFail = now
	}
	waiting, since := q.count, q.failSince
	q.mu.Unlock()
	if say {
		q.stateLogger().Warn(QueueExportFailedMessage, "signal", "audit", "errorClass", errorClass(err), "waiting", waiting, "since", since)
	}
}

// noteWorking is called when the receiver took a request: if it could not be reached before, one line says so
// (at the level Warn, like the line of the fault).
func (q *Queue) noteWorking() {
	if q.o.noStateLog {
		return
	}
	q.mu.Lock()
	was, since, waiting := q.failing, q.failSince, q.count
	q.failing = false
	q.mu.Unlock()
	if was {
		q.stateLogger().Warn(QueueExportWorksMessage, "signal", "audit", "since", since, "waiting", waiting)
	}
}

// ForceFlush waits until everything that is in the queue was sent or counted, or ctx is done.
func (q *Queue) ForceFlush(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { q.mu.Lock(); q.cond.Broadcast(); q.mu.Unlock() })
	defer stop()
	q.mu.Lock()
	defer q.mu.Unlock()
	for (len(q.items) > 0 || q.inflight > 0) && ctx.Err() == nil {
		q.cond.Wait()
	}
	return ctx.Err()
}

// Shutdown sends what is in the queue (repeating what has to be repeated) until ctx is done; what is
// left is counted as not sent. It then shuts the exporter down.
func (q *Queue) Shutdown(ctx context.Context) error {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return nil
	}
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
	select {
	case <-q.done:
	case <-ctx.Done():
		q.mu.Lock()
		q.abort = true
		q.cond.Broadcast()
		q.mu.Unlock()
		q.abortCancel()
		<-q.done
	}
	q.abortCancel()
	if q.reg != nil {
		_ = q.reg.Unregister()
	}
	// one line for each reason that has something no Gap has reported: what was counted and not reported
	// before the Shutdown, and what the Shutdown itself could not send
	q.mu.Lock()
	var counts [4]int64
	for i := range q.gaps {
		counts[i] = q.gaps[i].count
	}
	q.mu.Unlock()
	l := q.o.logger
	if l == nil {
		l = slog.Default()
	}
	for i, reason := range gapReasons {
		if counts[i] > 0 {
			l.Warn(QueueShutdownMessage, "count", counts[i], "reason", reason, "metric", MetricQueueNotSent)
		}
	}
	return q.exp.Shutdown(ctx)
}
