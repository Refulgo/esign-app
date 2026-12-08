package services

import (
	"context"
	"sync"
)

// jobs are a service's long-running jobs, one per document at a time,
// each cancellable (text recognition, compression).
type jobs struct {
	mu      sync.Mutex
	cancels map[string]context.CancelFunc
}

// start begins docID's job: its context and done, to call when it ends;
// false when one is running already.
func (j *jobs) start(docID string) (context.Context, func(), bool) {
	ctx, cancel := context.WithCancel(context.Background())
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cancels[docID] != nil {
		cancel()
		return nil, nil, false
	}
	if j.cancels == nil {
		j.cancels = map[string]context.CancelFunc{}
	}
	j.cancels[docID] = cancel
	return ctx, func() {
		j.mu.Lock()
		delete(j.cancels, docID)
		j.mu.Unlock()
		cancel()
	}, true
}

// cancel stops docID's job, if one runs.
func (j *jobs) cancel(docID string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if c := j.cancels[docID]; c != nil {
		c()
	}
}
