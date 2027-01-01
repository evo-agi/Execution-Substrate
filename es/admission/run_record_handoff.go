package admission

import (
	"context"
	"log"
	"sync"

	"execution-substrate/es/controlstate"
)

// runHandoffs stores how the handoffs of runs went, beside the requests that
// find it out: a disk that hangs, or a caller whose requests keep the database
// busy, then keeps no submitter from the ID of a run that Nomad has confirmed
// and holds up no answer about one. Until a handoff is stored, and for good when it
// never is, the record says "not confirmed", and ES asks Nomad for that run.
type runHandoffs struct {
	mu sync.Mutex
	// waiting has the ID of each run whose handoff is being stored.
	waiting map[string]bool
}

// store has the handoff of the run stored in runs and does not wait for it. A
// run whose handoff is being stored already needs no second write.
func (h *runHandoffs) store(runs controlstate.RunRecords, runID string, handoff controlstate.RunHandoff) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.waiting[runID] {
		return
	}
	if h.waiting == nil {
		h.waiting = map[string]bool{}
	}
	h.waiting[runID] = true
	go func() {
		if err := runs.SetHandoff(context.Background(), runID, handoff); err != nil {
			log.Printf("es run record: ES could not store how the handoff of run %s went: %v", runID, err)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.waiting, runID)
	}()
}
