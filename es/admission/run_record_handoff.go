package admission

import (
	"context"
	"log"
	"sync"

	"execution-substrate/es/controlstate"
)

// runHandoffs stores how the handoffs of runs went, beside the requests that
// find it out. However long such a write takes, it keeps no submitter from the
// ID of a run that Nomad has confirmed, and it holds up none of Status, Logs,
// Result and Cancel. What else needs the installation database can wait for it:
// the health check, and the decision of every other request. Until ES knows
// that a handoff is stored, it takes the handoff as not confirmed.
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
