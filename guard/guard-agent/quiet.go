package main

import (
	"log"
	"sync"
	"time"
)

// quiet writes the same complaint once an hour at most, so the agent never
// fills the log it reads.
type quiet struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func newQuiet() *quiet { return &quiet{last: map[string]time.Time{}} }

func (q *quiet) say(what, text string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if time.Since(q.last[what]) < time.Hour {
		return
	}
	q.last[what] = time.Now()
	log.Print("guard-agent: ", text)
}
