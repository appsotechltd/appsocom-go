package guard

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"time"
)

// Whom to turn away comes with each answer to a batch: the whole list, or
// nothing when the owner didn't choose this. Each one ends by itself.

type refusal struct {
	who   netip.Prefix
	until time.Time
}

const (
	mostRefused    = 500
	longestRefusal = 26 * time.Hour
)

func (g *Guard) takeRefused(body []byte) {
	var said struct {
		Refuse *[]struct {
			Range string `json:"range"`
			Until int64  `json:"until"`
		} `json:"refuse"`
	}
	if json.Unmarshal(body, &said) != nil || said.Refuse == nil {
		return // an older Guard says nothing about it
	}
	now := time.Now()
	list := []refusal{}
	for _, r := range *said.Refuse {
		if len(list) == mostRefused {
			break
		}
		p, err := prefix(r.Range)
		until := time.UnixMilli(r.Until)
		// One address, or one customer's /64: nothing wider can come from Guard, so nothing wider is obeyed.
		if err != nil || until.After(now.Add(longestRefusal)) || p.Addr().Is4() && p.Bits() != 32 || p.Addr().Is6() && p.Bits() < 64 {
			continue
		}
		list = append(list, refusal{p, until})
	}
	g.refused.Store(&list)
}

func (g *Guard) isRefused(ip string) bool {
	list := g.refused.Load()
	if list == nil || len(*list) == 0 || ip == "" {
		return false
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	now := time.Now()
	for _, r := range *list {
		if r.until.After(now) && r.who.Contains(a) {
			return true
		}
	}
	return false
}

func turnAway(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte("This address is stopped for a while, because of what came from it. If this is a mistake, contact the website's owner.\n"))
}
