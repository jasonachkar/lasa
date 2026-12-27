package netsec

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"time"
)

const (
	PassiveHistoryBytes  = 2 << 20
	passiveHistorySchema = "lasa.discovery-history/v1"
	historyRetention     = 30 * 24 * time.Hour
)

type passivePeriod struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

type passiveHistory struct {
	Schema  string                   `json:"schema"`
	Seed    []byte                   `json:"seed"`
	At      time.Time                `json:"at"`
	Periods map[string]passivePeriod `json:"periods"`
}

func (h *passiveHistory) key(a Asset) string {
	// IP reuse does not imply continuity. The local seed prevents correlating
	// the same interface/MAC pair between separately initialized histories.
	if a.EvidenceSource != "passive_neighbor" || len(a.Interfaces) != 1 || a.Interfaces[0].Name == "" || a.Interfaces[0].MAC == "" {
		return ""
	}
	mac := hmac.New(sha256.New, h.Seed)
	mac.Write([]byte(discoveryKey(a)))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// UpdatePassiveHistory merges only observation windows. No authorization,
// addresses, device configuration, assessment or connection enters the file.
func UpdatePassiveHistory(raw []byte, next Environment) (Environment, []byte, error) {
	bad := errors.New("invalid, oversized or out-of-order passive observation history")
	at := next.GeneratedAt
	if next.Mode != ModeLocalPassive || at.IsZero() || len(raw) > PassiveHistoryBytes {
		return Environment{}, nil, bad
	}
	var h passiveHistory
	if raw == nil {
		h = passiveHistory{Schema: passiveHistorySchema, Seed: make([]byte, 32), Periods: make(map[string]passivePeriod)}
		if _, err := rand.Read(h.Seed); err != nil {
			return Environment{}, nil, err
		}
	} else {
		if err := jsonv2.Unmarshal(raw, &h, jsonv2.RejectUnknownMembers(true)); err != nil || h.Schema != passiveHistorySchema || len(h.Seed) != 32 || h.Periods == nil || len(h.Periods) > MaxTopologyAssets || h.At.IsZero() || h.At.After(at) {
			return Environment{}, nil, bad
		}
	}
	var prior Environment
	current := map[string]Asset{}
	for _, a := range next.Assets {
		if k := h.key(a); k != "" {
			current[k] = a
		}
	}
	var retained []string
	for k, period := range h.Periods {
		if data, err := hex.DecodeString(k); err != nil || len(data) != 16 || hex.EncodeToString(data) != k || period.First.IsZero() || period.Last.Before(period.First) || period.Last.After(h.At) {
			return Environment{}, nil, bad
		}
		if at.Sub(period.Last) > historyRetention {
			delete(h.Periods, k)
			continue
		}
		if a, found := current[k]; found {
			a.FirstObserved, a.LastObserved = period.First, period.Last
			prior.Assets = append(prior.Assets, a)
		} else {
			retained = append(retained, k)
		}
	}
	slices.SortFunc(retained, func(a, b string) int {
		return cmp.Or(h.Periods[b].Last.Compare(h.Periods[a].Last), cmp.Compare(a, b))
	})
	for i, k := range retained {
		if i+len(next.Assets) >= MaxTopologyAssets {
			next.Truncated = true
			next.TruncationReason = "Passive inventory retention limit reached."
			delete(h.Periods, k)
			continue
		}
		period := h.Periods[k]
		prior.Assets = append(prior.Assets, Asset{ID: "history:" + k, Class: AssetUnmanaged, EvidenceSource: "passive_neighbor", FirstObserved: period.First, LastObserved: period.Last})
	}
	out := MergeDiscovery(prior, next, at)
	for _, a := range out.Assets {
		if k := h.key(a); k != "" {
			h.Periods[k] = passivePeriod{First: a.FirstObserved, Last: a.LastObserved}
		}
	}
	h.At = at
	data, err := json.Marshal(h)
	if err != nil || len(data) > PassiveHistoryBytes {
		return Environment{}, nil, bad
	}
	return out, data, nil
}
