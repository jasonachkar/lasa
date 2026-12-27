package deviceprovider

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const maxUniFiItems = 32

// These structs intentionally omit wireless keys, names, addresses and SSIDs.
// An inventory response never grants permission to enter any returned site.
type broadcast struct {
	ID       string `json:"id"`
	Enabled  *bool  `json:"enabled"`
	Security struct {
		Type string `json:"type"`
	} `json:"securityConfiguration"`
	Network struct {
		Type string `json:"type"`
		ID   string `json:"networkId"`
	} `json:"network"`
	Isolation *bool `json:"clientIsolationEnabled"`
	Hotspot   *struct {
		Type string `json:"type"`
	} `json:"hotspotConfiguration"`
}

type broadcastsPage struct {
	Offset *int        `json:"offset"`
	Count  *int        `json:"count"`
	Total  *int        `json:"totalCount"`
	Data   []broadcast `json:"data"`
}

func (p UniFi) Collect(ctx context.Context, t Target) (Result, error) {
	ctx, cancel, t := beginRead(ctx, t)
	defer cancel()
	if err := p.Authorize(t); err != nil {
		return Result{}, err
	}
	token, err := credentialFromEnv(t.CredentialEnv)
	if err != nil {
		return Result{}, err
	}
	header := http.Header{}
	header.Set("X-API-KEY", token)
	prefix, raw, err := unifiGET(ctx, t, header, "/info")
	if err != nil {
		return Result{}, err
	}
	var info struct {
		Version string `json:"applicationVersion"`
	}
	if json.Unmarshal(raw, &info) != nil || !inventoryVersion.MatchString(info.Version) {
		return Result{}, errors.New("unsupported UniFi application response")
	}
	now := time.Now().UTC()
	res := Result{ProviderID: p.ID(), AssetID: t.AssetID, CollectedAt: now, Observations: map[string]string{"version": info.Version},
		Evidence:    []domain.EvidenceRecord{evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.inventory.api_reachable", true, now, domain.SourceIntegration)},
		Limitations: []string{"Site configuration does not establish enforcement by individual access points."},
	}
	if t.SiteID == "" {
		res.Limitations = append(res.Limitations, "Only controller information was authorized. Specify a site to read its wireless policy.")
		return finishRead(ctx, res)
	}
	base := prefix + "/sites/" + t.SiteID
	networks := map[string]bool{}
	broadcasts, ok := readUniFiBroadcasts(ctx, t, header, base)
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	if !ok {
		res.Limitations = append(res.Limitations, "Wireless inventory exceeded the site limit or returned incomplete or conflicting data.")
		return finishRead(ctx, res)
	}
	res.Observations["broadcast_count"] = strconv.Itoa(len(broadcasts))
	active, weak, securityGap := false, false, false
	guest, unisolated, isolationGap := false, false, false
	for _, b := range broadcasts {
		if !*b.Enabled {
			continue
		}
		active = true
		switch b.Security.Type {
		case "WPA3_PERSONAL", "WPA3_ENTERPRISE", "WPA2_ENTERPRISE", "WPA2_WPA3_ENTERPRISE":
		case "OPEN", "WEP", "WPA2_PERSONAL", "WPA2_WPA3_PERSONAL":
			weak = true
		default:
			securityGap = true
		}
		if b.Hotspot == nil {
			continue
		}
		if b.Hotspot.Type == "" {
			isolationGap = true
			continue
		}
		guest = true
		if b.Isolation == nil {
			isolationGap = true
			continue
		}
		if !*b.Isolation {
			unisolated = true
			continue
		}
		id := b.Network.ID
		if b.Network.Type != "SPECIFIC" || !unifiUUID(id) {
			isolationGap = true
			continue
		}
		isolated, ok := networks[id]
		if !ok {
			raw, err := getJSON(ctx, t, base+"/networks/"+id, header)
			var n struct {
				ID       string `json:"id"`
				Enabled  *bool  `json:"enabled"`
				Isolated *bool  `json:"isolationEnabled"`
			}
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			if err != nil || json.Unmarshal(raw, &n) != nil || n.ID != id || n.Enabled == nil || !*n.Enabled || n.Isolated == nil {
				isolationGap = true
				continue
			}
			isolated = *n.Isolated
			networks[id] = isolated
		}
		if !isolated {
			unisolated = true
		}
	}
	if active && (weak || !securityGap) {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.wifi.strong_security", !weak, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "No complete active wireless security configuration was available.")
	}
	if guest && (unisolated || !isolationGap) {
		res.Evidence = append(res.Evidence, evidenceRecord(t.AssetID, p.ID(), t.Scope, "dev.guest.isolated", !unisolated, now, domain.SourceIntegration))
	} else {
		res.Limitations = append(res.Limitations, "Guest network isolation could not be determined.")
	}
	return finishRead(ctx, res)
}

func readUniFiBroadcasts(ctx context.Context, t Target, h http.Header, base string) ([]broadcast, bool) {
	path := base + "/wifi/broadcasts"
	var items []broadcast
	total := -1
	seen := map[string]bool{}
	for len(items) != total {
		data, err := getJSON(ctx, t, fmt.Sprintf("%s?offset=%d&limit=%d", path, len(items), maxUniFiItems), h)
		var page broadcastsPage
		if err != nil || json.Unmarshal(data, &page) != nil || page.Count == nil || page.Offset == nil || page.Total == nil || page.Data == nil ||
			*page.Offset != len(items) || *page.Count != len(page.Data) || *page.Total > maxUniFiItems || *page.Total < len(items)+len(page.Data) ||
			(total >= 0 && total != *page.Total) || len(page.Data) == 0 && *page.Total > 0 {
			return nil, false
		}
		total = *page.Total
		for _, b := range page.Data {
			if !unifiUUID(b.ID) || seen[b.ID] || b.Enabled == nil {
				return nil, false
			}
			seen[b.ID] = true
			items = append(items, b)
		}
	}
	for i, b := range items {
		if !*b.Enabled {
			continue
		}
		data, err := getJSON(ctx, t, path+"/"+b.ID, h)
		var detail broadcast
		if err != nil || json.Unmarshal(data, &detail) != nil || detail.ID != b.ID || detail.Enabled == nil || !*detail.Enabled ||
			b.Security.Type != "" && b.Security.Type != detail.Security.Type ||
			b.Network.ID != "" && b.Network.ID != detail.Network.ID ||
			b.Network.Type != "" && detail.Network.Type != "" && b.Network.Type != detail.Network.Type {
			return nil, false
		}
		items[i] = detail
	}
	return items, true
}

func unifiGET(ctx context.Context, t Target, header http.Header, suffix string) (string, []byte, error) {
	var firstErr error
	for _, prefix := range []string{"/proxy/network/integration/v1", "/v1"} {
		raw, err := getJSON(ctx, t, prefix+suffix, header)
		if err == nil {
			return prefix, raw, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return "", nil, firstErr
}

func unifiUUID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i, c := range v {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}
