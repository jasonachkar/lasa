package fleet

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestEnrollmentNeverErasesPriorHistoryOrCrossesScope(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		id, scope string
		ttl       time.Duration
	}{
		{"router", "lab", time.Hour}, {"other", "another", time.Hour}, {"other", "lab", 0}, {"other", "lab", -time.Hour}, {"other", "lab", 400 * 24 * time.Hour},
	} {
		st := queueFixture(t, now)
		if err := st.RecordAssessment("router", "FAIL", now); err != nil {
			t.Fatal(err)
		}
		if err := st.Enroll(tc.id, netsec.AssetRouter, tc.scope, "fixture", "", tc.ttl, now.Add(time.Minute)); err == nil || st.Devices[0].LastVerdict != "FAIL" {
			t.Errorf("allowed duplicate, wrong organization or unsafe expiry for %s %s %s", tc.id, tc.scope, tc.ttl)
		}
	}
	st := queueFixture(t, now)
	if err := st.Rotate("router", "fixture", now.Add(time.Hour)); err == nil {
		t.Error("rotation kept existing token")
	}
	if err := st.Rotate("router", "other", now.Add(48*time.Hour)); err == nil {
		t.Error("expired credential rotated as active")
	}
	if err := st.RecordAssessment("router", "FAIL", now); err != nil {
		t.Fatal(err)
	}
	if err := st.Revoke("router", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.Enroll("router", netsec.AssetRouter, "lab", "fixture", "", time.Hour, now.Add(2*time.Hour)); err == nil || st.Devices[0].LastVerdict != "FAIL" {
		t.Error("reused a revoked credential or lost prior verdict")
	}
}

func TestEnrollmentScopeValidatedOnLoad(t *testing.T) {
	st := queueFixture(t, time.Now().UTC())
	st.Devices[0].Scope = "another"
	if err := validateState(st); err == nil {
		t.Error("registry accepted out-of-scope enrollment")
	}
}

func TestReservationExpiresAndCanBeRevokedBeforeRenewal(t *testing.T) {
	at := time.Now().UTC()
	for _, expire := range []bool{true, false} {
		st := queueFixture(t, at)
		now := at.Add(time.Hour)
		if err := st.Revoke("router", now); err != nil {
			t.Fatal(err)
		}
		inv := Invitation{AssetID: "router", Class: netsec.AssetRouter, Scope: "lab", CreatedAt: now, ExpiresAt: now.Add(time.Hour), Fingerprint: FingerprintCredential("reserved")}
		if err := st.reserve(inv); err != nil {
			t.Fatal(err)
		}
		if expire {
			now = inv.ExpiresAt
		} else if err := st.Revoke("router", now); err != nil {
			t.Fatal(err)
		}
		if err := st.Register("router", inv.Class, "lab", "different", "", time.Hour, now, nil, inv.Fingerprint); err == nil {
			t.Error("expired or revoked invitation accepted")
		}
	}
}

func TestInvitationOnlyRedeemedOnceAcrossConcurrentRegistrations(t *testing.T) {
	path := registry(t)
	at := time.Now().UTC()
	inv := Invitation{AssetID: "router", Class: netsec.AssetRouter, Scope: "lab", CreatedAt: at, ExpiresAt: at.Add(time.Hour), Fingerprint: FingerprintCredential("once")}
	updateFixture(t, path, func(st *State) error { return st.reserve(inv) })
	attempts := make(chan error, 4)
	for range 4 {
		go func() {
			attempts <- Update(t.Context(), path, func(st *State) error {
				return st.Register(inv.AssetID, inv.Class, inv.Scope, "other", "", time.Hour, at, nil, inv.Fingerprint)
			})
		}()
	}
	count := 0
	for range 4 {
		if <-attempts == nil {
			count++
		}
	}
	if count != 1 || len(loadFixture(t, path).Invitations) != 0 {
		t.Fatal("invitation was not consumed exactly once")
	}
}
