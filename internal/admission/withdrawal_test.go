package admission

import (
	"testing"
	"time"
)

// Everything registered with a code ends when this number moves, for every
// circle on the box, so it may move only when a live code was really taken away.
func TestOnlyTakingALiveCredentialAwayCountsAsAWithdrawal(t *testing.T) {
	now := time.Now().UTC()
	credential := func(id string, left time.Duration) Credential {
		return Credential{ID: id, Terms: Terms{NotAfter: now.Add(left)}}
	}
	a, b := credential("a", 24*time.Hour), credential("b", 24*time.Hour)

	for _, tc := range []struct {
		name string
		from []Credential
		to   []Credential
		want uint64
	}{
		{"the first load", nil, []Credential{a, b}, 0},
		{"the same file again", []Credential{a, b}, []Credential{a, b}, 0},
		{"one added", []Credential{a}, []Credential{a, b}, 0},
		{"one renewed", []Credential{a}, []Credential{credential("a", 48*time.Hour)}, 0},
		{"one removed", []Credential{a, b}, []Credential{a}, 1},
		{"one shortened", []Credential{a, b}, []Credential{a, credential("b", time.Hour)}, 1},
		{"both removed at once", []Credential{a, b}, nil, 1},
		{"one that had run out, removed", []Credential{a, credential("b", -time.Minute)}, []Credential{a}, 0},
	} {
		store := NewStore()
		store.Replace(tc.from)
		store.Replace(tc.to)
		if got := store.Withdrawals(); got != tc.want {
			t.Errorf("%s: %d withdrawals, want %d", tc.name, got, tc.want)
		}
	}
}

func TestAGrantCarriesTheCountItWasResolvedAt(t *testing.T) {
	now := time.Now().UTC()
	a := Credential{ID: "a", Terms: Terms{NotAfter: now.Add(time.Hour)}}
	b := Credential{ID: "b", Terms: Terms{NotAfter: now.Add(time.Hour)}}
	store := NewStore()
	store.Replace([]Credential{a, b})
	before, err := store.Lookup("a", now)
	if err != nil {
		t.Fatal(err)
	}
	store.Replace([]Credential{a})
	after, err := store.Lookup("a", now)
	if err != nil {
		t.Fatal(err)
	}
	if before.Withdrawals == after.Withdrawals || after.Withdrawals != store.Withdrawals() {
		t.Fatalf("before %d, after %d, store %d", before.Withdrawals, after.Withdrawals, store.Withdrawals())
	}
}
