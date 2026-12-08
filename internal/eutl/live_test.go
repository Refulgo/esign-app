package eutl

import (
	"context"
	"os"
	"testing"
)

// TestLive fetches every list from the network. Opt in with RDSESIGN_LIVE=1.
func TestLive(t *testing.T) {
	if os.Getenv("RDSESIGN_LIVE") == "" {
		t.Skip("set RDSESIGN_LIVE=1 to fetch the EU lists")
	}
	snap, err := (&Fetcher{}).Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range snap.Lists {
		t.Logf("%s %d %s", l.Country, len(l.Services), l.Error)
	}
}
