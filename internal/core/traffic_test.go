package core

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
)

func TestTrafficCountersTrackConnectionsAndFlows(t *testing.T) {
	var counters trafficCounters
	client, server := net.Pipe()
	defer server.Close()
	conn := counters.RoutedConnection(context.Background(), client, adapter.InboundContext{}, nil, nil)
	go func() {
		payload := make([]byte, 3)
		_, _ = io.ReadFull(server, payload)
		_, _ = server.Write([]byte("hello"))
	}()
	if _, err := conn.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 5)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatal(err)
	}
	if tx, rx := counters.Totals(); tx != 5 || rx != 3 {
		t.Fatalf("connection totals tx=%d rx=%d, want 5/3", tx, rx)
	}
	flow := counters.RoutedFlow(context.Background(), adapter.InboundContext{}, nil, nil)
	flow.CountForward(7)
	flow.CountReverse(11)
	if tx, rx := counters.Totals(); tx != 12 || rx != 14 {
		t.Fatalf("combined totals tx=%d rx=%d, want 12/14", tx, rx)
	}
	flow.CloseFlow(tun.FlowCloseFinished)
}
