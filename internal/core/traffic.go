package core

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// TrafficStats reports cumulative bytes routed by the unified core since the
// daemon started. It is independent of which optional tunnel is connected.
type TrafficStats struct {
	TxBytes int64
	RxBytes int64
}

type trafficCounters struct {
	tx atomic.Int64
	rx atomic.Int64
}

var _ adapter.ConnectionTracker = (*trafficCounters)(nil)

func (t *trafficCounters) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	return bufio.NewInt64CounterConn(conn, []*atomic.Int64{&t.tx}, []*atomic.Int64{&t.rx})
}

func (t *trafficCounters) RoutedPacketConnection(_ context.Context, conn N.PacketConn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	return bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{&t.tx}, nil, []*atomic.Int64{&t.rx}, nil)
}

func (t *trafficCounters) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	return &trafficFlowTracker{tx: &t.tx, rx: &t.rx}
}

func (t *trafficCounters) Totals() (tx, rx int64) {
	return t.tx.Load(), t.rx.Load()
}

type trafficFlowTracker struct {
	tx *atomic.Int64
	rx *atomic.Int64
}

var _ tun.FlowTracker = (*trafficFlowTracker)(nil)

func (t *trafficFlowTracker) AttachFlow(tun.FlowHandle)     {}
func (t *trafficFlowTracker) CountForward(n int)            { t.tx.Add(int64(n)) }
func (t *trafficFlowTracker) CountReverse(n int)            { t.rx.Add(int64(n)) }
func (t *trafficFlowTracker) FlowEstablished()              {}
func (t *trafficFlowTracker) CloseFlow(tun.FlowCloseReason) {}
