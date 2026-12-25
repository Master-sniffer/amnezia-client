package direct

import (
	"net/netip"
	"testing"
)

func ownerAddr(value string) netip.AddrPort {
	return netip.MustParseAddrPort(value)
}

func TestOwnerSocketIdentity(t *testing.T) {
	flow := Flow{Source: ownerAddr("192.0.2.1:12345"), Destination: ownerAddr("198.51.100.1:443"), Protocol: ownerUDP}
	first := socketOwner{pid: 21, created: 100}
	later := socketOwner{pid: 21, created: 101}
	native := ownerRow{local: ownerAddr("192.0.2.1:12345"), owner: first}
	mapped := ownerRow{local: ownerAddr("[::ffff:192.0.2.1]:12345"), owner: first}
	wildcard := ownerRow{local: ownerAddr("[::]:12345"), owner: first}
	otherPID := ownerRow{local: wildcard.local, owner: socketOwner{pid: 22, created: 100}}
	reused := ownerRow{local: wildcard.local, owner: later}
	tests := []struct {
		name string
		rows []ownerRow
		want socketOwner
	}{
		{"native", []ownerRow{native}, first},
		{"mapped", []ownerRow{mapped}, first},
		{"dual entry", []ownerRow{wildcard, native}, first},
		{"v6 wildcard alone", []ownerRow{wildcard}, socketOwner{}},
		{"different PID", []ownerRow{native, otherPID}, socketOwner{}},
		{"different socket generation", []ownerRow{native, reused}, socketOwner{}},
		{"duplicate same family", []ownerRow{native, native}, socketOwner{}},
		{"same PID on a replacement socket", []ownerRow{{local: native.local, owner: later}}, later},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := socketOwnerFor(flow, test.rows)
			if test.want.pid == 0 {
				if ok {
					t.Fatalf("unexpectedly resolved %+v", got)
				}
			} else if !ok || got != test.want {
				t.Fatalf("got %+v, %v; want %+v", got, ok, test.want)
			}
		})
	}
}

func TestOwnerTCPExactTuple(t *testing.T) {
	flow := Flow{Source: ownerAddr("[2001:db8::1]:12345"), Destination: ownerAddr("[2001:db8::2]:443"), Protocol: ownerTCP}
	first := socketOwner{pid: 21, created: 100}
	fresh := ownerRow{local: flow.Source, remote: flow.Destination, owner: first, state: 5}
	closing := ownerRow{local: flow.Source, remote: flow.Destination, owner: socketOwner{pid: 22, created: 100}, state: 11}
	other := ownerRow{local: flow.Source, remote: ownerAddr("[2001:db8::3]:443"), owner: socketOwner{pid: 23, created: 100}, state: 5}
	if got, ok := socketOwnerFor(flow, []ownerRow{fresh, closing, other}); !ok || got != first {
		t.Fatalf("got %+v, %v; want %+v", got, ok, first)
	}
	fresh.state = 7
	if got, ok := socketOwnerFor(flow, []ownerRow{fresh}); !ok || got != first {
		t.Fatal("FIN_WAIT2 should retain the verified owner for the TCP reply")
	}
}

func TestOwnerParentCreation(t *testing.T) {
	child := Identity{PID: 42, Created: 120}
	if !olderParent(child, Identity{PID: 40, Created: 110}) ||
		olderParent(child, Identity{PID: 40, Created: 125}) ||
		olderParent(child, Identity{PID: 40, Created: 120}) ||
		olderParent(child, child) {
		t.Fatal("unsafe parent generation accepted")
	}
}
