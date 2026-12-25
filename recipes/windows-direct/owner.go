package direct

import (
	"net/netip"
	"strings"
)

const (
	ownerTCP = 6
	ownerUDP = 17

	tcpSynSent = 3
	tcpLastAck = 10
)

type Identity struct {
	PID           uint32
	Created       uint64
	NativePath    string
	SocketCreated uint64
}

type socketOwner struct {
	pid     uint32
	created uint64
}

type ownerRow struct {
	local, remote netip.AddrPort
	owner         socketOwner
	state         uint32
}

var resolveWindowsOwner func(Flow, []string) (Identity, bool)

func resolver(excluded []string) func(Flow) (Identity, bool) {
	paths := make([]string, 0, len(excluded))
	for _, path := range excluded {
		if isNativePath(path) {
			paths = append(paths, path)
		}
	}
	return func(flow Flow) (Identity, bool) {
		if resolveWindowsOwner == nil || len(paths) == 0 {
			return Identity{}, false
		}
		return resolveWindowsOwner(flow, paths)
	}
}

func socketOwnerFor(flow Flow, rows []ownerRow) (socketOwner, bool) {
	source := flow.Source.Addr().Unmap()
	destination := flow.Destination.Addr().Unmap()
	if !source.IsValid() || source.IsUnspecified() || flow.Source.Port() == 0 ||
		(flow.Protocol != ownerTCP && flow.Protocol != ownerUDP) {
		return socketOwner{}, false
	}

	var selected socketOwner
	var verified bool
	var families uint8
	for _, row := range rows {
		if row.local.Port() != flow.Source.Port() {
			continue
		}
		local := row.local.Addr().Unmap()
		wildcardIPv6 := false
		if flow.Protocol == ownerTCP {
			if row.state < tcpSynSent || row.state > tcpLastAck || local != source ||
				row.remote.Addr().Unmap() != destination || row.remote.Port() != flow.Destination.Port() {
				continue
			}
		} else if local != source {
			if !local.IsUnspecified() {
				continue
			}
			wildcardIPv6 = source.Is4() && local.Is6()
			if !wildcardIPv6 && source.Is4() != local.Is4() {
				continue
			}
		}
		family := uint8(1)
		if row.local.Addr().Is6() {
			family = 2
		}
		if families&family != 0 || row.owner.pid == 0 || row.owner.created == 0 ||
			(selected.pid != 0 && selected != row.owner) {
			return socketOwner{}, false
		}
		families |= family
		selected = row.owner
		verified = verified || !wildcardIPv6
	}
	return selected, verified
}

func olderParent(child, parent Identity) bool {
	return parent.PID != 0 && parent.PID != child.PID && parent.Created != 0 && parent.Created < child.Created
}

func isNativePath(path string) bool {
	const prefix = `\Device\`
	return len(path) > len(prefix) && strings.EqualFold(path[:len(prefix)], prefix) &&
		!strings.ContainsRune(path, 0)
}
