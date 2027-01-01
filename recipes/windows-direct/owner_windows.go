package direct

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ipHelper = windows.NewLazySystemDLL("iphlpapi.dll")
var tcpTable = ipHelper.NewProc("GetExtendedTcpTable")
var udpTable = ipHelper.NewProc("GetExtendedUdpTable")
var comparePath = windows.NewLazySystemDLL("kernel32.dll").NewProc("CompareStringOrdinal")

func init() {
	ignored := []uint32{uint32(os.Getpid()), uint32(os.Getppid())}
	resolveWindowsOwner = func(flow Flow, excluded []string) (Identity, bool) {
		return resolveOwner(flow, excluded, ignored)
	}
}

var ownerTableBuffers = sync.Pool{New: func() any { return new([64 << 10]byte) }}

func extendedTable(buffer []byte, rowSize uint32, query func([]byte, *uint32) uintptr) ([]byte, bool) {
	for attempt := 0; attempt < 4; attempt++ {
		size := uint32(len(buffer))
		clear(buffer)
		status := query(buffer, &size)
		if status == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			if size <= uint32(len(buffer)) || size > 64<<20 {
				return nil, false
			}
			buffer = make([]byte, size)
			continue
		}
		if status != 0 || size < 8 || size > uint32(len(buffer)) {
			return nil, false
		}
		count := binary.LittleEndian.Uint32(buffer)
		if count > (size-8)/rowSize {
			return nil, false
		}
		return buffer[8 : 8+count*rowSize], true
	}
	return nil, false
}

func endpoint(data []byte, v6 bool) netip.AddrPort {
	if !v6 {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(data[:4])), binary.BigEndian.Uint16(data[4:6]))
	}
	address := netip.AddrFrom16([16]byte(data[:16]))
	scope := binary.LittleEndian.Uint32(data[16:20])
	if scope != 0 {
		address = address.WithZone(strconv.FormatUint(uint64(scope), 10))
	}
	return netip.AddrPortFrom(address, binary.BigEndian.Uint16(data[20:22]))
}

func readOwnerRows(flow Flow) ([]ownerRow, bool) {
	scratch := ownerTableBuffers.Get().(*[64 << 10]byte)
	defer ownerTableBuffers.Put(scratch)
	var rows []ownerRow
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		v6 := family == windows.AF_INET6
		if !v6 && !flow.Source.Addr().Unmap().Is4() {
			continue
		}
		proc, class, rowSize := udpTable, uint32(2), uint32(160)
		if v6 {
			rowSize = 176
		}
		if flow.Protocol == ownerTCP {
			proc, class, rowSize = tcpTable, 8, 160
			if v6 {
				rowSize = 192
			}
		}
		if proc.Find() != nil {
			return nil, false
		}
		data, ok := extendedTable(scratch[:], rowSize, func(buffer []byte, size *uint32) uintptr {
			status, _, _ := proc.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(size)), 0, uintptr(family), uintptr(class), 0)
			return status
		})
		if !ok {
			return nil, false
		}
		portOffset := 4
		if v6 {
			portOffset = 20
		} else if flow.Protocol == ownerTCP {
			portOffset = 8
		}
		for len(data) != 0 {
			item := data[:rowSize]
			data = data[rowSize:]
			if binary.BigEndian.Uint16(item[portOffset:]) != flow.Source.Port() {
				continue
			}
			entry := ownerRow{}
			switch {
			case flow.Protocol == ownerUDP && v6:
				entry.local = endpoint(item, true)
				entry.owner = socketOwner{binary.LittleEndian.Uint32(item[24:]), binary.LittleEndian.Uint64(item[32:])}
			case flow.Protocol == ownerUDP:
				entry.local = endpoint(item, false)
				entry.owner = socketOwner{binary.LittleEndian.Uint32(item[8:]), binary.LittleEndian.Uint64(item[16:])}
			case v6:
				entry.local = endpoint(item, true)
				entry.remote = endpoint(item[24:], true)
				entry.state = binary.LittleEndian.Uint32(item[48:])
				entry.owner = socketOwner{binary.LittleEndian.Uint32(item[52:]), binary.LittleEndian.Uint64(item[56:])}
			default:
				entry.local = endpoint(item[4:], false)
				entry.remote = endpoint(item[12:], false)
				entry.state = binary.LittleEndian.Uint32(item)
				entry.owner = socketOwner{binary.LittleEndian.Uint32(item[20:]), binary.LittleEndian.Uint64(item[24:])}
			}
			rows = append(rows, entry)
		}
	}
	return rows, true
}

type process struct {
	Identity
	handle windows.Handle
}

func (p process) alive() bool {
	result, err := windows.WaitForSingleObject(p.handle, 0)
	return err == nil && result == uint32(windows.WAIT_TIMEOUT)
}

func filetime(value windows.Filetime) uint64 {
	return uint64(value.HighDateTime)<<32 | uint64(value.LowDateTime)
}

func openProcess(pid uint32) (process, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return process{}, err
	}
	p := process{Identity: Identity{PID: pid}, handle: handle}
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &creation, &exit, &kernel, &user); err != nil {
		windows.CloseHandle(handle)
		return process{}, err
	}
	p.Created = filetime(creation)
	var shortPath [512]uint16
	buffer := shortPath[:]
	size := uint32(len(buffer))
	err = windows.QueryFullProcessImageName(handle, 1, &buffer[0], &size)
	if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		buffer = make([]uint16, 32768)
		size = uint32(len(buffer))
		err = windows.QueryFullProcessImageName(handle, 1, &buffer[0], &size)
	}
	if err != nil {
		windows.CloseHandle(handle)
		return process{}, err
	}
	if size == 0 || size >= uint32(len(buffer)) {
		windows.CloseHandle(handle)
		return process{}, os.ErrPermission
	}
	p.NativePath = windows.UTF16ToString(buffer[:size])
	if !p.alive() || !isNativePath(p.NativePath) {
		windows.CloseHandle(handle)
		return process{}, os.ErrPermission
	}
	return p, nil
}

func snapshotParents() (map[uint32]uint32, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snapshot)
	parents := make(map[uint32]uint32)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		parents[entry.ProcessID] = entry.ParentProcessID
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return parents, nil
}

func livePID(pid uint32, ignored []uint32) bool {
	if pid <= 4 {
		return false
	}
	for _, item := range ignored {
		if pid == item {
			return false
		}
	}
	return true
}

func pathExcluded(path string, excluded []string) bool {
	if comparePath.Find() != nil {
		return false
	}
	pathUTF16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	for _, item := range excluded {
		itemUTF16, err := windows.UTF16PtrFromString(item)
		if err != nil {
			continue
		}
		result, _, _ := comparePath.Call(uintptr(unsafe.Pointer(pathUTF16)), ^uintptr(0), uintptr(unsafe.Pointer(itemUTF16)), ^uintptr(0), 1)
		if result == 2 {
			return true
		}
	}
	return false
}

func lookupSocket(flow Flow) (socketOwner, bool) {
	rows, ok := readOwnerRows(flow)
	if !ok {
		return socketOwner{}, false
	}
	return socketOwnerFor(flow, rows)
}

func resolveOwner(flow Flow, excluded []string, ignored []uint32) (Identity, bool) {
	if (flow.Protocol != ownerTCP && flow.Protocol != ownerUDP) || !flow.Source.IsValid() {
		return Identity{}, false
	}
	var stamp windows.Filetime
	windows.GetSystemTimePreciseAsFileTime(&stamp)
	binding, ok := lookupSocket(flow)
	if !ok || !livePID(binding.pid, ignored) || binding.created > filetime(stamp) {
		return Identity{}, false
	}
	owner, err := openProcess(binding.pid)
	if err != nil {
		return Identity{}, false
	}
	defer windows.CloseHandle(owner.handle)
	if owner.Created == 0 || owner.Created > binding.created {
		return Identity{}, false
	}

	var ancestors []process
	defer func() {
		for _, p := range ancestors {
			windows.CloseHandle(p.handle)
		}
	}()
	selected := pathExcluded(owner.NativePath, excluded)
	if !selected {
		parents, err := snapshotParents()
		if err != nil {
			return Identity{}, false
		}
		child := owner
		for {
			parentPID, known := parents[child.PID]
			if !known || len(ancestors) == 32 {
				return Identity{}, false
			}
			if !livePID(parentPID, ignored) {
				break
			}
			parent, err := openProcess(parentPID)
			if err != nil {
				return Identity{}, false
			}
			ancestors = append(ancestors, parent)
			if !olderParent(child.Identity, parent.Identity) {
				return Identity{}, false
			}
			if pathExcluded(parent.NativePath, excluded) {
				selected = true
				break
			}
			child = parent
		}
	}
	current, ok := lookupSocket(flow)
	if !ok || current != binding || !owner.alive() {
		return Identity{}, false
	}
	for _, ancestor := range ancestors {
		if !ancestor.alive() {
			return Identity{}, false
		}
	}
	owner.SocketCreated = binding.created
	return owner.Identity, selected
}
