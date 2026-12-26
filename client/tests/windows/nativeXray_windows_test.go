package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"amnezia.local/windows-probes/testsupport/http3probe"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
)

type child struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

func launch(t *testing.T, binary, directory string, args ...string) *child {
	t.Helper()
	return startChild(t, exec.Command(binary, args...), directory)
}

func startChild(t *testing.T, cmd *exec.Cmd, directory string) *child {
	t.Helper()
	cmd.Dir = directory
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", filepath.Base(cmd.Path), err)
	}
	p := &child{cmd: cmd, done: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(p.stop)
	return p
}

func launchXrayClient(t *testing.T, xray, directory, config string) *child {
	t.Helper()
	if os.Getenv("AMNEZIA_XRAY_DLL") == "" {
		return launch(t, xray, directory, "run", "-config", config)
	}
	script, err := filepath.Abs("testdata/xrayDLLClient.py")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(input(t, "AMNEZIA_XRAY_PYTHON"), "-I", "-S", script, input(t, "AMNEZIA_XRAY_DLL"), config)
	control, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	p := startChild(t, cmd, directory)
	t.Cleanup(func() {
		control.Close()
		select {
		case <-p.done:
			if p.err != nil {
				t.Errorf("installed Xray DLL helper exited: %v", p.err)
			}
		case <-time.After(5 * time.Second):
			t.Error("installed Xray DLL did not stop after closing its control pipe")
		}
	})
	t.Log("using the installed Amnezia Xray bindings and tun2socks")
	return p
}

func (p *child) stop() {
	select {
	case <-p.done:
		return
	default:
		p.cmd.Process.Kill()
		<-p.done
	}
}

func eventually(t *testing.T, p *child, purpose string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-p.done:
			t.Fatalf("%s: %s exited: %v", purpose, filepath.Base(p.cmd.Path), p.err)
		default:
		}
		if check() {
			return
		}
		time.Sleep(125 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready", purpose)
}

func powershell(script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "+script).CombinedOutput()
}

func ps(t *testing.T, script string) string {
	t.Helper()
	out, err := powershell(script)
	if err != nil {
		t.Fatalf("Windows interface operation failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out))
}

func uniqueHex(t *testing.T, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

func input(t *testing.T, name string) string {
	t.Helper()
	path := os.Getenv(name)
	if path == "" {
		t.Fatalf("set %s to the verified workflow artifact", name)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	if stat, err := os.Stat(absolute); err != nil || !stat.Mode().IsRegular() {
		t.Fatalf("%s is not a regular file", name)
	}
	return absolute
}

func writeConfig(t *testing.T, directory, filename string, config map[string]any) string {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, filename)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func freePorts(t *testing.T, peer string) (int, int) {
	t.Helper()
	first, err := net.Listen("tcp", net.JoinHostPort(peer, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	for attempt := 0; attempt < 64; attempt++ {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		second, err := net.Listen("tcp4", udp.LocalAddr().String())
		udp.Close()
		if err == nil {
			second.Close()
			return first.Addr().(*net.TCPAddr).Port, second.Addr().(*net.TCPAddr).Port
		}
	}
	t.Fatal("could not reserve a shared local TCP/UDP port for SOCKS")
	return 0, 0
}

type endpoints struct {
	tcp, udp, dns netip.AddrPort
}

func receiver(t *testing.T, cert tls.Certificate) (endpoints, *atomic.Uint32, *atomic.Uint32) {
	t.Helper()
	tcp, err := tls.Listen("tcp6", "[::1]:0",
		&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	udp, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	var tcpHits, udpHits atomic.Uint32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !peer.Addr().IsLoopback() || !peer.Addr().Is6() {
			http.Error(w, "not IPv6 loopback", http.StatusForbidden)
			return
		}
		switch r.ProtoMajor {
		case 1:
			tcpHits.Add(1)
		case 3:
			udpHits.Add(1)
		default:
			http.Error(w, "unexpected HTTP protocol", http.StatusBadRequest)
			return
		}
		io.WriteString(w, r.URL.Query().Get("nonce"))
	})
	https := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	h3 := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		Handler:   handler,
	}
	go https.Serve(tcp)
	go h3.Serve(udp)
	t.Cleanup(func() { https.Close(); h3.Close() })
	return endpoints{tcp: tcp.Addr().(*net.TCPAddr).AddrPort(), udp: udp.LocalAddr().(*net.UDPAddr).AddrPort()}, &tcpHits, &udpHits
}

func dnsReceiver(t *testing.T, destination netip.Addr) (netip.AddrPort, func(bool)) {
	t.Helper()
	server, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	name := dnsmessage.MustNewName(uniqueHex(t, 16) + ".invalid.")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 1},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
	}
	query, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	msg.Response = true
	msg.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET},
		Body:   &dnsmessage.AAAAResource{AAAA: destination.As16()},
	}}
	answer, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Uint32
	go func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := server.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if peer.Addr() == netip.IPv6Loopback() && bytes.Equal(query, buf[:n]) {
				hits.Add(1)
				server.WriteToUDPAddrPort(answer, peer)
			}
		}
	}()
	var expected uint32
	return server.LocalAddr().(*net.UDPAddr).AddrPort(), func(want bool) {
		t.Helper()
		timeout := time.Second
		if want {
			expected++
			timeout = 8 * time.Second
		}
		reply, err := queryDNS(destination, query, timeout)
		if err == nil && (!want || !bytes.Equal(reply, answer)) {
			t.Fatal("unexpected DNS reply")
		}
		if (want && err != nil) || hits.Load() != expected {
			t.Fatalf("DNS AAAA via IPv6 UDP/53: %v, receipts %d, expected %d", err, hits.Load(), expected)
		}
	}
}

func queryDNS(destination netip.Addr, query []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialUDP("udp6", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(destination, 53)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	return buf[:n], err
}

func requestEcho(t *testing.T, roots *x509.CertPool, destination netip.Addr, protocol int, timeout time.Duration, want bool) {
	t.Helper()
	authority := netip.AddrPortFrom(destination, 443)
	nonce := uniqueHex(t, 16)
	tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	client := &http.Client{Timeout: timeout}
	if protocol == 3 {
		transport := &http3.Transport{TLSClientConfig: tlsConfig}
		defer transport.Close()
		client.Transport = transport
	} else {
		transport := &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client.Transport = transport
	}
	reply, err := client.Get("https://" + authority.String() + "/?nonce=" + nonce)
	if err != nil {
		if want {
			t.Fatalf("HTTP/%d through Xray: %v", protocol, err)
		}
		return
	}
	defer reply.Body.Close()
	if !want {
		t.Fatalf("HTTP/%d unexpectedly reached receiver during loopback block", protocol)
	}
	body, err := io.ReadAll(io.LimitReader(reply.Body, int64(len(nonce)+1)))
	if err != nil || reply.StatusCode != http.StatusOK || reply.ProtoMajor != protocol || string(body) != nonce {
		t.Fatalf("invalid HTTP/%d reply: status %d HTTP/%d error %v", protocol, reply.StatusCode, reply.ProtoMajor, err)
	}
}

func xrayConfigs(t *testing.T, directory, peer string, destination netip.Addr, backend endpoints,
	serverPort, socksPort int, username, password string) (string, string) {
	t.Helper()
	id := uniqueHex(t, 16)
	id = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	address := destination.String() + "/128"
	local := func(network string, target netip.AddrPort) map[string]any {
		return map[string]any{"tag": network, "protocol": "freedom", "settings": map[string]any{
			"redirect": target.String(),
			"finalRules": []map[string]any{{
				"action": "allow", "ip": []string{"::1/128"}, "port": target.Port(),
			}},
		}}
	}
	server := map[string]any{
		"log": map[string]string{"loglevel": "error"},
		"inbounds": []map[string]any{{
			"listen": peer, "port": serverPort, "protocol": "vless",
			"settings": map[string]any{"clients": []map[string]string{{"id": id}}, "decryption": "none"},
		}},
		"outbounds": []map[string]any{
			{"tag": "deny", "protocol": "blackhole"},
			local("tcp", backend.tcp), local("udp", backend.udp), local("dns", backend.dns),
		},
		"routing": map[string]any{"rules": []map[string]any{
			{"type": "field", "ip": []string{address}, "network": "tcp", "outboundTag": "tcp"},
			{"type": "field", "ip": []string{address}, "network": "udp", "port": 53, "outboundTag": "dns"},
			{"type": "field", "ip": []string{address}, "network": "udp", "port": 443, "outboundTag": "udp"},
		}},
	}
	client := map[string]any{
		"log": map[string]string{"loglevel": "error"},
		"dns": map[string]any{"hosts": map[string]string{"full:peer.invalid": peer}},
		"inbounds": []map[string]any{{
			"listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
			"settings": map[string]any{
				"auth": "password", "accounts": []map[string]string{{"user": username, "pass": password}}, "udp": true,
			},
		}},
		"outbounds": []map[string]any{{
			"streamSettings": map[string]any{"sockopt": map[string]string{"domainStrategy": "ForceIP"}},
			"protocol":       "vless", "settings": map[string]any{"vnext": []map[string]any{{
				"address": "peer.invalid", "port": serverPort,
				"users": []map[string]string{{"id": id, "encryption": "none"}},
			}}},
		}},
	}
	return writeConfig(t, directory, "server.json", server), writeConfig(t, directory, "client.json", client)
}

func localListener(host string, position int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(position)), 200*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func TestWindowsNativeXrayIPv6(t *testing.T) {
	if os.Getenv("AMNEZIA_NATIVE_WINTUN") != "1" {
		t.Skip("requires the isolated Windows driver job")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("AMNEZIA_TEST_RUNNER") != "github-hosted" ||
		os.Getenv("RUNNER_OS") != "Windows" || os.Getenv("RUNNER_ARCH") != "X64" {
		t.Fatal("requires a disposable GitHub-hosted runner")
	}
	admin := ps(t, "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)")
	if !strings.EqualFold(admin, "True") {
		t.Fatal("temporary Wintun adapter setup requires an elevated Windows session")
	}

	t.Run("IPv4Peer", func(t *testing.T) { testXrayTunnel(t, "127.0.0.1") })
	t.Run("IPv6Peer", func(t *testing.T) { testXrayTunnel(t, "::1") })
}

func checkCompetingResolverRoute(t *testing.T, alias, loopback string, destination netip.Addr, checkDNS func(bool)) {
	t.Helper()
	tunnel, err := net.InterfaceByName(alias)
	if err != nil {
		t.Fatal(err)
	}
	prefix := destination.String() + "/128"
	competitor := fmt.Sprintf(`Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore |
        Where-Object { $_.DestinationPrefix -eq '%s' -and $_.InterfaceIndex -eq %s -and $_.NextHop -eq '::' -and $_.RouteMetric -in 1,8192 }`, prefix, loopback)
	defer func() {
		if out, err := powershell(competitor + " | Remove-NetRoute -Confirm:$false"); err != nil {
			t.Errorf("competing route cleanup failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}()
	ps(t, fmt.Sprintf("New-NetRoute -DestinationPrefix '%s' -InterfaceIndex %s -PolicyStore ActiveStore -NextHop '::' -RouteMetric 1 | Out-Null", prefix, loopback))
	verify := func(wantIndex string, receipt bool) {
		t.Helper()
		ps(t, fmt.Sprintf(`
            $rows = @(Get-NetRoute -DestinationPrefix '%s' -PolicyStore ActiveStore)
            if ($rows.Count -ne 2 -or %s -notin $rows.InterfaceIndex -or %s -notin $rows.InterfaceIndex) {
                throw 'Expected both IPv6 host routes to be present'
            }`, prefix, loopback, fmt.Sprint(tunnel.Index)))
		var index uint32
		if err := windows.GetBestInterfaceEx(&windows.SockaddrInet6{Addr: destination.As16()}, &index); err != nil || fmt.Sprint(index) != wantIndex {
			t.Fatalf("competing /128 routes: selected index=%d, want %s, err=%v", index, wantIndex, err)
		}
		checkDNS(receipt)
	}
	verify(loopback, false)
	ps(t, competitor+" | Set-NetRoute -RouteMetric 8192 -Confirm:$false")
	verify(fmt.Sprint(tunnel.Index), true)
	t.Log("equal /128 routes: IPv6 DNS receipts followed the winning interface before and after a metric change")
}

func testXrayTunnel(t *testing.T, peer string) {
	directory := t.TempDir()
	xray := input(t, "XRAY_BIN")
	tunBinary := input(t, "TUN2SOCKS_BIN")

	alias := "XrProbe-" + uniqueHex(t, 3)
	suffix := uniqueHex(t, 2) + ":" + uniqueHex(t, 2)
	destination := netip.MustParseAddr("2001:db8:42::" + suffix)
	source := netip.MustParseAddr("2001:db8:43::" + suffix)
	guardBits := 127
	if peer == "::1" {
		ula := "fd" + uniqueHex(t, 1) + ":" + uniqueHex(t, 2) + ":" + uniqueHex(t, 2)
		destination = netip.MustParseAddr(ula + ":1::" + suffix)
		source = netip.MustParseAddr(ula + ":2::" + suffix)
		guardBits = 64
	}
	prefix := destination.String() + "/128"
	guard := netip.PrefixFrom(destination, guardBits).Masked().String()
	checkClean := fmt.Sprintf(`
        if (Get-NetAdapter -IncludeHidden | Where-Object Name -eq '%s') { throw 'adapter found' }
        if (Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in '%s','%s' }) {
            throw 'test route found'
        }
        if (Get-NetIPAddress -AddressFamily IPv6 | Where-Object IPAddress -eq '%s') { throw 'test address found' }
        Write-Output 'clean'`, alias, prefix, guard, source.String())
	ps(t, checkClean)

	cert, roots := http3probe.TLS(t, destination)
	backend, tcpHits, udpHits := receiver(t, cert)
	dns, checkDNS := dnsReceiver(t, destination)
	backend.dns = dns
	serverPort, socksPort := freePorts(t, peer)
	username, password := uniqueHex(t, 8), uniqueHex(t, 16)
	serverConfig, clientConfig := xrayConfigs(t, directory, peer, destination, backend, serverPort, socksPort, username, password)
	server := launch(t, xray, directory, "run", "-config", serverConfig)
	eventually(t, server, "Xray VLESS listener", func() bool { return localListener(peer, serverPort) })
	client := launchXrayClient(t, xray, directory, clientConfig)
	eventually(t, client, "Xray authenticated SOCKS listener", func() bool { return localListener("127.0.0.1", socksPort) })

	tunnel := launch(t, tunBinary, directory, "-device", "tun://"+alias, "-mtu", "1420", "-proxy",
		fmt.Sprintf("socks5://%s:%s@127.0.0.1:%d", username, password, socksPort))
	var interfaceGUID string
	t.Cleanup(func() {
		script := fmt.Sprintf(`
            $adapter = Get-NetAdapter -IncludeHidden | Where-Object Name -eq '%s'
            if ($adapter -and '%s') {
                if ([Guid]$adapter.InterfaceGuid -ne [Guid]'%s') { throw 'Wintun alias identity changed' }
                Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore |
                    Where-Object { $_.InterfaceIndex -eq $adapter.ifIndex -and $_.DestinationPrefix -eq '%s' } |
                    Remove-NetRoute -Confirm:$false
                Get-NetIPAddress -AddressFamily IPv6 -PolicyStore ActiveStore |
                    Where-Object { $_.InterfaceIndex -eq $adapter.ifIndex -and $_.IPAddress -eq '%s' } |
                    Remove-NetIPAddress -Confirm:$false
            }`, alias, interfaceGUID, interfaceGUID, prefix, source.String())
		if out, err := powershell(script); err != nil {
			t.Errorf("temporary route/address cleanup failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		tunnel.stop()
		script = fmt.Sprintf(`
            $adapter = Get-NetAdapter -IncludeHidden | Where-Object Name -eq '%s'
            if (!$adapter) { Write-Output 'adapter already removed'; return }
            if (!'%s' -or ([Guid]$adapter.InterfaceGuid -ne [Guid]'%s')) { throw 'Wintun alias identity changed' }
            $device = Get-CimInstance Win32_NetworkAdapter | Where-Object {
                $_.GUID -and ([Guid]$_.GUID -eq [Guid]$adapter.InterfaceGuid)
            }
            if (!$device -or !$device.PNPDeviceID -or $adapter.InterfaceDescription -notmatch 'WireGuard|Wintun|tun2socks') {
                throw 'temporary adapter identity could not be verified'
            }
            pnputil.exe /remove-device "$($device.PNPDeviceID)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'PnP removal failed' }
            for ($attempt = 0; $attempt -lt 15; $attempt++) {
                if (!(Get-NetAdapter -IncludeHidden | Where-Object Name -eq '%s')) { Write-Output 'adapter removed'; return }
                Start-Sleep -Milliseconds 200
            }
            throw 'temporary adapter remains'`, alias, interfaceGUID, interfaceGUID, alias)
		if out, err := powershell(script); err != nil {
			t.Errorf("temporary adapter cleanup failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		ps(t, checkClean)
		t.Log("verified removal of temporary IPv6 routes, address and adapter")
	})
	eventually(t, tunnel, "temporary Wintun adapter", func() bool {
		output, err := powershell(fmt.Sprintf("$adapter = Get-NetAdapter -Name '%s' -ErrorAction SilentlyContinue; if ($adapter) { ([Guid]$adapter.InterfaceGuid).ToString('D') }", alias))
		guid := strings.TrimSpace(string(output))
		if err != nil || len(guid) != 36 || strings.IndexFunc(guid, func(r rune) bool {
			return !strings.ContainsRune("0123456789abcdefABCDEF-", r)
		}) >= 0 {
			return false
		}
		interfaceGUID = guid
		return true
	})
	ps(t, fmt.Sprintf(`
        $adapter = Get-NetAdapter -Name '%s'
        Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6 -NlMtuBytes 1420 -InterfaceMetric 4096 -PolicyStore ActiveStore
        New-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6 -IPAddress '%s' -PrefixLength 128 -PolicyStore ActiveStore | Out-Null
        for ($attempt = 0; $attempt -lt 30; $attempt++) {
            if ((Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress '%s').AddressState -eq 'Preferred') { return }
            Start-Sleep -Milliseconds 100
        }
        throw 'test IPv6 address did not reach Preferred'`, alias, source.String(), source.String()))

	loopback := ps(t, "(Get-NetIPAddress -AddressFamily IPv6 -IPAddress ::1 | Select-Object -First 1).InterfaceIndex")
	if strings.IndexFunc(loopback, func(r rune) bool { return r < '0' || r > '9' }) >= 0 || loopback == "" {
		t.Fatalf("invalid IPv6 loopback interface index %q", loopback)
	}
	t.Cleanup(func() {
		remove := fmt.Sprintf(`
            Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore |
                Where-Object { $_.DestinationPrefix -eq '%s' -and $_.InterfaceIndex -eq %s -and $_.NextHop -eq '::' -and $_.RouteMetric -eq 1 } |
                Remove-NetRoute -Confirm:$false`, guard, loopback)
		if out, err := powershell(remove); err != nil {
			t.Errorf("temporary loopback route cleanup failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	})
	ps(t, fmt.Sprintf("New-NetRoute -DestinationPrefix '%s' -InterfaceIndex %s -PolicyStore ActiveStore -NextHop '::' -RouteMetric 1 | Out-Null", guard, loopback))
	requestEcho(t, roots, destination, 1, 2*time.Second, false)
	requestEcho(t, roots, destination, 3, 2*time.Second, false)
	checkDNS(false)
	if tcpHits.Load() != 0 || udpHits.Load() != 0 {
		t.Fatal("receiver got traffic during isolated loopback-route calibration")
	}
	t.Logf("loopback /%d calibration: zero IPv6 TLS, HTTP/3 or DNS receipts", guardBits)
	ps(t, fmt.Sprintf(`
        $adapter = Get-NetAdapter -Name '%s'
        New-NetRoute -DestinationPrefix '%s' -InterfaceIndex $adapter.ifIndex -PolicyStore ActiveStore -NextHop '::' -RouteMetric 1 | Out-Null
        $selected = Find-NetRoute -RemoteIPAddress '%s' | Where-Object { $_.DestinationPrefix -eq '%s' }
        if (!$selected -or $selected.InterfaceIndex -ne $adapter.ifIndex) { throw 'Wintun is not selected for the test receiver' }`, alias, prefix, destination.String(), prefix))

	requestEcho(t, roots, destination, 1, 8*time.Second, true)
	requestEcho(t, roots, destination, 3, 8*time.Second, true)
	checkDNS(true)
	if tcpHits.Load() != 1 || udpHits.Load() != 1 {
		t.Fatalf("unexpected receiver totals: TLS/TCP=%d HTTP/3=%d", tcpHits.Load(), udpHits.Load())
	}
	t.Log("IPv6 TLS/TCP and HTTP/3 passed through Wintun, tun2socks, authenticated SOCKS5 and local VLESS Xray")
	checkCompetingResolverRoute(t, alias, loopback, destination, checkDNS)
	ps(t, fmt.Sprintf(`
        $adapter = Get-NetAdapter -Name '%s'
        if ([Guid]$adapter.InterfaceGuid -ne [Guid]'%s') { throw 'Wintun alias identity changed' }
        Remove-NetRoute -DestinationPrefix '%s' -InterfaceIndex $adapter.ifIndex -PolicyStore ActiveStore -Confirm:$false
        if (!(Get-NetRoute -DestinationPrefix '%s' -InterfaceIndex %s -PolicyStore ActiveStore)) { throw 'guard disappeared' }`, alias, interfaceGUID, prefix, guard, loopback))
	requestEcho(t, roots, destination, 1, 2*time.Second, false)
	requestEcho(t, roots, destination, 3, 2*time.Second, false)
	checkDNS(false)
	if tcpHits.Load() != 1 || udpHits.Load() != 1 {
		t.Fatal("traffic reached the receiver after removing the Wintun route")
	}
	t.Log("IPv6 UDP/53 AAAA passed through the /128 route. The guard blocked TLS, HTTP/3 and DNS after removal")
}
