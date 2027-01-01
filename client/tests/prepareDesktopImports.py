"""Non-routable profiles for the desktop import and server model tests."""

import base64
import json
import os
import struct
import zlib


def profile(name, host, protocol, config, *, cloak=False, premium=False):
    container = "amnezia-" + protocol + ("-cloak" if cloak else "")
    settings = {"last_config": json.dumps(config)}
    item = {"container": container, protocol: settings}
    server = {"description": name, "hostName": host, "defaultContainer": container, "containers": [item]}
    if cloak:
        item["cloak"] = {"last_config": json.dumps({"ServerName": "cloak.invalid", "ProxyMethod": "openvpn"})}
    if premium:
        server.update(name=name, config_version=2, format_version=1,
                      api_config={"service_type": "amnezia-premium", "service_protocol": protocol,
                                  "api_endpoint": "https://premium.invalid"},
                      auth_data={"api_key": "offline-test-placeholder"})
    else:
        settings["isThirdPartyConfig"] = True
    return encode(server)


def encode(server):
    data = json.dumps(server, separators=(",", ":")).encode()
    compressed = struct.pack(">I", len(data)) + zlib.compress(data)
    return "vpn://" + base64.urlsafe_b64encode(compressed).decode().rstrip("=")


def wireguard(host, *, awg=False):
    dummy = base64.b64encode(bytes(32)).decode()
    config = f"[Interface]\nAddress = 192.0.2.200/32\nPrivateKey = {dummy}\n"
    if awg:
        config += "Jc = 4\nJmin = 20\nJmax = 40\n"
    config += f"[Peer]\nPublicKey = {dummy}\nAllowedIPs = 192.0.2.0/24\nEndpoint = {host}:51820\n"
    return profile("AWG Server" if awg else "WireGuard Server", host, "awg" if awg else "wireguard",
                   {"config": config, "hostName": host, "port": 51820, "mtu": "1280"})


def xray(host, *, premium=False):
    user = {"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}
    peer = {"address": host, "port": 443, "users": [user]}
    config = {"inbounds": [], "outbounds": [{"protocol": "vless", "settings": {"vnext": [peer]}}]}
    return profile("Amnezia Premium" if premium else "Xray Server", host, "xray", config, premium=premium)


def openvpn(host, *, cloak=False):
    config = f"client\ndev tun\nproto udp\nremote {host} 1194\nca not-installed.crt\n"
    return profile("Cloak Server" if cloak else "OpenVPN Server", host, "openvpn", {"config": config}, cloak=cloak)


def profiles():
    host = "192.0.2.16"
    peer = {"address": host, "port": 443, "method": "aes-128-gcm", "password": "offline-test-placeholder"}
    ss = {"inbounds": [], "outbounds": [{"protocol": "shadowsocks", "settings": {"servers": [peer]}}]}
    return {
        "THIRD_PARTY_AWG_VPN_KEY": wireguard("192.0.2.11", awg=True),
        "THIRD_PARTY_XRAY_VPN_KEY": xray("192.0.2.12"),
        "THIRD_PARTY_WIRE_GUARD_VPN_KEY": wireguard("192.0.2.13"),
        "THIRD_PARTY_OPEN_VPN_KEY": openvpn("192.0.2.14"),
        "THIRD_PARTY_CLOAK_VPN_KEY": openvpn("192.0.2.15", cloak=True),
        "THIRD_PARTY_SS_VPN_KEY": profile("ShadowSocks Server", host, "ssxray", ss),
        "THIRD_PARTY_PREMIUM_VPN_KEY": xray("192.0.2.17", premium=True),
    }


if __name__ == "__main__":
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as output:
        for key, value in profiles().items():
            if not os.environ.get(key, "").strip():
                print(f"::notice::Using synthetic data for offline import ({key})")
                print(f"{key}={value}", file=output)
