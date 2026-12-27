#pragma once

class XrayIpv6Guard final
{
public:
    XrayIpv6Guard() = default;
    XrayIpv6Guard(const XrayIpv6Guard &) = delete;
    XrayIpv6Guard &operator=(const XrayIpv6Guard &) = delete;
    ~XrayIpv6Guard();

    bool enable();
    bool disable();
    bool active() const;

private:
    int m_socket = -1;
};
