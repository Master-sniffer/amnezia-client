#include "xrayipv6guard_linux.h"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <linux/if_arp.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netlink.h>
#include <netinet/icmp6.h>
#include <netinet/ip6.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace
{
    constexpr auto table = "amnezia_xray_ipv6";
    constexpr uint32_t nftTableOwner = 1U << 1;
    constexpr uint8_t mldV2ListenerReport = 143;

    template<typename T> std::string bytes(const T &value)
    {
        return std::string(reinterpret_cast<const char *>(&value), sizeof(value));
    }

    std::string attribute(uint16_t type, const std::string &value)
    {
        const nlattr header { uint16_t(sizeof(nlattr) + value.size()), type };
        auto data = bytes(header) + value;
        data.resize(NLA_ALIGN(header.nla_len), '\0');
        return data;
    }

    std::string text(uint16_t type, const char *value)
    {
        return attribute(type, std::string(value) + '\0');
    }

    std::string number(uint16_t type, uint32_t value)
    {
        return attribute(type, bytes(htonl(value)));
    }

    std::string nested(uint16_t type, const std::string &value)
    {
        return attribute(type | NLA_F_NESTED, value);
    }

    std::string expression(const char *name, const std::string &args)
    {
        return nested(NFTA_LIST_ELEM, text(NFTA_EXPR_NAME, name) + nested(NFTA_EXPR_DATA, args));
    }

    std::string compare(const std::string &value, uint32_t op = NFT_CMP_EQ)
    {
        return expression("cmp",
                          number(NFTA_CMP_SREG, NFT_REG_1) + number(NFTA_CMP_OP, op)
                                  + nested(NFTA_CMP_DATA, attribute(NFTA_DATA_VALUE, value)));
    }

    std::string meta(uint32_t key, const std::string &value)
    {
        return expression("meta", number(NFTA_META_KEY, key) + number(NFTA_META_DREG, NFT_REG_1)) + compare(value);
    }

    std::string payload(uint32_t base, uint32_t offset, uint32_t size)
    {
        return expression("payload",
                          number(NFTA_PAYLOAD_BASE, base) + number(NFTA_PAYLOAD_OFFSET, offset)
                                  + number(NFTA_PAYLOAD_LEN, size) + number(NFTA_PAYLOAD_DREG, NFT_REG_1));
    }

    std::string message(uint16_t type, uint16_t flags, uint32_t sequence, const std::string &attributes = {})
    {
        const bool batch = type == NFNL_MSG_BATCH_BEGIN || type == NFNL_MSG_BATCH_END;
        const nfgenmsg family { uint8_t(batch ? NFPROTO_UNSPEC : NFPROTO_IPV6), NFNETLINK_V0,
                                htons(batch ? NFNL_SUBSYS_NFTABLES : 0) };
        const nlmsghdr header { uint32_t(NLMSG_LENGTH(sizeof(family)) + attributes.size()), type,
                                uint16_t(NLM_F_REQUEST | flags), sequence, 0 };
        return bytes(header) + bytes(family) + attributes;
    }

    bool installIpv6Guard(int fd)
    {
        uint32_t sequence = 1;
        auto batch = message(NFNL_MSG_BATCH_BEGIN, 0, sequence);
        const auto add = [&](int op, const std::string &data) {
            const int how = op == NFT_MSG_NEWRULE ? NLM_F_APPEND : NLM_F_EXCL;
            batch.append(message((NFNL_SUBSYS_NFTABLES << 8) | op, NLM_F_CREATE | NLM_F_ACK | how, ++sequence, data));
        };
        add(NFT_MSG_NEWTABLE, text(NFTA_TABLE_NAME, table) + number(NFTA_TABLE_FLAGS, nftTableOwner));

        const auto accept = expression(
                "immediate",
                number(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)
                        + nested(NFTA_IMMEDIATE_DATA, nested(NFTA_DATA_VERDICT, number(NFTA_VERDICT_CODE, NF_ACCEPT))));
        const auto destination = [](const char *address) {
            in6_addr target {};
            inet_pton(AF_INET6, address, &target);
            return payload(NFT_PAYLOAD_NETWORK_HEADER, offsetof(ip6_hdr, ip6_dst), sizeof(target))
                    + compare(bytes(target));
        };
        const auto linkLocalPrefix =
                compare(bytes(htons(0xfe80)), NFT_CMP_GTE) + compare(bytes(htons(0xfebf)), NFT_CMP_LTE);
        const auto fromLinkLocal = payload(NFT_PAYLOAD_NETWORK_HEADER, offsetof(ip6_hdr, ip6_src), 2) + linkLocalPrefix;
        const auto toLinkLocal = payload(NFT_PAYLOAD_NETWORK_HEADER, offsetof(ip6_hdr, ip6_dst), 2) + linkLocalPrefix;
        for (const int hook : { NF_INET_PRE_ROUTING, NF_INET_POST_ROUTING, NF_INET_FORWARD }) {
            const bool incoming = hook == NF_INET_PRE_ROUTING;
            const auto chain = hook == NF_INET_FORWARD ? "forward" : incoming ? "incoming" : "outgoing";
            const auto position = number(NFTA_HOOK_HOOKNUM, hook) + number(NFTA_HOOK_PRIORITY, NF_IP6_PRI_RAW);
            add(NFT_MSG_NEWCHAIN,
                text(NFTA_CHAIN_TABLE, table) + text(NFTA_CHAIN_NAME, chain) + text(NFTA_CHAIN_TYPE, "filter")
                        + nested(NFTA_CHAIN_HOOK, position) + number(NFTA_CHAIN_POLICY, NF_DROP));
            if (hook == NF_INET_FORWARD) {
                continue;
            }
            const auto allow = [&](const std::string &test) {
                add(NFT_MSG_NEWRULE,
                    text(NFTA_RULE_TABLE, table) + text(NFTA_RULE_CHAIN, chain)
                            + nested(NFTA_RULE_EXPRESSIONS, test + accept));
            };
            allow(meta(incoming ? NFT_META_IIFTYPE : NFT_META_OIFTYPE, bytes(uint16_t(ARPHRD_LOOPBACK))));
            const auto control = [&](uint8_t type, uint8_t hops, const std::string &extra = {}) {
                allow(meta(NFT_META_L4PROTO, bytes(uint8_t(IPPROTO_ICMPV6)))
                      + payload(NFT_PAYLOAD_TRANSPORT_HEADER, 0, 2) + compare(bytes(type) + bytes(uint8_t(0)))
                      + payload(NFT_PAYLOAD_NETWORK_HEADER, offsetof(ip6_hdr, ip6_hlim), 1) + compare(bytes(hops))
                      + extra);
            };
            control(ND_NEIGHBOR_SOLICIT, 255);
            control(ND_NEIGHBOR_ADVERT, 255);
            if (incoming) {
                control(ND_ROUTER_ADVERT, 255, fromLinkLocal);
                control(MLD_LISTENER_QUERY, 1, fromLinkLocal);
            } else {
                control(ND_ROUTER_SOLICIT, 255, destination("ff02::2"));
                control(MLD_LISTENER_REPORT, 1,
                        payload(NFT_PAYLOAD_NETWORK_HEADER, offsetof(ip6_hdr, ip6_dst), 1)
                                + compare(bytes(uint8_t(0xff))));
                control(MLD_LISTENER_REDUCTION, 1, destination("ff02::2"));
                control(mldV2ListenerReport, 1, destination("ff02::16"));
            }
            const auto ports = bytes(htons(incoming ? 547 : 546)) + bytes(htons(incoming ? 546 : 547));
            allow(meta(NFT_META_L4PROTO, bytes(uint8_t(IPPROTO_UDP))) + payload(NFT_PAYLOAD_TRANSPORT_HEADER, 0, 4)
                  + compare(ports) + fromLinkLocal + (incoming ? toLinkLocal : destination("ff02::1:2")));
        }
        batch.append(message(NFNL_MSG_BATCH_END, 0, sequence + 1));
        using namespace std::chrono;
        const auto deadline = steady_clock::now() + seconds(2);
        sockaddr_nl kernel {};
        kernel.nl_family = AF_NETLINK;
        if (sendto(fd, batch.data(), batch.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr *>(&kernel), sizeof(kernel))
            != static_cast<ssize_t>(batch.size())) {
            return false;
        }
        pollfd input { fd, POLLIN, 0 };
        for (uint32_t next = 2; next <= sequence;) {
            const auto remaining = ceil<milliseconds>(deadline - steady_clock::now()).count();
            const int ready = remaining > 0 ? poll(&input, 1, int(remaining)) : 0;
            if (ready < 0 && errno == EINTR) {
                continue;
            }
            if (ready <= 0 || !(input.revents & POLLIN)) {
                if (ready >= 0) {
                    errno = ready == 0 ? ETIMEDOUT : EIO;
                }
                return false;
            }
            alignas(nlmsghdr) char reply[8192];
            sockaddr_nl sender {};
            socklen_t length = sizeof(sender);
            int size = recvfrom(fd, reply, sizeof(reply), MSG_TRUNC | MSG_DONTWAIT,
                                reinterpret_cast<sockaddr *>(&sender), &length);
            if (size < 0) {
                if (errno == EINTR || errno == EAGAIN) {
                    continue;
                }
                return false;
            }
            if (size == 0 || size > int(sizeof(reply)) || length != sizeof(sender) || sender.nl_pid != 0) {
                errno = EPROTO;
                return false;
            }
            for (auto *answer = reinterpret_cast<nlmsghdr *>(reply); NLMSG_OK(answer, size);
                 answer = NLMSG_NEXT(answer, size)) {
                if (answer->nlmsg_type != NLMSG_ERROR || answer->nlmsg_seq != next++
                    || answer->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) {
                    errno = EPROTO;
                    return false;
                }
                const auto *ack = static_cast<nlmsgerr *>(NLMSG_DATA(answer));
                if (ack->error != 0) {
                    errno = -ack->error;
                    return false;
                }
            }
            if (size != 0) {
                errno = EPROTO;
                return false;
            }
        }
        return true;
    }
}

XrayIpv6Guard::~XrayIpv6Guard()
{
    disable();
}

bool XrayIpv6Guard::active() const
{
    return m_socket >= 0;
}

bool XrayIpv6Guard::disable()
{
    return !active() || close(std::exchange(m_socket, -1)) == 0;
}

bool XrayIpv6Guard::enable()
{
    if (active()) {
        return true;
    }
    const int probe = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (probe < 0) {
        return errno == EAFNOSUPPORT && access("/proc/sys/net", F_OK) == 0
                && access("/proc/sys/net/ipv6/conf", F_OK) < 0 && errno == ENOENT;
    }
    close(probe);
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0) {
        return false;
    }
    if (!installIpv6Guard(fd)) {
        const int error = errno;
        close(fd);
        errno = error;
        return false;
    }
    m_socket = fd;
    return true;
}
