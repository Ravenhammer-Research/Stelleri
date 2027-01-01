#include "kernel/Ipfw.hpp"

#include "kernel/Module.hpp"

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <netinet/ip_dummynet.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <format>
#include <vector>

namespace stelleri::kernel {

namespace {

constexpr std::size_t roundup8(std::size_t value)
{
    return (value + 7) & ~std::size_t{7};
}

in_addr mask4(std::uint8_t prefix)
{
    in_addr mask{};
    auto* bytes = reinterpret_cast<std::uint8_t*>(&mask);
    for (std::uint8_t i = 0; i < prefix && i < 32; ++i) {
        bytes[i / 8] |= static_cast<std::uint8_t>(0x80u >> (i % 8));
    }
    return mask;
}

in6_addr mask6(std::uint8_t prefix)
{
    in6_addr mask{};
    for (std::uint8_t i = 0; i < prefix && i < 128; ++i) {
        mask.s6_addr[i / 8] |= static_cast<std::uint8_t>(0x80u >> (i % 8));
    }
    return mask;
}

template <typename T>
void append(std::vector<std::uint32_t>& words, const T& instruction)
{
    static_assert(sizeof(T) % sizeof(std::uint32_t) == 0);
    const auto offset = words.size();
    words.resize(offset + sizeof(T) / sizeof(std::uint32_t));
    std::memcpy(words.data() + offset, &instruction, sizeof(T));
}

Error errnoError(const std::string& what)
{
    return Error(std::format("{}: {}", what, std::strerror(errno)), errno);
}

} // namespace

Result<EncodedRule> encodeIpfwRule(const IpfwRule& rule)
{
    if (rule.set > 31) {
        return fail("ipfw set must be 0..31");
    }
    if (rule.pipe && rule.queue) {
        return fail("ipfw rule cannot have both pipe and queue");
    }
    for (const auto arg : {rule.natInstance, rule.pipe, rule.queue}) {
        if (arg && (*arg < IPFW_ARG_MIN || *arg > IPFW_ARG_MAX)) {
            return fail("ipfw nat/pipe/queue argument must be 1..65534");
        }
    }
    if ((rule.sourcePort || rule.destinationPort) && !rule.protocol) {
        return fail("port matches require a protocol");
    }
    for (const auto& range : {rule.sourcePort, rule.destinationPort}) {
        if (range && range->first > range->second) {
            return fail("port range lower bound exceeds upper bound");
        }
    }
    if (rule.source && rule.destination && rule.source->family != rule.destination->family) {
        return fail("source and destination address families differ");
    }
    if (rule.family != 0 && rule.family != AF_INET && rule.family != AF_INET6) {
        return fail("unsupported address family");
    }
    if (rule.family != 0
        && ((rule.source && rule.source->family != rule.family)
            || (rule.destination && rule.destination->family != rule.family))) {
        return fail("address family does not match the rule family");
    }

    int family = rule.family;
    if (rule.source) {
        family = rule.source->family;
    }
    if (rule.destination) {
        family = rule.destination->family;
    }
    if (rule.natInstance && family != AF_INET) {
        // Also covers a pure layer-2 rule: NAT44 translates IPv4
        // headers, an Ethernet-only match has none to translate.
        return fail("ipfw NAT44 action requires an IPv4 rule");
    }

    EncodedRule encoded;
    auto& words = encoded.words;

    // Layer-2 matches only evaluate on the Ethernet invocation of
    // ipfw (IPFW_ARGS_ETHER); O_LAYER2 keeps the rule from also
    // matching the layer-3 pass, where the MAC/ethertype
    // instructions would simply not match but an ACE with no header
    // leaves otherwise would.
    if (rule.layer2 || rule.sourceMac || rule.destinationMac || rule.etherType) {
        ipfw_insn insn{};
        insn.opcode = O_LAYER2;
        insn.len = F_INSN_SIZE(ipfw_insn);
        append(words, insn);
    }

    if (family == AF_INET) {
        ipfw_insn insn{};
        insn.opcode = O_IP4;
        insn.len = F_INSN_SIZE(ipfw_insn);
        append(words, insn);
    } else if (family == AF_INET6) {
        ipfw_insn insn{};
        insn.opcode = O_IP6;
        insn.len = F_INSN_SIZE(ipfw_insn);
        append(words, insn);
    }

    if (rule.sourceMac || rule.destinationMac) {
        // One O_MACADDR2 carries both sides: addr/mask are
        // dst[6] + src[6] (ipfw_insn_mac), a side with no match is
        // addr 0 mask 0 ("any", as ipfw(8) add_mac encodes it), and
        // addresses are pre-masked because the kernel compares
        // want == hdr & mask.
        ipfw_insn_mac insn{};
        insn.o.opcode = O_MACADDR2;
        insn.o.len = F_INSN_SIZE(ipfw_insn_mac);
        const auto fillSide = [&insn](const std::optional<MacMatch>& match,
                                  std::size_t offset) {
            if (!match) {
                return;
            }
            for (std::size_t i = 0; i < match->address.bytes.size(); ++i) {
                insn.mask[offset + i] = match->mask.bytes[i];
                insn.addr[offset + i] = static_cast<std::uint8_t>(
                    match->address.bytes[i] & match->mask.bytes[i]);
            }
        };
        fillSide(rule.destinationMac, 0);
        fillSide(rule.sourceMac, 6);
        append(words, insn);
    }

    if (rule.etherType) {
        // O_MAC_TYPE is an ipfw_insn_u16 range list like the port
        // instructions, and like them the values are host order:
        // the kernel compares ntohs(ether_type) against p[0]..p[1]
        // directly (sbin/ipfw fill_newports stores them unswapped).
        ipfw_insn_u16 insn{};
        insn.o.opcode = O_MAC_TYPE;
        insn.o.len = F_INSN_SIZE(ipfw_insn_u16);
        insn.ports[0] = *rule.etherType;
        insn.ports[1] = *rule.etherType;
        append(words, insn);
    }

    if (rule.protocol) {
        ipfw_insn insn{};
        insn.opcode = O_PROTO;
        insn.len = F_INSN_SIZE(ipfw_insn);
        insn.arg1 = static_cast<std::uint16_t>(*rule.protocol);
        append(words, insn);
    }

    auto appendAddress = [&](const Address& address, bool source) -> Result<> {
        if (address.family == AF_INET) {
            ipfw_insn_ip insn{};
            insn.o.opcode = source ? O_IP_SRC_MASK : O_IP_DST_MASK;
            insn.o.len = F_INSN_SIZE(ipfw_insn_ip);
            std::memcpy(&insn.addr, address.bytes.data(), 4);
            insn.mask = mask4(address.prefixLength);
            insn.addr.s_addr &= insn.mask.s_addr;
            append(words, insn);
            return {};
        }
        if (address.family == AF_INET6) {
            ipfw_insn_ip6 insn{};
            insn.o.opcode = source ? O_IP6_SRC_MASK : O_IP6_DST_MASK;
            insn.o.len = F_INSN_SIZE(ipfw_insn_ip6);
            std::memcpy(&insn.addr6, address.bytes.data(), 16);
            insn.mask6 = mask6(address.prefixLength);
            for (int i = 0; i < 16; ++i) {
                insn.addr6.s6_addr[i] &= insn.mask6.s6_addr[i];
            }
            append(words, insn);
            return {};
        }
        return fail("unsupported address family");
    };

    if (rule.source) {
        auto res = appendAddress(*rule.source, true);
        if (!res) {
            return std::unexpected(res.error());
        }
    }
    if (rule.destination) {
        auto res = appendAddress(*rule.destination, false);
        if (!res) {
            return std::unexpected(res.error());
        }
    }

    auto appendPorts = [&](const std::pair<std::uint16_t, std::uint16_t>& range, bool source) {
        // Host order, not htons(): the kernel extracts the packet
        // port with ntohs() and compares it against ports[0..1]
        // directly, and sbin/ipfw fill_newports stores the values
        // unswapped. Byte-swapping here made e.g. 443 match 47873.
        ipfw_insn_u16 insn{};
        insn.o.opcode = source ? O_IP_SRCPORT : O_IP_DSTPORT;
        insn.o.len = F_INSN_SIZE(ipfw_insn_u16);
        insn.ports[0] = range.first;
        insn.ports[1] = range.second;
        append(words, insn);
    };

    if (rule.sourcePort) {
        appendPorts(*rule.sourcePort, true);
    }
    if (rule.destinationPort) {
        appendPorts(*rule.destinationPort, false);
    }

    if (!rule.interface.empty()) {
        ipfw_insn_if insn{};
        insn.o.opcode = rule.direction == IpfwDirection::Ingress ? O_RECV : O_XMIT;
        insn.o.len = F_INSN_SIZE(ipfw_insn_if);
        std::strncpy(insn.name, rule.interface.c_str(), sizeof(insn.name) - 1);
        insn.name[sizeof(insn.name) - 1] = '\0';
        append(words, insn);
    } else if (rule.direction == IpfwDirection::Ingress || rule.direction == IpfwDirection::Egress) {
        // There is no bare "out" opcode: egress is "not in" (O_IN with
        // the F_NOT flag in the length byte).
        ipfw_insn insn{};
        insn.opcode = O_IN;
        insn.len = F_INSN_SIZE(ipfw_insn)
            | (rule.direction == IpfwDirection::Egress ? F_NOT : 0);
        append(words, insn);
    }

    // The kernel expects act_ofs at the start of the action section, which
    // includes the optional log instruction but not the body instructions.
    encoded.actionOffset = static_cast<std::uint16_t>(words.size());

    if (rule.log) {
        ipfw_insn_log insn{};
        insn.o.opcode = O_LOG;
        insn.o.len = F_INSN_SIZE(ipfw_insn_log);
        insn.max_log = 0;
        append(words, insn);
    }

    const bool hasNat = rule.natInstance.has_value();
    const bool hasDummynet = rule.pipe.has_value() || rule.queue.has_value();
    if (hasNat) {
        ipfw_insn_nat insn{};
        insn.o.opcode = O_NAT;
        insn.o.len = F_INSN_SIZE(ipfw_insn_nat);
        insn.o.arg1 = *rule.natInstance;
        insn.nat = nullptr; // kernel resolves the instance by arg1
        append(words, insn);
    }
    if (hasDummynet) {
        ipfw_insn insn{};
        insn.opcode = rule.pipe ? O_PIPE : O_QUEUE;
        insn.len = F_INSN_SIZE(ipfw_insn);
        insn.arg1 = rule.pipe ? *rule.pipe : *rule.queue;
        append(words, insn);
    }

    // nat/pipe/queue are terminal actions in ipfw; do not also emit a
    // forwarding action (e.g. accept+nat would be invalid).
    if (!hasNat && !hasDummynet) {
        ipfw_insn action{};
        action.len = F_INSN_SIZE(ipfw_insn);
        switch (rule.action) {
        case IpfwAction::Accept:
            action.opcode = O_ACCEPT;
            break;
        case IpfwAction::Deny:
            action.opcode = O_DENY;
            break;
        case IpfwAction::Reject:
            action.opcode = O_REJECT;
            break;
        case IpfwAction::Count:
            action.opcode = O_COUNT;
            break;
        }
        append(words, action);
    }

    return encoded;
}

Result<int> etherIpfw()
{
    int value = 0;
    std::size_t length = sizeof(value);
    if (::sysctlbyname("net.link.ether.ipfw", &value, &length, nullptr, 0) < 0) {
        return fail(errnoError("sysctl net.link.ether.ipfw").message, errno);
    }
    if (length != sizeof(value)) {
        return fail("sysctl net.link.ether.ipfw returned an unexpected size");
    }
    return value;
}

Result<> setEtherIpfw(int value)
{
    if (::sysctlbyname("net.link.ether.ipfw", nullptr, nullptr,
            &value, sizeof(value))
        < 0) {
        return fail(errnoError("sysctl net.link.ether.ipfw").message, errno);
    }
    auto actual = etherIpfw();
    if (!actual) {
        return std::unexpected(actual.error());
    }
    if (*actual != value) {
        return fail(std::format("sysctl net.link.ether.ipfw is {} after setting it to {}",
            *actual, value));
    }
    return {};
}

Result<bool> ipfwDefaultToAccept()
{
    int value = 0;
    std::size_t length = sizeof(value);
    if (::sysctlbyname("net.inet.ip.fw.default_to_accept", &value, &length,
            nullptr, 0)
        < 0) {
        return fail(
            errnoError("sysctl net.inet.ip.fw.default_to_accept").message, errno);
    }
    if (length != sizeof(value)) {
        return fail(
            "sysctl net.inet.ip.fw.default_to_accept returned an unexpected size");
    }
    return value != 0;
}

Result<IpfwSocket> IpfwSocket::open()
{
    // Load ipfw on demand; ensureModule sets default_to_accept
    // first so loading it never cuts existing connectivity.
    if (auto loaded = ensureModule("ipfw"); !loaded) {
        return std::unexpected(loaded.error());
    }
    UniqueFd fd(::socket(AF_INET, SOCK_RAW, IPPROTO_RAW));
    if (!fd) {
        return fail(errnoError("ipfw socket").message, errno);
    }
    return IpfwSocket(std::move(fd));
}

Result<> IpfwSocket::addRule(const IpfwRule& rule)
{
    if (rule.natInstance) {
        if (auto loaded = ensureModule("ipfw_nat"); !loaded) {
            return loaded;
        }
    }
    if (rule.pipe || rule.queue) {
        if (auto loaded = ensureModule("dummynet"); !loaded) {
            return loaded;
        }
    }
    auto encoded = encodeIpfwRule(rule);
    if (!encoded) {
        return std::unexpected(encoded.error());
    }

    // Layout expected by IP_FW_XADD:
    //   ip_fw3_opheader
    //   ipfw_obj_ctlv (IPFW_TLV_RULE_LIST)
    //   struct ip_fw_rule + instruction words, 8-byte aligned
    std::array<std::uint64_t, 1024> storage{};
    auto* op3 = reinterpret_cast<ip_fw3_opheader*>(storage.data());
    auto* ctlv = reinterpret_cast<ipfw_obj_ctlv*>(op3 + 1);
    auto* fwRule = reinterpret_cast<ip_fw_rule*>(ctlv + 1);

    fwRule->act_ofs = encoded->actionOffset;
    fwRule->cmd_len = static_cast<std::uint16_t>(encoded->words.size());
    fwRule->set = rule.set;
    fwRule->rulenum = rule.number;

    std::memcpy(fwRule->cmd, encoded->words.data(), encoded->words.size() * sizeof(std::uint32_t));

    const std::size_t ruleSize = sizeof(ip_fw_rule) - sizeof(ipfw_insn) + encoded->words.size() * sizeof(std::uint32_t);
    const std::size_t alignedSize = roundup8(ruleSize);

    op3->opcode = IP_FW_XADD;
    op3->version = IP_FW3_OPVER;
    ctlv->head.type = IPFW_TLV_RULE_LIST;
    ctlv->head.length = sizeof(ipfw_obj_ctlv) + alignedSize;
    ctlv->count = 1;

    socklen_t length = sizeof(ip_fw3_opheader) + sizeof(ipfw_obj_ctlv) + alignedSize;
    if (::getsockopt(m_fd.get(), IPPROTO_IP, IP_FW3, storage.data(), &length) != 0) {
        return fail(errnoError("ipfw add rule").message, errno);
    }
    return {};
}

Result<> IpfwSocket::deleteSet(std::uint8_t set)
{
    if (set > 31) {
        return fail("ipfw set must be 0..31");
    }
    ipfw_range_header header{};
    header.opheader.opcode = IP_FW_XDEL;
    header.opheader.version = IP_FW3_OPVER;
    header.range.head.type = IPFW_TLV_RANGE;
    header.range.head.length = sizeof(ipfw_range_tlv);
    header.range.flags = IPFW_RCFLAG_SET;
    header.range.set = set;

    socklen_t length = sizeof(header);
    if (::getsockopt(m_fd.get(), IPPROTO_IP, IP_FW3, &header, &length) != 0) {
        return fail(errnoError("ipfw delete set").message, errno);
    }
    return {};
}

Result<> IpfwSocket::deleteRule(std::uint32_t number, std::uint8_t set)
{
    if (set > 31) {
        return fail("ipfw set must be 0..31");
    }
    ipfw_range_header header{};
    header.opheader.opcode = IP_FW_XDEL;
    header.opheader.version = IP_FW3_OPVER;
    header.range.head.type = IPFW_TLV_RANGE;
    header.range.head.length = sizeof(ipfw_range_tlv);
    header.range.flags = IPFW_RCFLAG_RANGE | IPFW_RCFLAG_SET;
    header.range.start_rule = number;
    header.range.end_rule = number;
    header.range.set = set;

    socklen_t length = sizeof(header);
    if (::getsockopt(m_fd.get(), IPPROTO_IP, IP_FW3, &header, &length) != 0) {
        return fail(errnoError("ipfw delete rule").message, errno);
    }
    return {};
}

Result<std::vector<IpfwRuleState>> IpfwSocket::listRules()
{
    // Reply layout (see ip_fw_sockopt.c "dump_config"):
    //   ipfw_cfg_lheader
    //   [ ipfw_obj_ctlv(IPFW_TLV_TBLNAME_LIST) ... ]
    //   [ ipfw_obj_ctlv(IPFW_TLV_RULE_LIST)
    //       ipfw_obj_tlv(IPFW_TLV_RULE_ENT) ip_fw_bcounter ip_fw_rule ] ...
    std::vector<std::uint8_t> buffer(64 * 1024);
    socklen_t length = static_cast<socklen_t>(buffer.size());
    for (int attempt = 0; attempt < 8; ++attempt) {
        std::fill(buffer.begin(), buffer.end(), 0);
        auto* header = reinterpret_cast<ipfw_cfg_lheader*>(buffer.data());
        header->opheader.opcode = IP_FW_XGET;
        header->opheader.version = IP_FW3_OPVER;
        header->flags = IPFW_CFG_GET_STATIC | IPFW_CFG_GET_COUNTERS;
        header->start_rule = 0;
        header->end_rule = IPFW_DEFAULT_RULE;
        length = static_cast<socklen_t>(buffer.size());

        if (::getsockopt(m_fd.get(), IPPROTO_IP, IP_FW3, buffer.data(), &length) == 0) {
            break;
        }
        if (errno != ENOMEM || attempt == 7) {
            return fail(errnoError("ipfw list rules").message, errno);
        }
        const auto needed = reinterpret_cast<ipfw_cfg_lheader*>(buffer.data())->size;
        buffer.resize(std::max<std::size_t>(buffer.size() * 2, needed));
    }

    std::vector<IpfwRuleState> result;
    auto* header = reinterpret_cast<ipfw_cfg_lheader*>(buffer.data());
    auto* cursor = reinterpret_cast<std::uint8_t*>(header + 1);
    auto* end = buffer.data() + length;

    if (cursor + sizeof(ipfw_obj_ctlv) > end) {
        return result;
    }
    auto* ctlv = reinterpret_cast<ipfw_obj_ctlv*>(cursor);
    if (ctlv->head.type == IPFW_TLV_TBLNAME_LIST) {
        cursor += ctlv->head.length;
        if (cursor + sizeof(ipfw_obj_ctlv) > end) {
            return result;
        }
        ctlv = reinterpret_cast<ipfw_obj_ctlv*>(cursor);
    }
    if (!(header->flags & IPFW_CFG_GET_STATIC) || ctlv->head.type != IPFW_TLV_RULE_LIST) {
        return result;
    }

    auto* entry = reinterpret_cast<ipfw_obj_tlv*>(ctlv + 1);
    for (std::uint32_t i = 0; i < ctlv->count; ++i) {
        if (reinterpret_cast<std::uint8_t*>(entry) + sizeof(ipfw_obj_tlv) > end || entry->type != IPFW_TLV_RULE_ENT) {
            return fail("malformed ipfw rule list reply");
        }
        auto* counter = reinterpret_cast<ip_fw_bcounter*>(entry + 1);
        if (counter->size < sizeof(ip_fw_bcounter)) {
            return fail("malformed ipfw counter block");
        }
        auto* rule = reinterpret_cast<ip_fw_rule*>(reinterpret_cast<std::uint8_t*>(counter) + counter->size);
        if (reinterpret_cast<std::uint8_t*>(rule) + sizeof(ip_fw_rule) > reinterpret_cast<std::uint8_t*>(entry) + entry->length) {
            return fail("malformed ipfw rule entry");
        }

        IpfwRuleState state;
        state.number = rule->rulenum;
        state.set = rule->set;
        state.packets = counter->pcnt;
        state.bytes = counter->bcnt;
        state.actionOffset = rule->act_ofs;
        state.words.assign(reinterpret_cast<const std::uint32_t*>(rule->cmd),
            reinterpret_cast<const std::uint32_t*>(rule->cmd) + rule->cmd_len);
        result.push_back(std::move(state));

        entry = reinterpret_cast<ipfw_obj_tlv*>(reinterpret_cast<std::uint8_t*>(entry) + entry->length);
    }
    return result;
}


Result<DecodedRule> decodeIpfwRule(const std::vector<std::uint32_t>& words)
{
    DecodedRule decoded;
    bool sawAction = false;
    std::size_t offset = 0;
    while (offset < words.size()) {
        ipfw_insn insn{};
        std::memcpy(&insn, &words[offset], sizeof(insn));
        const std::size_t length = insn.len & ~F_NOT & ~F_OR;
        if (length == 0 || offset + length > words.size()) {
            return fail("truncated ipfw instruction stream");
        }
        const bool negated = (insn.len & F_NOT) != 0;
        switch (insn.opcode) {
        case O_IN:
            decoded.direction = negated ? IpfwDirection::Egress
                                        : IpfwDirection::Ingress;
            break;
        case O_RECV:
        case O_XMIT: {
            ipfw_insn_if ifInsn{};
            if (length * sizeof(std::uint32_t) < sizeof(ifInsn)) {
                return fail("truncated ipfw interface instruction");
            }
            std::memcpy(&ifInsn, &words[offset], sizeof(ifInsn));
            decoded.direction = insn.opcode == O_RECV
                ? IpfwDirection::Ingress : IpfwDirection::Egress;
            decoded.interface = ifInsn.name;
            break;
        }
        case O_LAYER2:
            decoded.layer2 = true;
            break;
        case O_MACADDR2: {
            ipfw_insn_mac macInsn{};
            if (length * sizeof(std::uint32_t) < sizeof(macInsn)) {
                return fail("truncated ipfw MAC instruction");
            }
            std::memcpy(&macInsn, &words[offset], sizeof(macInsn));
            MacMatch destination;
            MacMatch source;
            for (std::size_t i = 0; i < destination.address.bytes.size(); ++i) {
                destination.address.bytes[i] = macInsn.addr[i];
                destination.mask.bytes[i] = macInsn.mask[i];
                source.address.bytes[i] = macInsn.addr[6 + i];
                source.mask.bytes[i] = macInsn.mask[6 + i];
            }
            decoded.destinationMac = destination;
            decoded.sourceMac = source;
            break;
        }
        case O_MAC_TYPE: {
            ipfw_insn_u16 typeInsn{};
            if (length * sizeof(std::uint32_t) < sizeof(typeInsn)) {
                return fail("truncated ipfw MAC type instruction");
            }
            std::memcpy(&typeInsn, &words[offset], sizeof(typeInsn));
            decoded.etherType = typeInsn.ports[0]; // host order
            break;
        }
        case O_IP_SRCPORT:
        case O_IP_DSTPORT: {
            ipfw_insn_u16 portInsn{};
            if (length * sizeof(std::uint32_t) < sizeof(portInsn)) {
                return fail("truncated ipfw port instruction");
            }
            if (!negated) {
                std::memcpy(&portInsn, &words[offset], sizeof(portInsn));
                // Host order, as encoded (see encodeIpfwRule). The
                // encoder emits one range; foreign multi-range
                // instructions decode to their first range.
                auto& decodedPort = insn.opcode == O_IP_SRCPORT
                    ? decoded.sourcePort
                    : decoded.destinationPort;
                decodedPort = std::pair{portInsn.ports[0], portInsn.ports[1]};
            }
            break;
        }
        case O_LOG:
            decoded.log = true;
            break;
        case O_ACCEPT:
            decoded.action = IpfwAction::Accept;
            sawAction = true;
            break;
        case O_DENY:
            decoded.action = IpfwAction::Deny;
            sawAction = true;
            break;
        case O_REJECT:
            decoded.action = IpfwAction::Reject;
            sawAction = true;
            break;
        case O_COUNT:
            decoded.action = IpfwAction::Count;
            sawAction = true;
            break;
        case O_NAT:
            decoded.natInstance = insn.arg1;
            sawAction = true;
            break;
        case O_PIPE:
            decoded.pipe = insn.arg1;
            sawAction = true;
            break;
        case O_QUEUE:
            decoded.queue = insn.arg1;
            sawAction = true;
            break;
        default:
            break;
        }
        offset += length;
    }
    if (!sawAction) {
        return fail("ipfw rule has no action");
    }
    return decoded;
}

Result<> IpfwSocket::configureNat44(std::uint16_t instance,
    const std::optional<Address>& address, const std::string& interface)
{
    if (instance < IPFW_ARG_MIN || instance > IPFW_ARG_MAX) {
        return fail("ipfw NAT instance must be 1..65534");
    }
    if (address && address->family != AF_INET) {
        return fail("ipfw NAT44 address must be IPv4");
    }
    if (!address && interface.empty()) {
        return fail("ipfw NAT44 instance needs an address or an interface");
    }
    if (address && !interface.empty()) {
        return fail("ipfw NAT44 instance takes an address or an interface, not both");
    }
    if (auto loaded = ensureModule("ipfw_nat"); !loaded) {
        return loaded;
    }
    struct {
        ipfw_obj_header header;
        nat44_cfg_nat config;
    } request{};
    const std::string name = std::to_string(instance);
    request.header.opheader.opcode = IP_FW_NAT44_XCONFIG;
    request.header.opheader.version = IP_FW3_OPVER;
    request.header.ntlv.head.length = sizeof(request.header.ntlv);
    std::strncpy(request.header.ntlv.name, name.c_str(), sizeof(request.header.ntlv.name) - 1);
    std::strncpy(request.config.name, name.c_str(), sizeof(request.config.name) - 1);
    if (!interface.empty()) {
        std::strncpy(request.config.if_name, interface.c_str(),
            sizeof(request.config.if_name) - 1);
    }
    if (address) {
        std::memcpy(&request.config.ip, address->bytes.data(), 4);
    }
    if (::setsockopt(m_fd.get(), IPPROTO_IP, IP_FW3, &request, sizeof(request)) < 0) {
        return fail(errnoError(std::format("IP_FW_NAT44_XCONFIG {}", name)).message, errno);
    }
    return {};
}

Result<> IpfwSocket::destroyNat44(std::uint16_t instance)
{
    if (auto loaded = ensureModule("ipfw_nat"); !loaded) {
        return loaded;
    }
    ipfw_obj_header request{};
    const std::string name = std::to_string(instance);
    request.opheader.opcode = IP_FW_NAT44_DESTROY;
    request.opheader.version = IP_FW3_OPVER;
    request.ntlv.head.length = sizeof(request.ntlv);
    std::strncpy(request.ntlv.name, name.c_str(), sizeof(request.ntlv.name) - 1);
    if (::setsockopt(m_fd.get(), IPPROTO_IP, IP_FW3, &request, sizeof(request)) < 0) {
        return fail(errnoError(std::format("IP_FW_NAT44_DESTROY {}", name)).message, errno);
    }
    return {};
}

namespace {

bool validDummynetNumber(std::uint16_t number)
{
    return number >= IPFW_ARG_MIN && number <= IPFW_ARG_MAX;
}

void fillOid(dn_id& oid, std::size_t len, int type, std::uint32_t id)
{
    oid.len = static_cast<std::uint16_t>(len);
    oid.type = static_cast<std::uint8_t>(type);
    oid.subtype = 0;
    oid.id = id;
}

template <typename T>
void appendObject(std::vector<std::uint8_t>& buffer, const T& object)
{
    const auto offset = buffer.size();
    buffer.resize(offset + sizeof(T));
    std::memcpy(buffer.data() + offset, &object, sizeof(T));
}

std::vector<std::uint8_t> dummynetHeader(int command)
{
    std::vector<std::uint8_t> buffer;
    dn_id header{};
    fillOid(header, sizeof(header), command, DN_API_VERSION);
    appendObject(buffer, header);
    return buffer;
}

void initFlowset(dn_fs& fs)
{
    // Scheduler parameters the caller does not set stay at -1 so the
    // kernel reuses/defaults them (the ipfw userland convention).
    for (auto& par : fs.par) {
        par = -1;
    }
}

} // namespace

Result<std::vector<std::uint8_t>> encodeDummynetPipe(const DummynetPipe& pipe)
{
    if (!validDummynetNumber(pipe.number)) {
        return fail("dummynet pipe number must be 1..65534");
    }
    if (pipe.delayMs > 10000) {
        return fail("dummynet pipe delay must be 0..10000 ms");
    }
    if (pipe.packetLossRate < 0) {
        return fail("dummynet pipe packet loss rate must not be negative");
    }
    if (pipe.queueSize > 0x7fffffffu) {
        return fail("dummynet pipe queue size out of range");
    }
    // A pipe is a WF2Q+ scheduler + link + FIFO flowset, exactly as
    // "ipfw pipe N config" sends it: the FIFO scheduler and its link
    // are derived in the kernel from the DN_PIPE_CMD scheduler.
    auto buffer = dummynetHeader(DN_CMD_CONFIG);

    dn_sch sch{};
    fillOid(sch.oid, sizeof(sch), DN_SCH, 0);
    sch.sched_nr = pipe.number;
    sch.flags |= DN_PIPE_CMD;
    appendObject(buffer, sch);

    dn_link link{};
    fillOid(link.oid, sizeof(link), DN_LINK, 0);
    link.link_nr = pipe.number;
    link.bandwidth = pipe.bandwidth;
    link.delay = pipe.delayMs;
    link.burst = pipe.burst;
    appendObject(buffer, link);

    dn_fs fs{};
    fillOid(fs.oid, sizeof(fs), DN_FS, 0);
    initFlowset(fs);
    fs.fs_nr = pipe.number + 2 * DN_MAX_ID;
    fs.sched_nr = pipe.number + DN_MAX_ID;
    fs.qsize = static_cast<int>(pipe.queueSize);
    fs.plr[0] = pipe.packetLossRate;
    if (pipe.queueSizeBytes) {
        fs.flags |= DN_QSIZE_BYTES;
    }
    if (pipe.noError) {
        fs.flags |= DN_NOERROR;
    }
    appendObject(buffer, fs);
    return buffer;
}

Result<std::vector<std::uint8_t>> encodeDummynetQueue(const DummynetQueue& queue)
{
    if (!validDummynetNumber(queue.number) || !validDummynetNumber(queue.pipe)) {
        return fail("dummynet queue and pipe numbers must be 1..65534");
    }
    if (queue.queueSize > 0x7fffffffu) {
        return fail("dummynet queue size out of range");
    }
    auto buffer = dummynetHeader(DN_CMD_CONFIG);

    dn_fs fs{};
    fillOid(fs.oid, sizeof(fs), DN_FS, 0);
    initFlowset(fs);
    fs.fs_nr = queue.number;
    fs.sched_nr = queue.pipe;
    fs.qsize = static_cast<int>(queue.queueSize);
    fs.buckets = queue.buckets;
    if (queue.weight) {
        fs.par[0] = *queue.weight;
    }
    if (queue.queueSizeBytes) {
        fs.flags |= DN_QSIZE_BYTES;
    }
    appendObject(buffer, fs);
    return buffer;
}

Result<std::vector<std::uint8_t>> encodeDummynetDelete(bool pipe, std::uint16_t number)
{
    if (!validDummynetNumber(number)) {
        return fail("dummynet pipe/queue number must be 1..65534");
    }
    struct {
        dn_id oid;
        std::uintptr_t entries[1];
    } request{};
    fillOid(request.oid, sizeof(request), DN_CMD_DELETE, DN_API_VERSION);
    request.oid.subtype = pipe ? DN_LINK : DN_FS;
    request.entries[0] = number;
    std::vector<std::uint8_t> buffer;
    appendObject(buffer, request);
    return buffer;
}

namespace {

Result<> sendDummynet(int fd, const Result<std::vector<std::uint8_t>>& request,
    const std::string& what)
{
    if (!request) {
        return std::unexpected(request.error());
    }
    if (::setsockopt(fd, IPPROTO_IP, IP_DUMMYNET3, request->data(),
            static_cast<socklen_t>(request->size()))
        < 0) {
        return fail(errnoError(what.c_str()).message, errno);
    }
    return {};
}

} // namespace

Result<> IpfwSocket::configureDummynetPipe(const DummynetPipe& pipe)
{
    if (auto loaded = ensureModule("dummynet"); !loaded) {
        return loaded;
    }
    return sendDummynet(m_fd.get(), encodeDummynetPipe(pipe),
        std::format("IP_DUMMYNET3 pipe {}", pipe.number));
}

Result<> IpfwSocket::configureDummynetQueue(const DummynetQueue& queue)
{
    if (auto loaded = ensureModule("dummynet"); !loaded) {
        return loaded;
    }
    return sendDummynet(m_fd.get(), encodeDummynetQueue(queue),
        std::format("IP_DUMMYNET3 queue {}", queue.number));
}

Result<> IpfwSocket::destroyDummynetPipe(std::uint16_t number)
{
    if (auto loaded = ensureModule("dummynet"); !loaded) {
        return loaded;
    }
    return sendDummynet(m_fd.get(), encodeDummynetDelete(true, number),
        std::format("IP_DUMMYNET3 delete pipe {}", number));
}

Result<> IpfwSocket::destroyDummynetQueue(std::uint16_t number)
{
    if (auto loaded = ensureModule("dummynet"); !loaded) {
        return loaded;
    }
    return sendDummynet(m_fd.get(), encodeDummynetDelete(false, number),
        std::format("IP_DUMMYNET3 delete queue {}", number));
}

namespace {

IpfwRule guardRule()
{
    IpfwRule rule;
    rule.number = kIpfwGuardRuleNumber;
    rule.set = kIpfwGuardSet;
    rule.action = IpfwAction::Accept;
    return rule;
}

} // namespace

Result<IpfwAllowGuard> IpfwAllowGuard::install(IpfwSocket& socket)
{
    // Default-accept kernel: the default rule already lets
    // everything through, so no guard is needed. An unreadable
    // sysctl (module not loaded) falls through to installing the
    // guard, which then fails with the same ENOPROTOOPT the
    // protected operations would have produced.
    if (auto defaultAccept = ipfwDefaultToAccept();
        defaultAccept && *defaultAccept) {
        return IpfwAllowGuard(&socket, false);
    }

    const auto rule = guardRule();
    auto encoded = encodeIpfwRule(rule);
    if (!encoded) {
        return std::unexpected(encoded.error());
    }
    if (auto existing = socket.listRules()) {
        for (const auto& state : *existing) {
            if (state.set != kIpfwGuardSet
                || state.number != kIpfwGuardRuleNumber) {
                continue;
            }
            if (state.words == encoded->words) {
                // Leftover from an interrupted apply: adopt it so
                // remove() restores the configured policy.
                return IpfwAllowGuard(&socket, true);
            }
            return fail(std::format(
                "ipfw set {} rule {} is occupied by a foreign rule; "
                "refusing to reconfigure the firewall without the "
                "accept-all guard (a default-deny window would cut "
                "all traffic)",
                kIpfwGuardSet, kIpfwGuardRuleNumber));
        }
    }
    if (auto res = socket.addRule(rule); !res) {
        return std::unexpected(res.error());
    }
    return IpfwAllowGuard(&socket, true);
}

Result<> IpfwAllowGuard::remove()
{
    if (!m_active) {
        return {};
    }
    if (auto res = m_socket->deleteRule(kIpfwGuardRuleNumber, kIpfwGuardSet);
        !res) {
        return res;
    }
    m_active = false;
    return {};
}

IpfwAllowGuard::~IpfwAllowGuard()
{
    if (m_active) {
        [[maybe_unused]] auto removed = remove();
    }
}

} // namespace stelleri::kernel
