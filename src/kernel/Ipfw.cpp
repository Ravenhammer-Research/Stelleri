#include "kernel/Ipfw.hpp"

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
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

Error errnoError(const char* what)
{
    return Error(std::string(what) + ": " + std::strerror(errno), errno);
}

} // namespace

Result<EncodedRule> encodeIpfwRule(const IpfwRule& rule)
{
    if (rule.set > 31) {
        return fail("ipfw set must be 0..31");
    }
    if ((rule.sourcePort || rule.destinationPort) && !rule.protocol) {
        return fail("port matches require a protocol");
    }
    if (rule.source && rule.destination && rule.source->family != rule.destination->family) {
        return fail("source and destination address families differ");
    }

    int family = rule.family;
    if (rule.source) {
        family = rule.source->family;
    }
    if (rule.destination) {
        family = rule.destination->family;
    }

    EncodedRule encoded;
    auto& words = encoded.words;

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
        ipfw_insn_u16 insn{};
        insn.o.opcode = source ? O_IP_SRCPORT : O_IP_DSTPORT;
        insn.o.len = F_INSN_SIZE(ipfw_insn_u16);
        insn.ports[0] = htons(range.first);
        insn.ports[1] = htons(range.second);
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
        ipfw_insn insn{};
        insn.opcode = rule.direction == IpfwDirection::Ingress ? O_IN : O_XMIT;
        insn.len = F_INSN_SIZE(ipfw_insn);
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

    return encoded;
}

Result<IpfwSocket> IpfwSocket::open()
{
    UniqueFd fd(::socket(AF_INET, SOCK_RAW, IPPROTO_RAW));
    if (!fd) {
        return fail(errnoError("ipfw socket").message, errno);
    }
    return IpfwSocket(std::move(fd));
}

Result<> IpfwSocket::addRule(const IpfwRule& rule)
{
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

    const std::size_t ruleSize = sizeof(ip_fw_rule) - sizeof(ipfw_insn)
        + encoded->words.size() * sizeof(std::uint32_t);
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

Result<> IpfwSocket::deleteAll()
{
    ipfw_range_header header{};
    header.opheader.opcode = IP_FW_XDEL;
    header.opheader.version = IP_FW3_OPVER;
    header.range.head.type = IPFW_TLV_RANGE;
    header.range.head.length = sizeof(ipfw_range_tlv);
    header.range.flags = IPFW_RCFLAG_ALL;

    socklen_t length = sizeof(header);
    if (::getsockopt(m_fd.get(), IPPROTO_IP, IP_FW3, &header, &length) != 0) {
        return fail(errnoError("ipfw delete all").message, errno);
    }
    return {};
}

} // namespace stelleri::kernel
