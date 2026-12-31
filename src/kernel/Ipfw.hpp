#pragma once

#include "core/Error.hpp"
#include "kernel/Interface.hpp"
#include "kernel/UniqueFd.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

namespace stelleri::kernel {

enum class IpfwDirection {
    None,
    Ingress,
    Egress,
};

enum class IpfwAction {
    Accept,
    Deny,
    Reject,
    Count,
};

/// One Ethernet MAC address, wire order.
struct MacAddress {
    std::array<std::uint8_t, 6> bytes{};
    bool operator==(const MacAddress&) const = default;
};

/// MAC address match: the packet address masked with `mask` must
/// equal `address` masked with `mask` (the encoder pre-masks, as
/// O_MACADDR2 compares want == hdr & mask). The default mask matches
/// the exact address; an all-zero mask matches any address.
struct MacMatch {
    MacAddress address;
    MacAddress mask{{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};
    bool operator==(const MacMatch&) const = default;
};

/// Kernel-independent description of one ipfw rule.
struct IpfwRule {
    std::uint32_t number = 0; // 0 lets the kernel assign one
    std::uint8_t set = 0;
    IpfwAction action = IpfwAction::Accept;
    IpfwDirection direction = IpfwDirection::None;
    std::string interface;
    bool log = false;
    int family = 0; // optional AF_INET/AF_INET6 constraint
    std::optional<int> protocol;
    std::optional<Address> source;
    std::optional<Address> destination;
    std::optional<std::pair<std::uint16_t, std::uint16_t>> sourcePort;
    std::optional<std::pair<std::uint16_t, std::uint16_t>> destinationPort;
    // Layer-2 (Ethernet header) matches. Any of these, or layer2
    // itself, makes the encoder emit O_LAYER2 so the rule only
    // matches on the layer-2 ipfw invocation (IPFW_ARGS_ETHER, i.e.
    // net.link.ether.ipfw / bridge), never on the layer-3 pass over
    // the same packet. layer2 alone is for an Ethernet ACE with no
    // header leaves: it still must not match layer-3-only packets.
    bool layer2 = false;
    std::optional<MacMatch> sourceMac;
    std::optional<MacMatch> destinationMac;
    std::optional<std::uint16_t> etherType; // host order, e.g. 0x0800
    // Non-terminating ipfw actions, emitted before the forwarding
    // action in the same rule (O_NAT/O_PIPE/O_QUEUE continue rule
    // evaluation after translating/shaping). At most one of pipe/queue.
    std::optional<std::uint16_t> natInstance; // 1..65534, IPv4 only
    std::optional<std::uint16_t> pipe; // 1..65534
    std::optional<std::uint16_t> queue; // 1..65534
};

/// Encoded instruction stream for a rule.
struct EncodedRule {
    std::vector<std::uint32_t> words;
    std::uint16_t actionOffset = 0;
};

/// One rule as reported by the kernel.
struct IpfwRuleState {
    std::uint32_t number = 0;
    std::uint8_t set = 0;
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
    std::vector<std::uint32_t> words;
    std::uint16_t actionOffset = 0;
};

/// Pure encoder, unit-testable without root.
Result<EncodedRule> encodeIpfwRule(const IpfwRule& rule);

/// Decoded view of a kernel rule's instruction words, for attributing
/// counters to the ACE/attachment that produced the rule.
struct DecodedRule {
    IpfwDirection direction = IpfwDirection::None;
    std::string interface; // recv/xmit interface, empty when unbound
    std::optional<IpfwAction> action;
    std::optional<std::uint16_t> natInstance;
    std::optional<std::uint16_t> pipe;
    std::optional<std::uint16_t> queue;
    bool log = false;
    bool layer2 = false; // O_LAYER2 present
    // O_MACADDR2, addresses as stored (already masked). Absent when
    // the rule has no MAC instruction; a present match with an
    // all-zero mask is how "any" is stored for that side.
    std::optional<MacMatch> sourceMac;
    std::optional<MacMatch> destinationMac;
    // First O_MAC_TYPE range's low end; the encoder emits a single
    // exact value, foreign multi-range rules decode to their first.
    std::optional<std::uint16_t> etherType;
    // First O_IP_SRCPORT / O_IP_DSTPORT range, host order (the
    // kernel compares ntohs() of the packet port against the stored
    // values directly). Negated port instructions are not decoded:
    // they match the complement of the range, not the range.
    std::optional<std::pair<std::uint16_t, std::uint16_t>> sourcePort;
    std::optional<std::pair<std::uint16_t, std::uint16_t>> destinationPort;
};

/// Decode direction/interface/action from instruction words. Unknown
/// opcodes are skipped by their encoded length; a truncated stream is
/// an error, never a partial decode.
Result<DecodedRule> decodeIpfwRule(const std::vector<std::uint32_t>& words);

/// One dummynet pipe (link + FIFO flowset, the "pipe N config"
/// object). Numbers are 1..65534; bandwidth 0 is unlimited.
struct DummynetPipe {
    std::uint16_t number = 0;
    std::uint32_t bandwidth = 0; // bit/s
    std::uint16_t delayMs = 0; // 0..10000
    std::uint64_t burst = 0; // bytes
    std::uint32_t queueSize = 0; // 0 = kernel default
    bool queueSizeBytes = false;
    std::int32_t packetLossRate = 0; // scaled: INT32_MAX is 100%
    bool noError = false;
    bool operator==(const DummynetPipe&) const = default;
};

/// One dummynet queue (flowset feeding a pipe's scheduler, the
/// "queue N config pipe P ..." object).
struct DummynetQueue {
    std::uint16_t number = 0;
    std::uint16_t pipe = 0; // scheduler/pipe number, 1..65534
    std::optional<std::uint16_t> weight;
    std::uint32_t queueSize = 0; // 0 = kernel default
    bool queueSizeBytes = false;
    std::uint32_t buckets = 0; // 0 = kernel default
    bool operator==(const DummynetQueue&) const = default;
};

/// Pure encoders for the IP_DUMMYNET3 request buffers (a DN_CMD_*
/// dn_id header followed by dn_sch/dn_link/dn_fs objects), unit
/// testable without root. Layout follows <netinet/ip_dummynet.h>.
Result<std::vector<std::uint8_t>> encodeDummynetPipe(const DummynetPipe& pipe);
Result<std::vector<std::uint8_t>> encodeDummynetQueue(const DummynetQueue& queue);
/// DN_CMD_DELETE for a pipe (DN_LINK) or queue (DN_FS).
Result<std::vector<std::uint8_t>> encodeDummynetDelete(bool pipe, std::uint16_t number);

/// net.link.ether.ipfw: nonzero subjects Ethernet frames to ipfw
/// (the layer-2 invocation O_LAYER2 rules match on). Without it,
/// layer-2 rules are installed but never evaluated. Read and set
/// via sysctlbyname; setting reads the value back and fails when
/// the kernel does not hold the requested value.
Result<int> etherIpfw();
Result<> setEtherIpfw(int value);

/// ipfw control socket (raw socket + IP_FW3 opcodes).
class IpfwSocket {
public:
    static Result<IpfwSocket> open();

    IpfwSocket(IpfwSocket&&) noexcept = default;
    IpfwSocket& operator=(IpfwSocket&&) noexcept = default;
    IpfwSocket(const IpfwSocket&) = delete;
    IpfwSocket& operator=(const IpfwSocket&) = delete;

    Result<> addRule(const IpfwRule& rule);
    Result<> deleteSet(std::uint8_t set);
    Result<std::vector<IpfwRuleState>> listRules();

    /// Create/modify a NAT44 instance (IP_FW_NAT44_XCONFIG). The
    /// instance is named by its decimal number, matching the
    /// stelleri-ipfw nat-instance leaf. Exactly one of address /
    /// interface identifies the alias address source.
    Result<> configureNat44(std::uint16_t instance,
        const std::optional<Address>& address, const std::string& interface);
    Result<> destroyNat44(std::uint16_t instance);

    /// Create/modify a dummynet pipe or queue (IP_DUMMYNET3
    /// DN_CMD_CONFIG), and destroy one (DN_CMD_DELETE).
    Result<> configureDummynetPipe(const DummynetPipe& pipe);
    Result<> configureDummynetQueue(const DummynetQueue& queue);
    Result<> destroyDummynetPipe(std::uint16_t number);
    Result<> destroyDummynetQueue(std::uint16_t number);

private:
    explicit IpfwSocket(UniqueFd fd)
        : m_fd(std::move(fd))
    {
    }

    UniqueFd m_fd;
};

} // namespace stelleri::kernel
