#pragma once

#include "core/Error.hpp"
#include "kernel/Interface.hpp"
#include "kernel/UniqueFd.hpp"

#include <cstdint>
#include <optional>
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
