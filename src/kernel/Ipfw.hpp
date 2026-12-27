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
    Result<> deleteAll();
    Result<std::vector<IpfwRuleState>> listRules();

private:
    explicit IpfwSocket(UniqueFd fd)
        : m_fd(std::move(fd))
    {
    }

    UniqueFd m_fd;
};

} // namespace stelleri::kernel
