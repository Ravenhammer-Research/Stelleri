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
  Result<std::vector<std::uint8_t>> encodeDummynetPipe(
    const DummynetPipe& pipe);
  Result<std::vector<std::uint8_t>> encodeDummynetQueue(
    const DummynetQueue& queue);
  /// DN_CMD_DELETE for a pipe (DN_LINK) or queue (DN_FS).
  Result<std::vector<std::uint8_t>> encodeDummynetDelete(
    bool pipe, std::uint16_t number);

  /// net.link.ether.ipfw: nonzero subjects Ethernet frames to ipfw
  /// (the layer-2 invocation O_LAYER2 rules match on). Without it,
  /// layer-2 rules are installed but never evaluated. Read and set
  /// via sysctlbyname; setting reads the value back and fails when
  /// the kernel does not hold the requested value.
  Result<int> etherIpfw();
  Result<> setEtherIpfw(int value);

  /// net.inet.ip.fw.default_to_accept: the loader tunable that decides
  /// whether ipfw's default rule (65535) accepts or denies. It only
  /// exists while the ipfw module is loaded and cannot be changed
  /// afterwards, so a default-deny kernel can only be made safe by an
  /// explicit allow rule (IpfwAllowGuard below), never by flipping
  /// this sysctl at runtime. Errors when the module is not loaded.
  Result<bool> ipfwDefaultToAccept();

  /// The guard rule lives in set 31 (reserved: ACL plans reject it,
  /// see FirewallPlugin) at rule number 1, the earliest slot, so it
  /// is evaluated before every ACL rule and before the default rule.
  inline constexpr std::uint8_t kIpfwGuardSet = 31;
  inline constexpr std::uint32_t kIpfwGuardRuleNumber = 1;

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
    /// Delete the single rule `number` in `set` (IP_FW_XDEL with a
    /// one-rule range restricted to the set).
    Result<> deleteRule(std::uint32_t number, std::uint8_t set);
    Result<std::vector<IpfwRuleState>> listRules();

    /// Create/modify a NAT44 instance (IP_FW_NAT44_XCONFIG). The
    /// instance is named by its decimal number, matching the
    /// stelleri-ipfw nat-instance leaf. Exactly one of address /
    /// interface identifies the alias address source.
    Result<> configureNat44(std::uint16_t instance,
      const std::optional<Address>& address,
      const std::string& interface);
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

  /// Temporary accept-all guard for firewall reconfiguration.
  ///
  /// Loading ipfw with the default-deny default rule, enabling
  /// net.link.ether.ipfw, or deleting/rebuilding a rule set that held
  /// the allow rules all cut every packet -- including the SSH
  /// session driving the change -- until an allow rule lands. The
  /// guard closes that window: install() puts an unconditional
  /// accept at rule 1 in the reserved set 31 BEFORE anything is
  /// enabled, deleted or rebuilt, and remove() takes it back out
  /// only after the new rules (and any ether-ipfw change) are in
  /// place, restoring the configured policy. A plain accept with no
  /// matches covers both the layer-3 and the Ethernet invocation.
  ///
  /// When the default rule already accepts
  /// (net.inet.ip.fw.default_to_accept=1) install() is a no-op: the
  /// window cannot cut traffic. When the sysctl is unreadable the
  /// guard is installed anyway; if the ipfw module is not loaded
  /// that fails with ENOPROTOOPT, exactly as the rule operations it
  /// protects would have.
  ///
  /// install() adopts an identical guard rule left behind by an
  /// earlier interrupted apply (remove() then clears it); a
  /// different rule squatting on set 31 rule 1 is an error, never
  /// silently replaced. The destructor removes the guard
  /// best-effort; callers that must know it is gone call remove()
  /// and check the result. The socket must outlive the guard.
  class IpfwAllowGuard {
  public:
    static Result<IpfwAllowGuard> install(IpfwSocket& socket);

    IpfwAllowGuard(IpfwAllowGuard&& other) noexcept
      : m_socket(other.m_socket)
      , m_active(other.m_active)
    {
      other.m_active = false;
    }
    IpfwAllowGuard& operator=(IpfwAllowGuard&&) = delete;
    IpfwAllowGuard(const IpfwAllowGuard&) = delete;
    IpfwAllowGuard& operator=(const IpfwAllowGuard&) = delete;
    ~IpfwAllowGuard();

    /// True when a guard rule is installed (false when the
    /// default rule already accepts and none was needed).
    bool active() const { return m_active; }

    /// Remove the guard rule and restore the configured policy.
    /// No-op when inactive. On failure the guard stays active so
    /// the caller (or the destructor) can retry.
    Result<> remove();

  private:
    IpfwAllowGuard(IpfwSocket* socket, bool active)
      : m_socket(socket)
      , m_active(active)
    {
    }

    IpfwSocket* m_socket = nullptr;
    bool m_active = false;
  };

} // namespace stelleri::kernel
