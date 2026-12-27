#pragma once

#include "core/Error.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace stelleri::kernel {

struct Address {
    int family = 0; // AF_INET or AF_INET6
    std::array<std::uint8_t, 16> bytes{};
    std::uint8_t prefixLength = 0;

    bool operator==(const Address&) const = default;
};

struct InterfaceCounters {
    std::uint64_t inOctets = 0;
    std::uint64_t outOctets = 0;
    std::uint64_t inPackets = 0;
    std::uint64_t outPackets = 0;
    std::uint64_t inMulticast = 0;
    std::uint64_t outMulticast = 0;
    std::uint64_t inErrors = 0;
    std::uint64_t outErrors = 0;
    std::uint64_t inDrops = 0;
    std::uint64_t outDrops = 0;
    std::uint64_t unknownProtocols = 0;
    std::uint64_t collisions = 0;
    std::uint64_t discontinuityTime = 0; // epoch seconds when counters were reset
};

/// Media as reported by SIOCGIFMEDIA (words from net/if_media.h).
struct MediaState {
    std::uint32_t current = 0;
    std::uint32_t active = 0;
    std::uint32_t mask = 0;
    int status = 0; // IFM_AVALID / IFM_ACTIVE
    std::vector<std::uint32_t> supported;

    bool carrier() const;
    bool activeNow() const;
};

/// Interface capabilities from SIOCGIFCAP.
struct InterfaceCapabilities {
    int enabled = 0;
    int supported = 0;
};

/// One address as reported by the kernel, with provenance for ietf-ip
/// origin/status. origin is an ietf-ip ip-address-origin identity suffix
/// (static/dhcp/link-layer/...), status an ietf-ip address status enum.
struct AddressInfo {
    Address address;
    std::string origin = "static";
    std::string status = "preferred";
    bool tentative = false;
    bool duplicated = false;
};

struct InterfaceState {
    std::string name;
    unsigned flags = 0;
    unsigned mtu = 0;
    unsigned ifIndex = 0;
    std::uint64_t speed = 0; // bits per second
    std::uint8_t ifType = 0;
    std::string physAddress;
    std::string description;
    std::vector<Address> addresses;
    std::vector<AddressInfo> addressInfo;
    InterfaceCounters counters;
    std::uint64_t lastChange = 0; // epoch seconds, if_data.ifi_lastchange
    std::uint8_t linkState = 0; // LINK_STATE_* from net/if.h
    std::uint32_t fib = 0;
    bool fibKnown = false;

    bool enabled() const;
};

/// ioctl-based configuration of a single network interface.
class Interface {
public:
    explicit Interface(std::string name);

    const std::string& name() const { return m_name; }

    Result<> setEnabled(bool enabled);
    Result<> setMtu(std::uint32_t mtu);
    Result<> setDescription(std::string_view description);
    Result<> setFib(std::uint32_t fib);
    Result<std::uint32_t> getFib() const;

    /// Current/active/supported media (SIOCGIFMEDIA).
    Result<MediaState> getMedia() const;
    /// Select media (SIOCSIFMEDIA). The interface must be down.
    Result<> setMedia(std::uint32_t media);

    /// Enabled/supported interface capabilities (SIOCGIFCAP).
    Result<InterfaceCapabilities> getCapabilities() const;
    /// Request capabilities (SIOCSIFCAP). Bits outside the supported set,
    /// and changes to IFCAP_CANTCHANGE bits, are an error, never masked.
    Result<> setCapabilities(int enabled);

    Result<> addAddress(const Address& address);
    Result<> removeAddress(const Address& address);

    /// Create a clone interface (SIOCIFCREATE2). `name` is the name passed to
    /// the clone driver, e.g. "vlan100" or "epair0".
    static Result<> create(const std::string& name);
    /// Destroy this clone interface (SIOCIFDESTROY).
    Result<> destroy() const;
    /// Configure this VLAN interface's parent and tag (SIOCSETVLAN).
    Result<> setVlan(const std::string& parent, std::uint16_t tag);
    /// Clear VLAN parent/tag (SIOCSETVLAN with empty parent, tag 0).
    Result<> clearVlan();

    // Bridge members (SIOCSDRVSPEC/SIOCGDRVSPEC, BRDGADD/BRDGDEL/BRDGGIFS
    // from net/if_bridgevar.h).
    Result<std::vector<std::string>> bridgeMembers() const;
    Result<> addBridgeMember(const std::string& member);
    Result<> removeBridgeMember(const std::string& member);

    // LAGG ports/protocol (SIOCGLAGG/SIOCSLAGGPORT/SIOCSLAGGDELPORT/
    // SIOCSLAGG from net/if_lagg.h). Protocol names are the LAGG_PROTOS
    // names: failover, fec, lacp, loadbalance, roundrobin, broadcast, none.
    Result<std::vector<std::string>> laggPorts() const;
    Result<std::string> laggProtocol() const;
    Result<> addLaggPort(const std::string& port);
    Result<> removeLaggPort(const std::string& port);
    Result<> setLaggProtocol(const std::string& protocol);

    // Tunnel outer addresses (SIOCSIFPHYADDR/SIOCGIFPHYADDR/SIOCDIFPHYADDR)
    // for gif/gre/vxlan-style clones. Both addresses must share a family.
    Result<> setTunnel(const Address& source, const Address& destination);
    Result<> clearTunnel();
    Result<std::optional<std::pair<Address, Address>>> tunnel() const;

    // IPv6 ND6 per-interface flags (SIOCGIFINFO_IN6/SIOCSIFINFO_IN6,
    // in6_ndireq from netinet6/nd6.h): accept_rtadv is the autoconf/SLAAC
    // switch, ifdisabled disables IPv6 on the interface, no_dad disables
    // duplicate address detection. There is no per-interface DAD transmit
    // count or temporary-address lifetime in FreeBSD; those YANG leaves
    // are rejected by the plugin, not mapped here.
    struct Nd6Flags {
        bool acceptRtadv = false;
        bool ifDisabled = false;
        bool noDad = false;
        bool autoLinkLocal = false;
        std::uint32_t raw = 0;
    };
    Result<Nd6Flags> nd6Flags() const;
    Result<> setNd6Flags(const Nd6Flags& flags);

    /// Names of interface cloners available on this system
    /// (SIOCGIFCLONERS), e.g. bridge, epair, gif, lagg, tap, tun, vlan.
    static Result<std::vector<std::string>> cloneTypes();
    static bool isCloneType(const std::string& name);

    static bool exists(const std::string& name);


    static Result<InterfaceState> get(const std::string& name);
    static Result<std::vector<InterfaceState>> list();

private:
    std::string m_name;
};

std::string formatAddress(const Address& address);

/// Link-local IPv6 addresses of every interface as "fe80::...%ifname",
/// suitable for getaddrinfo(3) (NETCONF listeners) and LLDP management
/// addresses.
Result<std::vector<std::string>> linkLocalAddresses();

/// ifconfig(8)-style name of a media word, e.g. "1000baseT full-duplex".
std::string mediaName(std::uint32_t media);
/// Media subtype named `name` (e.g. "1000baseT"), as the raw if_media.h
/// word. Case-insensitive.
std::optional<std::uint32_t> parseMediaSubtype(const std::string& name);
/// Media option named `name` (e.g. "full-duplex"), as the raw if_media.h
/// word. Case-insensitive.
std::optional<std::uint32_t> parseMediaOption(const std::string& name);

/// Media word for `subtype` (optional) and `options` on top of `current`.
/// Options named "-x" are cleared instead of set.
Result<std::uint32_t> composeMedia(std::uint32_t current,
    const std::optional<std::string>& subtype,
    const std::vector<std::string>& options);

/// Apply "name"/"-name" capability changes to `enabled`, bounded by
/// `supported`.
Result<int> applyCapabilityChanges(int enabled, int supported,
    const std::vector<std::string>& changes);

/// ifconfig(8)-style names of the capability bits in `capabilities`.
std::vector<std::string> capabilityNames(int capabilities);
/// Capability bit named `name` (e.g. "rxcsum"), or nullopt when unknown.
/// Covers every low-32 IFCAP_* bit in net/if.h plus the ifconfig(8)
/// aliases (tso, wol, toe, hwcsum, ...). IFCAP2 bits (>=32, NV ioctl
/// only) are deliberately not returned: SIOCGIFCAP cannot report them.
std::optional<int> parseCapabilityName(const std::string& name);
/// True for names that exist but need the IFCAP2/NV interface
/// (rxtls4, rxtls6, ipsec_offload, geneve_hwcsum, geneve_hwtso), so the
/// plugin can reject them explicitly instead of "unknown capability".
bool isCap2Name(const std::string& name);

/// IANA ifType identity suffix for a kernel ifi_type (net/if_types.h),
/// e.g. IFT_L2VLAN -> "l2vlan". Unknown types map to "other", never to a
/// guessed ethernet/loopback.
std::string ianaIfType(std::uint8_t ifType);
/// FreeBSD clone driver for an IANA ifType identity suffix, or nullopt
/// when the type is physical/ambiguous (ethernetCsmacd, other, ...).
std::optional<std::string> cloneDriverForIanaType(const std::string& identity);
/// Expected IANA identity suffix for a FreeBSD clone driver, or nullopt.
std::optional<std::string> ianaTypeForCloneDriver(const std::string& driver);
/// stelleri-if-type supplement value for a clone driver / interface name:
/// the driver name itself for FreeBSD-only kinds that iana-if-type cannot
/// distinguish (epair, tap, tun, disc, carp, enc, pflog, pfsync, stf,
/// vxlan, wg, ...). This is the value the YANG supplement leaf carries;
/// ietf-interfaces:type stays primary.
std::string stelleriIfType(const std::string& cloneDriverOrName);

} // namespace stelleri::kernel
