#pragma once

#include "core/Plugin.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <format>
#include <string>

namespace stelleri {

/// Applies ietf-interfaces/ietf-ip configuration through ioctl(2) and binds
/// interfaces to the FIB of their network instance.
class InterfacesPlugin : public Plugin {
public:
    std::string name() const override { return "interfaces"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
        const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
        std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

    /// Bring lo0 up with 127.0.0.1/8 and ::1/128 through ioctl(2).
    ///
    /// Stelleri owns the loopback unconditionally: it is not configuration
    /// data (nothing is pushed into the datastore) and must not depend on
    /// the startup datastore contents. Called by stellerid at startup.
    Result<> ensureLoopback();

private:
    /// Kernel state captured before stelleri first changes an interface,
    /// so removing the mtu/capabilities/media leaves reverts to it.
    /// Limitation: after a daemon restart the baseline is whatever the
    /// kernel already has (the driver default MTU is not knowable).
    struct Baseline {
        std::optional<std::uint32_t> mtu;
        std::optional<int> capsEnabled;
        // IFCAP2 enabled names at baseline (SIOCGIFCAPNV); absent
        // when the interface has no IFCAP_NV.
        std::optional<std::vector<std::string>> cap2Enabled;
        std::optional<std::uint32_t> media;
        // ifconfig flag names on before stelleri first changed them,
        // so removing a flag leaf reverts to the captured value.
        std::optional<std::vector<std::string>> flagsOn;
        // laggtype recorded at creation (create-only, not readable
        // back); a later differing leaf is an explicit error.
        std::optional<std::string> laggType;
    };
    std::map<std::string, Baseline> m_baselines;
};

} // namespace stelleri
