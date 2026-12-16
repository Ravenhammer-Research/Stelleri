#pragma once

#include "core/Plugin.hpp"

namespace stelleri {

/// Applies ietf-interfaces/ietf-ip configuration through ioctl(2) and binds
/// interfaces to the FIB of their network instance.
class InterfacesPlugin : public Plugin {
public:
    std::string name() const override { return "interfaces"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
        const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

    /// Bring lo0 up with 127.0.0.1/8 and ::1/128 through ioctl(2).
    ///
    /// Stelleri owns the loopback unconditionally: it is not configuration
    /// data (nothing is pushed into the datastore) and must not depend on
    /// the startup datastore contents. Called by stellerid at startup.
    Result<> ensureLoopback();
};

} // namespace stelleri
