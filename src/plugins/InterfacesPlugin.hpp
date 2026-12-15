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
};

} // namespace stelleri
