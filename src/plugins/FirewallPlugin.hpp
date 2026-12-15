#pragma once

#include "core/Plugin.hpp"

namespace stelleri {

/// Maps ietf-access-control-list ACEs onto ipfw rule sets.
class FirewallPlugin : public Plugin {
public:
    std::string name() const override { return "firewall"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
        const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;
};

} // namespace stelleri
