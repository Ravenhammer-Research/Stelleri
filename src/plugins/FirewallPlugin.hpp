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
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

  private:
    /// True when this plugin turned net.link.ether.ipfw on (it was
    /// 0) for layer-2 ACL rules and has not turned it back off.
    /// Only then does removing the last layer-2 rule restore 0: a
    /// value someone else set (sysctl.conf, another tool, a
    /// previous daemon run) is never claimed or cleared here.
    bool m_etherIpfwOwned = false;
  };

} // namespace stelleri
