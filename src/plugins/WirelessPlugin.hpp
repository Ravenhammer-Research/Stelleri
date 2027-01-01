#pragma once

#include "core/Plugin.hpp"
#include "kernel/Wireless.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <map>
#include <optional>
#include <format>
#include <string>

namespace stelleri {

  /// Applies parent-radio configuration
  /// (`/stelleri-wireless:wireless/radio`, global and
  /// schema-mounted per network instance; conflicting definitions
  /// of one radio/VAP are rejected) and station/hostap wireless
  /// configuration
  /// (`stelleri-wireless:wireless` augmenting an `iana-if-type:ieee80211`
  /// ietf-interfaces entry) through net80211 ioctls and the
  /// wpa_supplicant control socket, and reports association/scan state
  /// as operational data under the same augment. See
  /// yang/stelleri-wireless@2026-12-27.yang for why no standard module
  /// covers a station and what was checked.
  class WirelessPlugin : public Plugin {
  public:
    std::string name() const override { return "wireless"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
      const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(
      std::optional<libyang::DataNode>& root, libyang::Context& ctx) override;

    /// Desired wireless configuration per interface name, translated
    /// from a candidate/running tree. Pure translation, kept separate
    /// from the kernel/wpa calls so it can be unit tested. Interfaces
    /// without a wireless container are absent from the map.
    static std::map<std::string, kernel::WirelessConfig> desiredConfigs(
      const std::optional<libyang::DataNode>& tree);

    /// Desired parent-radio configuration per radio name, from the
    /// /stelleri-wireless:wireless/radio list. Pure translation,
    /// unit tested like desiredConfigs.
    static std::map<std::string, kernel::WirelessRadioConfig> desiredRadioConfigs(
      const std::optional<libyang::DataNode>& tree);
  };

} // namespace stelleri
