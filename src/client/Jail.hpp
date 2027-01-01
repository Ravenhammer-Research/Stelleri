#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "client/DomainEdit.hpp"

namespace stelleri::client {

  using JailEdit = DomainFieldEdit;

  /// One configured jail plus supervisor/kernel state
  /// (/stelleri-jail:jails/jail, operational).
  struct Jail {
    std::string name;
    bool enabled{true};
    std::string path;
    std::string dataset;
    std::string hostname;
    std::string vnet; // new / inherit
    std::string supervisor; // running/stopped/absent/failed/unavailable
    std::optional<std::int32_t> jid;
    bool present{false};
    std::string error;
    std::vector<std::pair<std::string, std::string>> entries;
  };

} // namespace stelleri::client
