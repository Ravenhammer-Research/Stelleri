#include "sparv/unit.hpp"

namespace sparv {

UnitKind unit_kind_from_name(std::string_view name) noexcept {
  const auto ends_with = [name](std::string_view suffix) {
    return name.size() >= suffix.size() && name.substr(name.size() - suffix.size()) == suffix;
  };
  if (ends_with(".service"))
    return UnitKind::service;
  if (ends_with(".jail"))
    return UnitKind::jail;
  if (ends_with(".vm"))
    return UnitKind::vm;
  if (ends_with(".socket"))
    return UnitKind::socket;
  if (ends_with(".timer"))
    return UnitKind::timer;
  if (ends_with(".target"))
    return UnitKind::target;
  if (ends_with(".device"))
    return UnitKind::device;
  if (ends_with(".zfs"))
    return UnitKind::zfs;
  return UnitKind::unknown;
}

} // namespace sparv
