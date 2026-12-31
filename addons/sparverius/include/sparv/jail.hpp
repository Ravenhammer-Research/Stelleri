#pragma once

#include <string>
#include <utility>
#include <vector>

#include "sparv/error.hpp"
#include "sparv/unit.hpp"

namespace sparv {

// A jail as described by a [Jail] unit section. Parameters are libjail
// parameter names ("host.hostname", "allow.*", "mount.fstab", ...).
struct JailSpec {
  std::string name;
  std::string path;
  std::vector<std::pair<std::string, std::string>> parameters;
};

[[nodiscard]] Result<JailSpec> jail_spec_from_unit(const Unit& unit);

// Creates the jail and returns its jid. An existing jail with the same name is
// adopted (its jid is returned) so a persisted jail survives a daemon restart.
[[nodiscard]] Result<int> create_jail(const JailSpec& spec);

// Removes the jail. All processes in it are killed by the kernel.
[[nodiscard]] VoidResult remove_jail(int jid);

[[nodiscard]] bool jail_supported() noexcept;

} // namespace sparv
