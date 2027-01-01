#pragma once

#include <string>
#include <utility>
#include <vector>

#include "sparv/error.hpp"
#include "sparv/unit.hpp"

namespace sparv {

// A jail as described by a [Jail] unit section. Parameters are libjail
// parameter names ("host.hostname", "allow.*", "mount.fstab", ...).
struct JailMount {
  std::string destination; // inside jail root, absolute
  std::string source;
  std::string fstype{"nullfs"};
  std::vector<std::string> options;
};

struct JailRctl {
  std::string resource;
  std::string limit; // action is always deny (YANG model)
};

struct JailSpec {
  std::string name;
  std::string path;
  std::vector<std::pair<std::string, std::string>> parameters;
  std::vector<JailMount> mounts;
  std::vector<JailRctl> rctl;
};

[[nodiscard]] Result<JailSpec> jail_spec_from_unit(const Unit& unit);

// Creates the jail and returns its jid. An existing jail with the same name is
// adopted (its jid is returned) so a persisted jail survives a daemon restart.
[[nodiscard]] Result<int> create_jail(const JailSpec& spec);

// Removes the jail. All processes in it are killed by the kernel.
[[nodiscard]] VoidResult remove_jail(int jid);

[[nodiscard]] bool jail_supported() noexcept;

// nmount(2) each mount at path+destination (creating the mount point),
// in order; already-mounted destinations are left alone.
[[nodiscard]] VoidResult apply_jail_mounts(const JailSpec& spec);
// Unmount in reverse order; not-mounted is a no-op.
[[nodiscard]] VoidResult remove_jail_mounts(const JailSpec& spec);
// rctl_add_rule jail:<name>:<resource>:deny=<limit> per rule.
[[nodiscard]] VoidResult apply_jail_rctl(const JailSpec& spec);
[[nodiscard]] VoidResult remove_jail_rctl(const JailSpec& spec);

} // namespace sparv
