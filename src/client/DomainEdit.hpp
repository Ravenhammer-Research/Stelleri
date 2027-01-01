#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace stelleri::client {

  /// A field-structured edit to one jail / VM / ZFS pool entry.
  /// `fields` maps a leaf path relative to the entry (e.g.
  /// "path", "mount[destination='/dev']/source",
  /// "disk[name='root']/path", "dataset[name='tank/jails/web']/
  /// mountpoint") to its value; `lists` maps a leaf-list path to
  /// values to add (exec-start argv, ip4-address, vdev devices);
  /// `removeFields` are relative leaf paths to delete. The
  /// client library validates the relative paths against the
  /// domain's leaf allowlist before building libyang edit nodes;
  /// it never assembles XML and never talks to the kernel --
  /// lifecycle is the server's commit through sparverius.
  struct DomainFieldEdit {
    std::string name;
    std::map<std::string, std::string> fields;
    std::map<std::string, std::vector<std::string>> lists;
    std::vector<std::string> removeFields;
    bool remove{false};
  };


  namespace detail {

    struct Domain {
      const char* module;
      const char* container;
      const char* list;
      std::set<std::string> leaves;
      std::set<std::string> leafLists;
    };

  } // namespace detail
} // namespace stelleri::client
