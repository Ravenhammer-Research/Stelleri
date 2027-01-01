#pragma once

#include "core/Error.hpp"
#include "core/YangUtils.hpp"

#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace stelleri::localyang {

  // Local augment leaves are looked up by leaf name, not by module name.
  // The split modules are stelleri-interfaces (st-if), stelleri-fib
  // (st-fib), stelleri-ipfw (st-ipfw), stelleri-routing (st-rt)
  // and stelleri-if-type (st-ift); leaf names are the contract, and a leaf
  // in a module whose name starts with "stelleri" is preferred over a
  // same-named standard leaf.
  inline std::optional<libyang::DataNode> child(
    const libyang::DataNode& parent, std::string_view name)
  {
    std::optional<libyang::DataNode> fallback;
    for (auto node : parent.immediateChildren()) {
      if (node.schema().name() != name) {
        continue;
      }
      if (std::string_view(node.schema().module().name())
            .starts_with("stelleri")) {
        return node;
      }
      if (!fallback) {
        fallback = node;
      }
    }
    return fallback;
  }

  inline std::vector<libyang::DataNode> children(
    const libyang::DataNode& parent, std::string_view name)
  {
    std::vector<libyang::DataNode> result;
    for (auto node : parent.immediateChildren()) {
      if (node.schema().name() == name &&
        std::string_view(node.schema().module().name())
          .starts_with("stelleri")) {
        result.push_back(node);
      }
    }
    return result;
  }

  inline std::optional<std::string> value(
    const libyang::DataNode& parent, std::string_view name)
  {
    auto node = child(parent, name);
    if (!node || !node->isTerm()) {
      return std::nullopt;
    }
    return node->asTerm().valueStr();
  }

  inline std::vector<std::string> values(
    const libyang::DataNode& parent, std::string_view name)
  {
    std::vector<std::string> result;
    for (auto node : children(parent, name)) {
      if (node.isTerm()) {
        result.push_back(node.asTerm().valueStr());
      }
    }
    return result;
  }

  inline std::optional<bool> boolean(
    const libyang::DataNode& parent, std::string_view name)
  {
    auto text = value(parent, name);
    if (!text) {
      return std::nullopt;
    }
    return *text == "true";
  }

  inline std::optional<std::uint32_t> u32(
    const libyang::DataNode& parent, std::string_view name)
  {
    auto text = value(parent, name);
    if (!text) {
      return std::nullopt;
    }
    try {
      std::size_t used = 0;
      const auto number = std::stoul(*text, &used);
      if (used != text->size() || number > 0xfffffffful) {
        return std::nullopt;
      }
      return static_cast<std::uint32_t>(number);
    } catch (...) {
      return std::nullopt;
    }
  }

  inline std::optional<std::uint16_t> u16(
    const libyang::DataNode& parent, std::string_view name)
  {
    auto number = u32(parent, name);
    if (!number || *number > 0xffff) {
      return std::nullopt;
    }
    return static_cast<std::uint16_t>(*number);
  }

  /// Module names a local augment leaf may live in. Used only to create
  /// operational nodes; reads are module-agnostic (above).
  inline const std::vector<std::string>& candidateModules()
  {
    static const std::vector<std::string> modules = {
      "stelleri-interfaces",
      "stelleri-fib",
      "stelleri-ipfw",
      "stelleri-routing",
      "stelleri-if-type",
      "stelleri-vnet",
    };
    return modules;
  }

  /// Create `relativePath` (e.g. "media-state/current") below `parent` in
  /// whichever local module defines it. Returns false when no candidate
  /// module defines the leaf (the augment does not exist in this schema);
  /// callers that require the leaf must surface that, not ignore it.
  inline bool add(libyang::DataNode& parent,
    const std::string& relativePath,
    const std::string& leafValue,
    bool update = false)
  {
    // If the first path element already exists, its module is authoritative.
    const auto slash = relativePath.find('/');
    const std::string head = relativePath.substr(0, slash);
    std::vector<std::string> modules;
    if (auto existing = child(parent, head)) {
      modules.push_back(std::string(existing->schema().module().name()));
    }
    for (const auto& module : candidateModules()) {
      if (modules.empty() || modules.front() != module) {
        modules.push_back(module);
      }
    }
    for (const auto& module : modules) {
      try {
        auto created = update
          ? parent.newPath(std::format("{}:{}", module, relativePath),
              leafValue, libyang::CreationOptions::Update)
          : parent.newPath(
              std::format("{}:{}", module, relativePath), leafValue);
        if (created) {
          return true;
        }
      } catch (const std::exception&) {
        // Not this module; try the next candidate. If none works the
        // caller sees false and reports it.
        continue;
      }
    }
    return false;
  }

  /// One schema-mount root below a network-instance.
  struct MountedRoot {
    std::string rootName; // vrf-root / vsi-root / vv-root
    libyang::DataNode node;
  };

  inline std::vector<MountedRoot> mountedRoots(
    const libyang::DataNode& instance)
  {
    std::vector<MountedRoot> result;
    for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
      if (auto root =
            yang::child(instance, rootName, "ietf-network-instance")) {
        result.push_back(MountedRoot{rootName, *root});
      }
    }
    return result;
  }

  inline bool instanceEnabled(const libyang::DataNode& instance)
  {
    auto enabled = yang::boolean(instance, "enabled", "ietf-network-instance");
    return !enabled || *enabled;
  }

  /// Schema-mount root semantics (ietf-network-instance): vrf-root is L3,
  /// vsi-root is L2 only, vv-root is both. L3 configuration (routing, IP
  /// addresses, IP ACLs) below a vsi-root is rejected rather than silently
  /// applied as if it were a VRF; likewise a bridge (L2) clone below a
  /// vrf-root is rejected.
  inline Result<> checkRootAllows(
    const std::string& rootName, bool layer3, const std::string& what)
  {
    if (rootName == "vsi-root" && layer3) {
      return fail(std::format(
        "{} is layer-3 configuration below a vsi-root (L2-only) network instance",
        what));
    }
    if (rootName == "vrf-root" && !layer3) {
      return fail(std::format(
        "{} is layer-2 configuration below a vrf-root (L3-only) network instance",
        what));
    }
    return {};
  }

} // namespace stelleri::localyang
