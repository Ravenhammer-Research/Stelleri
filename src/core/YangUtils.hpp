#pragma once

#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/Module.hpp>
#include <libyang-cpp/SchemaNode.hpp>

// libyang-cpp exposes no default-node flag accessor; LYD_DEFAULT is
// read through the C API here, isolated in yang::isDefault().
#include <libyang/libyang.h>

#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <string_view>
#include <vector>

namespace stelleri::yang {

  inline std::optional<libyang::DataNode> child(
    const libyang::DataNode& parent,
    std::string_view name,
    std::optional<std::string_view> module = std::nullopt)
  {
    for (auto node : parent.immediateChildren()) {
      // Opaque nodes (modules/features the parsing context does
      // not implement) have no schema; they never match.
      if (node.isOpaque() || node.schema().name() != name) {
        continue;
      }
      if (module && node.schema().module().name() != *module) {
        continue;
      }
      return node;
    }
    return std::nullopt;
  }

  inline std::vector<libyang::DataNode> children(
    const libyang::DataNode& parent,
    std::string_view name,
    std::optional<std::string_view> module = std::nullopt)
  {
    std::vector<libyang::DataNode> result;
    for (auto node : parent.immediateChildren()) {
      // Opaque nodes (modules/features the parsing context does
      // not implement) have no schema; they never match.
      if (node.isOpaque() || node.schema().name() != name) {
        continue;
      }
      if (module && node.schema().module().name() != *module) {
        continue;
      }
      result.push_back(node);
    }
    return result;
  }

  inline std::optional<std::string> value(const libyang::DataNode& parent,
    std::string_view name,
    std::optional<std::string_view> module = std::nullopt)
  {
    auto node = child(parent, name, module);
    if (!node || !node->isTerm()) {
      return std::nullopt;
    }
    return node->asTerm().valueStr();
  }

  /// All values of the leaf-list (or repeated leaf) children called `name`.
  inline std::vector<std::string> values(const libyang::DataNode& parent,
    std::string_view name,
    std::optional<std::string_view> module = std::nullopt)
  {
    std::vector<std::string> result;
    for (auto node : children(parent, name, module)) {
      if (node.isTerm()) {
        result.push_back(node.asTerm().valueStr());
      }
    }
    return result;
  }

  /// True when the node exists only because validation materialized
  /// its YANG default, not because anyone configured it.
  inline bool isDefault(const libyang::DataNode& node)
  {
    return (libyang::getRawNode(node)->flags & LYD_DEFAULT) != 0;
  }

  inline std::optional<std::string> metaValue(
    const libyang::DataNode& node, std::string_view name)
  {
    for (const auto& meta : node.meta()) {
      if (meta.name() == name) {
        return meta.valueStr();
      }
    }
    return std::nullopt;
  }

  inline std::optional<std::uint32_t> u32(const libyang::DataNode& parent,
    std::string_view name,
    std::optional<std::string_view> module = std::nullopt)
  {
    auto text = value(parent, name, module);
    if (!text) {
      return std::nullopt;
    }
    try {
      return static_cast<std::uint32_t>(std::stoul(*text));
    } catch (...) {
      return std::nullopt;
    }
  }

  inline std::optional<std::uint16_t> u16(const libyang::DataNode& parent,
    std::string_view name,
    std::optional<std::string_view> module = std::nullopt)
  {
    auto number = u32(parent, name, module);
    if (!number || *number > 0xffff) {
      return std::nullopt;
    }
    return static_cast<std::uint16_t>(*number);
  }

  inline std::optional<bool> boolean(const libyang::DataNode& parent,
    std::string_view name,
    std::optional<std::string_view> module = std::nullopt)
  {
    auto text = value(parent, name, module);
    if (!text) {
      return std::nullopt;
    }
    return *text == "true";
  }

  inline std::string identitySuffix(std::string_view value)
  {
    const auto pos = value.rfind(':');
    return std::string(
      pos == std::string_view::npos ? value : value.substr(pos + 1));
  }

  inline std::string canonical(const std::optional<libyang::DataNode>& node)
  {
    if (!node) {
      return {};
    }
    return node
      ->printStr(libyang::DataFormat::JSON,
        libyang::PrintFlags::WithDefaultsAll | libyang::PrintFlags::Siblings)
      .value_or(std::string{});
  }

  inline std::optional<libyang::DataNode> subtree(
    const std::optional<libyang::DataNode>& root, const std::string& path)
  {
    if (!root) {
      return std::nullopt;
    }
    if (path.empty() || path == "/") {
      return root;
    }
    return root->findPath(path);
  }

} // namespace stelleri::yang
