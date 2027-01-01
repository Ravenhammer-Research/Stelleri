#pragma once

#include "core/Error.hpp"
#include "core/Types.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

  /// Per-module state of a ModInfo, mirroring sysrepo's MOD_INFO_* flags.
  enum class ModInfoState : std::uint16_t {
    None = 0,
    /// The module (or one of its XPaths) was added and needs consolidation.
    New = 0x0001,
    /// Dependency: its data cannot change but are needed for validation.
    Dep = 0x0002,
    /// Inverse dependency: its data cannot change but will be validated.
    InvDep = 0x0004,
    /// Required: its data can change and will be validated.
    Req = 0x0008,
    TypeMask = 0x000f,
    /// The module data were loaded into the per-module data handle.
    Data = 0x0100,
    /// The module data were changed by this operation.
    Changed = 0x0200,
  };

  constexpr ModInfoState operator|(ModInfoState a, ModInfoState b)
  {
    return static_cast<ModInfoState>(
      static_cast<std::uint16_t>(a) | static_cast<std::uint16_t>(b));
  }

  constexpr ModInfoState& operator|=(ModInfoState& a, ModInfoState b)
  {
    return a = a | b;
  }

  constexpr ModInfoState operator&(ModInfoState a, ModInfoState b)
  {
    return static_cast<ModInfoState>(
      static_cast<std::uint16_t>(a) & static_cast<std::uint16_t>(b));
  }

  constexpr ModInfoState operator~(ModInfoState a)
  {
    return static_cast<ModInfoState>(~static_cast<std::uint16_t>(a));
  }

  constexpr bool hasState(ModInfoState value, ModInfoState flag)
  {
    return (value & flag) != ModInfoState::None;
  }

  /// What this operation may do to a module's data. Only Write modules are
  /// delivered to change subscribers; Dep/InvDep modules are Read because the
  /// operation validates against them but must not change them.
  enum class ModInfoPermission {
    None,
    Read,
    Write,
  };

  /// One XPath selecting the needed data of a module.
  struct ModInfoXPath {
    std::string xpath;
  };

  /// One module of a ModInfo with its per-module data handle.
  struct ModInfoModule {
    std::string module;
    std::vector<ModInfoXPath> xpaths;
    ModInfoState state = ModInfoState::None;
    ModInfoPermission permission = ModInfoPermission::None;
    /// Per-module data of the datastore (sysrepo's DS handle equivalent),
    /// populated by consolidate() from ModInfo::data(). For a module that
    /// only augments other modules the handle is the ancestor chain down to
    /// the augmented nodes; for mounted-schema modules it may be a detached
    /// subtree, because the main context cannot build the ancestor chain.
    std::optional<libyang::DataNode> data;
  };

  /// The set of modules touched by one datastore operation, optionally narrowed
  /// by XPaths, together with the data tree and diffs the operation produced.
  /// Mirrors sysrepo's sr_mod_info_s.
  class ModInfo {
  public:
    explicit ModInfo(DatastoreType ds);

    DatastoreType datastore() const { return m_ds; }

    /// Add a module, optionally with an XPath selecting its needed data. Only
    /// the XPath is added when the module is already present (sr_modinfo_add).
    void add(const std::string& module,
      std::optional<std::string> xpath = std::nullopt);

    /// Add the modules selected by an XPath (sr_modinfo_collect_xpath).
    /// `hasSessionChanges` may report modules whose whole data are needed
    /// because the session has pending changes for them. An XPath selecting
    /// mounted-schema nodes is an error: subscriptions cannot be narrowed to
    /// a mounted schema, subscribe to the mount-point module instead.
    Result<> collectXpath(libyang::Context& ctx,
      const std::string& xpath,
      DatastoreType ds,
      const std::function<bool(const std::string& module)>& hasSessionChanges =
        {});

    /// Add dependency modules of the collected ones, transitively: imports
    /// (including submodule imports) become Dep, modules importing a changed
    /// or inverse-dependency module become InvDep (sr_modinfo_collect_deps).
    Result<> collectDeps(libyang::Context& ctx);

    std::vector<ModInfoModule>& modules() { return m_mods; }
    const std::vector<ModInfoModule>& modules() const { return m_mods; }
    ModInfoModule* find(const std::string& module);
    const ModInfoModule* find(const std::string& module) const;
    bool contains(const std::string& module) const
    {
      return find(module) != nullptr;
    }

    /// Data tree of the operation (the new datastore content).
    std::optional<libyang::DataNode>& data() { return m_data; }
    const std::optional<libyang::DataNode>& data() const { return m_data; }

    /// Diff with the previous datastore content including implicit defaults
    /// (sysrepo's ds_diff); used for internal change detection.
    std::optional<libyang::DataNode>& datastoreDiff() { return m_dsDiff; }
    const std::optional<libyang::DataNode>& datastoreDiff() const
    {
      return m_dsDiff;
    }

    /// Diff of explicit changes only, delivered to change subscribers and
    /// used for config-change notifications (sysrepo's notify_diff).
    std::optional<libyang::DataNode>& notifyDiff() { return m_notifyDiff; }
    const std::optional<libyang::DataNode>& notifyDiff() const
    {
      return m_notifyDiff;
    }

    /// Compute datastoreDiff() (with defaults) and notifyDiff() (explicit
    /// changes only) between `previous` and data(), and mark the already
    /// collected modules that actually changed.
    Result<> createDiffs(const std::optional<libyang::DataNode>& previous);

    /// Add every module present in notifyDiff() as a changed required module
    /// with Write permission. Modules that were collected earlier but did not
    /// change (or whose XPaths do not match the diff) are not marked changed.
    Result<> collectDiff();

    /// Full consolidation: collectDiff(), collectDeps(), populate the
    /// per-module data handles from data(), and set permissions (Write for
    /// changed modules, Read for Dep/InvDep/unchanged required modules).
    Result<> consolidate(libyang::Context& ctx);

    /// Whether the diff contains any change at or below `path`. An invalid
    /// path is an error, never a silent "no change".
    Result<bool> diffAt(libyang::Context& ctx, const std::string& path) const;

  private:
    Result<> consolidateChecked(libyang::Context& ctx);
    Result<> populateDataHandles(libyang::Context& ctx);

    DatastoreType m_ds;
    std::optional<libyang::DataNode> m_data;
    std::optional<libyang::DataNode> m_dsDiff;
    std::optional<libyang::DataNode> m_notifyDiff;
    std::vector<ModInfoModule> m_mods;
  };

} // namespace stelleri
