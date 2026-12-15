#pragma once

#include "core/Error.hpp"
#include "core/Types.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <cstdint>
#include <functional>
#include <optional>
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
    /// The module data were loaded.
    Data = 0x0100,
    /// The module data were changed.
    Changed = 0x0200,
};

constexpr ModInfoState operator|(ModInfoState a, ModInfoState b)
{
    return static_cast<ModInfoState>(static_cast<std::uint16_t>(a) | static_cast<std::uint16_t>(b));
}

constexpr ModInfoState& operator|=(ModInfoState& a, ModInfoState b)
{
    return a = a | b;
}

constexpr ModInfoState operator&(ModInfoState a, ModInfoState b)
{
    return static_cast<ModInfoState>(static_cast<std::uint16_t>(a) & static_cast<std::uint16_t>(b));
}

constexpr bool hasState(ModInfoState value, ModInfoState flag)
{
    return (value & flag) != ModInfoState::None;
}

/// One XPath selecting the needed data of a module.
struct ModInfoXPath {
    std::string xpath;
    /// The XPath selects a parent node only, its subtree data is not needed.
    bool parentOnly = false;
};

/// One module of a ModInfo with its per-module data handle.
struct ModInfoModule {
    std::string module;
    std::vector<ModInfoXPath> xpaths;
    ModInfoState state = ModInfoState::None;
    /// Per-module data of the datastore (sysrepo's DS handle equivalent).
    std::optional<libyang::DataNode> data;
};

/// The set of modules touched by one datastore operation, optionally narrowed
/// by XPaths, together with the data tree and diffs the operation produced.
/// Mirrors sysrepo's sr_mod_info_s.
class ModInfo {
public:
    explicit ModInfo(DatastoreType ds, std::optional<DatastoreType> ds2 = std::nullopt);

    DatastoreType datastore() const { return m_ds; }
    std::optional<DatastoreType> secondaryDatastore() const { return m_ds2; }

    /// Add a module, optionally with an XPath selecting its needed data. Only
    /// the XPath is added when the module is already present (sr_modinfo_add).
    void add(const std::string& module,
        std::optional<std::string> xpath = std::nullopt,
        bool parentOnly = false,
        bool noDupCheck = false);

    /// Add all implemented modules that define data
    /// (sr_modinfo_add_all_modules_with_data). `stateData` includes modules
    /// that only have state data.
    Result<> addAllModulesWithData(libyang::Context& ctx, bool stateData);

    /// Add the modules of an edit tree (sr_modinfo_collect_edit).
    Result<> collectEdit(const libyang::DataNode& edit);

    /// Add the modules selected by an XPath (sr_modinfo_collect_xpath).
    /// `hasSessionChanges` may report modules whose whole data are needed
    /// because the session has pending changes for them.
    Result<> collectXpath(libyang::Context& ctx,
        const std::string& xpath,
        DatastoreType ds,
        const std::function<bool(const std::string& module)>& hasSessionChanges = {});

    /// Add dependency modules of the collected ones: imports become Dep,
    /// modules importing them become InvDep (sr_modinfo_collect_deps).
    Result<> collectDeps(libyang::Context& ctx);

    std::vector<ModInfoModule>& modules() { return m_mods; }
    const std::vector<ModInfoModule>& modules() const { return m_mods; }
    ModInfoModule* find(const std::string& module);
    const ModInfoModule* find(const std::string& module) const;
    bool contains(const std::string& module) const { return find(module) != nullptr; }

    /// Data tree of the operation.
    std::optional<libyang::DataNode>& data() { return m_data; }
    const std::optional<libyang::DataNode>& data() const { return m_data; }

    /// Diff with the previous datastore content (sysrepo's ds_diff).
    std::optional<libyang::DataNode>& datastoreDiff() { return m_dsDiff; }
    const std::optional<libyang::DataNode>& datastoreDiff() const { return m_dsDiff; }

    /// Diff delivered to change subscribers (sysrepo's notify_diff).
    std::optional<libyang::DataNode>& notifyDiff() { return m_notifyDiff; }
    const std::optional<libyang::DataNode>& notifyDiff() const { return m_notifyDiff; }

    /// Compute datastoreDiff() and notifyDiff() between `previous` and data().
    Result<> createDiffs(const std::optional<libyang::DataNode>& previous, bool defaults = false);

    /// Add every module present in datastoreDiff() as a changed required
    /// module, so subscribers of those modules can be found.
    Result<> collectDiff();

    /// Whether the diff contains any change at or below `path`.
    bool diffAt(const std::string& path) const;

private:
    DatastoreType m_ds;
    std::optional<DatastoreType> m_ds2;
    std::optional<libyang::DataNode> m_data;
    std::optional<libyang::DataNode> m_dsDiff;
    std::optional<libyang::DataNode> m_notifyDiff;
    std::vector<ModInfoModule> m_mods;
};

} // namespace stelleri
