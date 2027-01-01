#include "core/ModInfo.hpp"

#include "core/SchemaMount.hpp"

#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/Module.hpp>
#include <libyang-cpp/SchemaNode.hpp>

#include <libyang/libyang.h>

#include <algorithm>
#include <cstring>
#include <deque>
#include <format>
#include <set>
#include <stdexcept>

namespace stelleri {

namespace {

// libyang-cpp does not bind the data diff API or parsed-module imports, so
// those calls use the C API here (see AGENTS.md).

std::optional<libyang::DataNode> diffSiblings(const std::optional<libyang::DataNode>& first,
    const std::optional<libyang::DataNode>& second,
    bool defaults)
{
    lyd_node* diff = nullptr;
    const uint16_t options = defaults ? LYD_DIFF_DEFAULTS : 0;
    const LY_ERR rc = lyd_diff_siblings(first ? getRawNode(*first) : nullptr,
        second ? getRawNode(*second) : nullptr, options, &diff);
    if (rc != LY_SUCCESS) {
        throw std::runtime_error("libyang data diff failed");
    }
    if (!diff) {
        return std::nullopt;
    }
    return libyang::wrapRawNode(diff);
}

/// Whether the diff contains a change of `mod` (its own nodes or nodes it
/// augments into other modules), honouring the module's XPaths when set.
bool diffHasModule(const libyang::DataNode& diff, const ModInfoModule& mod)
{
    if (!mod.xpaths.empty()) {
        for (const auto& xpath : mod.xpaths) {
            if (diff.findPath(xpath.xpath)) {
                return true;
            }
        }
        return false;
    }
    for (auto root : diff.siblings()) {
        if (root.schema().module().name() == mod.module) {
            return true;
        }
        for (auto node : root.childrenDfs()) {
            if (node.schema().module().name() == mod.module) {
                return true;
            }
        }
    }
    return false;
}

std::vector<const lys_module*> importedModules(const lys_module* module)
{
    std::vector<const lys_module*> result;
    std::set<std::string> seen;
    auto consider = [&result, &seen](const lys_module* imported) {
        if (imported && seen.insert(imported->name).second) {
            result.push_back(imported);
        }
    };
    LYA_COUNT_T u;
    LYA_FOR (module->parsed->imports, u) {
        consider(module->parsed->imports[u].module);
    }
    LYA_FOR (module->parsed->includes, u) {
        LYA_COUNT_T v;
        const lysp_submodule* submodule = module->parsed->includes[u].submodule;
        LYA_FOR (submodule->imports, v) {
            consider(submodule->imports[v].module);
        }
    }
    return result;
}

bool moduleImports(const lys_module* module, const lys_module* imported)
{
    for (const auto* candidate : importedModules(module)) {
        if (candidate == imported) {
            return true;
        }
    }
    return false;
}

/// Detached tree containing only `node`, its keys and its ancestors, so a
/// per-module handle for an augmenting module keeps the path to its nodes.
/// Built by duplicating the node's root and pruning everything off the
/// ancestor chain: recreating the chain with newPath would create mounted
/// nodes in whichever mounted context the ext-data callback resolves now,
/// and grafting the original children into it then mixes contexts
/// (lyd_insert_child LY_EINVAL). The duplicate stays in the original
/// contexts throughout.
std::optional<libyang::DataNode> selectWithAncestors(libyang::Context&,
    const libyang::DataNode& node)
{
    std::vector<libyang::DataNode> chain;
    for (std::optional<libyang::DataNode> current = node; current;
         current = current->parent()) {
        chain.push_back(*current);
    }
    std::reverse(chain.begin(), chain.end());

    libyang::DataNode duplicate = chain.front().duplicate(
        libyang::DuplicationOptions::Recursive);
    libyang::DataNode level = duplicate;
    for (std::size_t i = 1; i < chain.size(); ++i) {
        // Index of the next ancestor among its siblings in the original.
        std::size_t index = 0;
        bool found = false;
        for (auto sibling : chain[i - 1].immediateChildren()) {
            if (sibling.path() == chain[i].path()) {
                found = true;
                break;
            }
            ++index;
        }
        if (!found) {
            return std::nullopt;
        }
        std::vector<libyang::DataNode> children;
        for (auto child : level.immediateChildren()) {
            children.push_back(child);
        }
        if (index >= children.size()) {
            return std::nullopt;
        }
        for (std::size_t j = 0; j < children.size(); ++j) {
            if (j == index) {
                continue;
            }
            // Keep list keys: the entry is meaningless without them.
            if (children[j].schema().nodeType() == libyang::NodeType::Leaf && children[j].schema().asLeaf().isKey()) {
                continue;
            }
            children[j].unlink();
        }
        level = children[index];
    }
    return duplicate.firstSibling();
}

} // namespace

ModInfo::ModInfo(DatastoreType ds)
    : m_ds(ds)
{
}

void ModInfo::add(const std::string& module, std::optional<std::string> xpath)
{
    ModInfoModule* mod = find(module);
    if (!mod) {
        m_mods.push_back(ModInfoModule{.module = module});
        mod = &m_mods.back();
        mod->state = ModInfoState::New;
    } else if (mod->xpaths.empty() && xpath) {
        // The module is present for its whole data tree, nothing to narrow.
        return;
    }

    if (!xpath) {
        return;
    }
    for (const auto& existing : mod->xpaths) {
        if (existing.xpath == *xpath) {
            return;
        }
    }
    mod->xpaths.push_back(ModInfoXPath{.xpath = std::move(*xpath)});
    mod->state |= ModInfoState::New;
}

Result<> ModInfo::collectXpath(libyang::Context& ctx,
    const std::string& xpath,
    DatastoreType ds,
    const std::function<bool(const std::string& module)>& hasSessionChanges)
{
    ly_ctx* rawCtx = retrieveContext(ctx);
    ly_set* set = nullptr;
    const LY_ERR rc = lys_find_xpath(rawCtx, nullptr, xpath.c_str(), LYS_FIND_NO_MATCH_ERROR, &set);
    if (rc != LY_SUCCESS) {
        ly_set_free(set, nullptr);
        return fail(std::format("invalid XPath '{}'", xpath));
    }

    for (uint32_t i = 0; i < set->count; ++i) {
        const lysc_node* snode = set->snodes[i];
        if (snode->module->ctx != rawCtx) {
            // Mounted schema node: never silently skip it, the caller asked
            // for data this ModInfo cannot select by XPath.
            ly_set_free(set, nullptr);
            return fail(std::format(
                "XPath '{}' selects mounted-schema data of module '{}', which cannot be subscribed by XPath",
                xpath, snode->module->name));
        }
        if ((snode->nodetype & (LYS_RPC | LYS_NOTIF))
            || ((snode->flags & LYS_CONFIG_R) && ds != DatastoreType::Operational)) {
            continue;
        }
        const std::string module = snode->module->name;
        if (!snode->module->implemented || module == "ietf-netconf" || module == "yang") {
            continue;
        }

        bool storeXpath = true;
        if (hasSessionChanges && hasSessionChanges(module)) {
            // Retrieve all the module data so that the changes can be applied.
            storeXpath = false;
        }
        add(module, storeXpath ? std::optional(xpath) : std::nullopt);
        if (auto* mod = find(module)) {
            mod->state |= ModInfoState::Req;
            if (mod->permission == ModInfoPermission::None) {
                mod->permission = ModInfoPermission::Read;
            }
        }
    }
    ly_set_free(set, nullptr);
    return {};
}

Result<> ModInfo::collectDeps(libyang::Context& ctx)
{
    const ly_ctx* rawCtx = retrieveContext(ctx);
    std::deque<std::string> queue;
    for (const auto& mod : m_mods) {
        if ((hasState(mod.state, ModInfoState::Req) && hasState(mod.state, ModInfoState::Changed))
            || hasState(mod.state, ModInfoState::InvDep)
            || hasState(mod.state, ModInfoState::Dep)) {
            queue.push_back(mod.module);
        }
    }

    std::set<std::string> importsDone;
    std::set<std::string> importersDone;
    while (!queue.empty()) {
        const std::string name = queue.front();
        queue.pop_front();
        const ModInfoModule* current = find(name);
        if (!current) {
            continue;
        }
        const bool expandImporters = (hasState(current->state, ModInfoState::Req)
                                         && hasState(current->state, ModInfoState::Changed))
            || hasState(current->state, ModInfoState::InvDep);
        const lys_module* module = ly_ctx_get_module_implemented(rawCtx, name.c_str());
        if (!module || !module->parsed) {
            // Mounted-schema or import-only module: no dependency graph in
            // the main context to expand.
            continue;
        }

        if (importsDone.insert(name).second) {
            for (const auto* imported : importedModules(module)) {
                if (!imported->implemented) {
                    continue;
                }
                add(imported->name);
                auto* dep = find(imported->name);
                if (!hasState(dep->state, ModInfoState::Req)
                    && !hasState(dep->state, ModInfoState::InvDep)) {
                    dep->state |= ModInfoState::Dep;
                }
                if (dep->permission == ModInfoPermission::None) {
                    dep->permission = ModInfoPermission::Read;
                }
                queue.push_back(imported->name);
            }
        }

        if (expandImporters && importersDone.insert(name).second) {
            const lys_module* candidate = nullptr;
            uint32_t index = 0;
            while ((candidate = ly_ctx_get_module_iter(rawCtx, &index))) {
                if (candidate == module || !candidate->implemented || !candidate->parsed
                    || !moduleImports(candidate, module)) {
                    continue;
                }
                add(candidate->name);
                auto* invDep = find(candidate->name);
                if (!hasState(invDep->state, ModInfoState::Req)) {
                    invDep->state = (invDep->state & ~ModInfoState::Dep) | ModInfoState::InvDep;
                }
                if (invDep->permission == ModInfoPermission::None) {
                    invDep->permission = ModInfoPermission::Read;
                }
                queue.push_back(candidate->name);
            }
        }
    }
    return {};
}

ModInfoModule* ModInfo::find(const std::string& module)
{
    for (auto& mod : m_mods) {
        if (mod.module == module) {
            return &mod;
        }
    }
    return nullptr;
}

const ModInfoModule* ModInfo::find(const std::string& module) const
{
    for (const auto& mod : m_mods) {
        if (mod.module == module) {
            return &mod;
        }
    }
    return nullptr;
}

Result<> ModInfo::createDiffs(const std::optional<libyang::DataNode>& previous)
{
    try {
        m_dsDiff = diffSiblings(previous, m_data, true);
        m_notifyDiff = diffSiblings(previous, m_data, false);
    } catch (const std::exception& e) {
        return fail(std::string("cannot create data diff: ") + e.what());
    }

    for (auto& mod : m_mods) {
        if (m_notifyDiff && diffHasModule(*m_notifyDiff, mod)) {
            mod.state |= ModInfoState::Changed;
            mod.permission = ModInfoPermission::Write;
        } else {
            mod.state = mod.state & ~ModInfoState::Changed;
            if (mod.permission == ModInfoPermission::Write) {
                mod.permission = ModInfoPermission::Read;
            }
        }
    }
    return {};
}

Result<> ModInfo::collectDiff()
{
    if (!m_notifyDiff) {
        return {};
    }
    std::set<std::string> changed;
    for (auto root : m_notifyDiff->siblings()) {
        changed.insert(root.schema().module().name());
        for (auto node : root.childrenDfs()) {
            changed.insert(node.schema().module().name());
        }
    }
    for (const auto& module : changed) {
        add(module);
    }
    for (auto& mod : m_mods) {
        if (changed.contains(mod.module) && diffHasModule(*m_notifyDiff, mod)) {
            mod.state |= ModInfoState::Req | ModInfoState::Changed;
            mod.permission = ModInfoPermission::Write;
        }
    }
    return {};
}

Result<> ModInfo::populateDataHandles(libyang::Context& ctx)
{
    for (auto& mod : m_mods) {
        mod.data.reset();
        mod.state = mod.state & ~ModInfoState::Data;
        if (!m_data) {
            continue;
        }
        std::optional<libyang::DataNode> handle;
        std::set<std::string> seenPaths;
        for (auto root : m_data->siblings()) {
            std::vector<libyang::DataNode> nodes{root};
            for (auto node : root.childrenDfs()) {
                nodes.push_back(node);
            }
            for (auto node : nodes) {
                if (!seenPaths.insert(node.path()).second) {
                    continue;
                }
                if (node.schema().module().name() != mod.module) {
                    continue;
                }
                auto parent = node.parent();
                if (parent && parent->schema().module().name() == mod.module) {
                    continue; // covered by the entry point above it
                }
                std::optional<libyang::DataNode> piece;
                try {
                    piece = selectWithAncestors(ctx, node);
                } catch (const std::exception&) {
                    // Mounted-schema node: the main context cannot build the
                    // ancestor chain, keep the detached subtree instead.
                    piece = node.duplicate(libyang::DuplicationOptions::Recursive);
                }
                if (!piece) {
                    continue;
                }
                if (!handle) {
                    handle = std::move(piece);
                } else {
                    try {
                        handle->mergeWithSiblings(std::move(*piece));
                    } catch (const std::exception& e) {
                        throw std::runtime_error(std::format(
                            "merge module {} node {} handle {} piece {}: {}",
                            mod.module, node.path(), handle->path(),
                            piece->path(), e.what()));
                    }
                }
            }
        }
        if (handle) {
            mod.data = std::move(handle);
            mod.state |= ModInfoState::Data;
        }
    }
    return {};
}

Result<> ModInfo::consolidate(libyang::Context& ctx)
{
    try {
        return consolidateChecked(ctx);
    } catch (const std::exception& e) {
        return fail(std::string("cannot consolidate module info: ") + e.what());
    }
}

Result<> ModInfo::consolidateChecked(libyang::Context& ctx)
{
    if (auto res = collectDiff(); !res) {
        return res;
    }
    if (auto res = collectDeps(ctx); !res) {
        return res;
    }
    if (auto res = populateDataHandles(ctx); !res) {
        return res;
    }
    for (auto& mod : m_mods) {
        mod.state = mod.state & ~ModInfoState::New;
        if (hasState(mod.state, ModInfoState::Changed)) {
            mod.permission = ModInfoPermission::Write;
        } else if (hasState(mod.state, ModInfoState::Dep)
            || hasState(mod.state, ModInfoState::InvDep)
            || hasState(mod.state, ModInfoState::Req)) {
            mod.permission = ModInfoPermission::Read;
        } else {
            mod.permission = ModInfoPermission::None;
        }
    }
    return {};
}

Result<bool> ModInfo::diffAt(libyang::Context& ctx, const std::string& path) const
{
    if (!lys_find_path(retrieveContext(ctx), nullptr, path.c_str(), 0)) {
        return fail(std::format("invalid diff path '{}'", path));
    }
    const auto& diff = m_dsDiff ? m_dsDiff : m_notifyDiff;
    if (!diff) {
        return false;
    }
    try {
        return diff->findPath(path).has_value();
    } catch (const std::exception& e) {
        return fail(std::format("cannot evaluate diff path '{}': {}", path, e.what()));
    }
}

} // namespace stelleri
