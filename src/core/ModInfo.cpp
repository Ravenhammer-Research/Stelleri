#include "core/ModInfo.hpp"

#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/Enum.hpp>
#include <libyang-cpp/Module.hpp>
#include <libyang-cpp/SchemaNode.hpp>

#include <libyang/libyang.h>

#include <algorithm>
#include <cstring>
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

bool moduleHasData(const lys_module* module, bool stateData)
{
    const lysc_node* root = nullptr;
    LY_LIST_FOR (module->compiled->data, root) {
        if (!(root->nodetype & (LYS_CONTAINER | LYS_LIST | LYS_LEAF | LYS_LEAFLIST | LYS_ANYDATA | LYS_CHOICE))) {
            continue;
        }
        if ((root->flags & LYS_CONFIG_W) || (stateData && (root->flags & LYS_CONFIG_R))) {
            return true;
        }
    }
    return false;
}

/// Whether the diff contains a change of `mod` (its own nodes or nodes it
/// augments into other modules).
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

bool moduleImports(const lys_module* module, const lys_module* imported)
{
    LYA_COUNT_T u;
    LYA_FOR (module->parsed->imports, u) {
        if (module->parsed->imports[u].module == imported) {
            return true;
        }
    }
    LYA_FOR (module->parsed->includes, u) {
        LYA_COUNT_T v;
        const lysp_submodule* submodule = module->parsed->includes[u].submodule;
        LYA_FOR (submodule->imports, v) {
            if (submodule->imports[v].module == imported) {
                return true;
            }
        }
    }
    return false;
}

} // namespace

ModInfo::ModInfo(DatastoreType ds, std::optional<DatastoreType> ds2)
    : m_ds(ds)
    , m_ds2(ds2)
{
}

void ModInfo::add(const std::string& module,
    std::optional<std::string> xpath,
    bool parentOnly,
    bool noDupCheck)
{
    ModInfoModule* mod = noDupCheck ? nullptr : find(module);
    if (!mod) {
        m_mods.push_back(ModInfoModule{.module = module, .xpaths = {}, .state = ModInfoState::None, .data = std::nullopt});
        mod = &m_mods.back();
        mod->state = ModInfoState::New;
    } else if (!hasState(mod->state, ModInfoState::Req)) {
        // Different type, re-add it.
        mod->state |= ModInfoState::New;
    } else if (mod->xpaths.empty()) {
        // The module is present with no XPaths (whole data tree), nothing to add.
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
    mod->xpaths.push_back(ModInfoXPath{.xpath = std::move(*xpath), .parentOnly = parentOnly});
    mod->state |= ModInfoState::New;
}

Result<> ModInfo::addAllModulesWithData(libyang::Context& ctx, bool stateData)
{
    const ly_ctx* rawCtx = retrieveContext(ctx);
    const lys_module* module = nullptr;
    uint32_t index = 0;
    while ((module = ly_ctx_get_module_iter(rawCtx, &index))) {
        if (!module->implemented || !moduleHasData(module, stateData)) {
            continue;
        }
        add(module->name, std::nullopt, false, true);
    }
    return {};
}

Result<> ModInfo::collectEdit(const libyang::DataNode& edit)
{
    for (auto root : edit.siblings()) {
        const auto module = root.schema().module().name();
        add(module);
        if (auto* mod = find(module)) {
            mod->state |= ModInfoState::Req;
        }
    }
    return {};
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
        return fail("invalid XPath '" + xpath + "'");
    }

    const lysc_node* snode = nullptr;
    for (uint32_t i = 0; i < set->count; ++i) {
        snode = set->snodes[i];
        if (snode->module->ctx != rawCtx) {
            // Mounted schema node.
            continue;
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
        }
    }
    ly_set_free(set, nullptr);
    return {};
}

Result<> ModInfo::collectDeps(libyang::Context& ctx)
{
    const ly_ctx* rawCtx = retrieveContext(ctx);
    const auto modCount = m_mods.size();
    for (std::size_t i = 0; i < modCount; ++i) {
        const auto& mod = m_mods[i];
        // Validate only changed required modules or inverse dependency modules.
        const bool changed = hasState(mod.state, ModInfoState::Changed);
        if (!((hasState(mod.state, ModInfoState::Req) && changed)
                || hasState(mod.state, ModInfoState::InvDep))) {
            continue;
        }
        const lys_module* module = ly_ctx_get_module_implemented(rawCtx, mod.module.c_str());
        if (!module) {
            continue;
        }

        // Direct imports are needed for validation but cannot change.
        LYA_COUNT_T u;
        LYA_FOR (module->parsed->imports, u) {
            const lys_module* imported = module->parsed->imports[u].module;
            if (imported && imported->implemented) {
                add(imported->name);
            }
        }

        // Modules importing this one are validated as well.
        const lys_module* candidate = nullptr;
        uint32_t index = 0;
        while ((candidate = ly_ctx_get_module_iter(rawCtx, &index))) {
            if (candidate == module || !candidate->implemented || !moduleImports(candidate, module)) {
                continue;
            }
            add(candidate->name);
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

Result<> ModInfo::createDiffs(const std::optional<libyang::DataNode>& previous, bool defaults)
{
    try {
        m_dsDiff = diffSiblings(previous, m_data, defaults);
        m_notifyDiff = diffSiblings(previous, m_data, defaults);
    } catch (const std::exception& e) {
        return fail(std::string("cannot create data diff: ") + e.what());
    }

    if (m_dsDiff) {
        for (auto& mod : m_mods) {
            if (diffHasModule(*m_dsDiff, mod)) {
                mod.state |= ModInfoState::Changed;
            }
        }
    }
    return {};
}

Result<> ModInfo::collectDiff()
{
    if (!m_dsDiff) {
        return {};
    }
    for (auto root : m_dsDiff->siblings()) {
        add(root.schema().module().name());
        for (auto node : root.childrenDfs()) {
            add(node.schema().module().name());
        }
    }
    for (auto& mod : m_mods) {
        mod.state |= ModInfoState::Req | ModInfoState::Changed;
    }
    return {};
}

bool ModInfo::diffAt(const std::string& path) const
{
    if (!m_dsDiff) {
        return false;
    }
    try {
        return m_dsDiff->findPath(path).has_value();
    } catch (const std::exception&) {
        return true;
    }
}

} // namespace stelleri
