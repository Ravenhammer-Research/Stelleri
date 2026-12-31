#include "core/SchemaMount.hpp"

#include "core/YangLibrary.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang/libyang.h>

#include <algorithm>
#include <cstring>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

namespace {

thread_local const std::optional<libyang::DataNode>* g_operational = nullptr;
thread_local bool inCallback = false;
/// Mount instances whose yang-library was auto-provisioned in an ext-data
/// copy; the Datastore drains this and persists it into operational data.
thread_local std::vector<std::string> g_provisionedInstances;

// These are C API calls with no libyang-cpp equivalent: extension-data
// callbacks, yang-library data generation and module-scoped validation.

/// Fallback used when no operational data is available: mount an inline
/// schema built from the current context.
LY_ERR buildInlineExtData(const lysc_ext_instance* ext, lyd_node** out)
{
    const ly_ctx* rawCtx = ext->module->ctx;
    auto ctx = libyang::createUnmanagedContext(const_cast<ly_ctx*>(rawCtx), nullptr);
    auto generated = generateYangLibrary(ctx);
    if (!generated) {
        return LY_EINVAL;
    }
    lyd_node* yangLibrary = nullptr;
    LY_ERR rc = lyd_dup_siblings(libyang::getRawNode(*generated), nullptr, LYD_DUP_RECURSIVE, &yangLibrary);
    if (rc != LY_SUCCESS) {
        return rc;
    }

    lyd_node* mountData = nullptr;
    rc = lyd_new_path(nullptr, rawCtx, "/ietf-yang-schema-mount:schema-mounts", nullptr, 0, &mountData);
    if (rc == LY_SUCCESS) {
        const std::string mountPoint = std::format("mount-point[module='{}'][label='{}']",
            ext->module->name, ext->argument);
        rc = lyd_new_path(mountData, rawCtx, mountPoint.c_str(), nullptr, 0, nullptr);
        if (rc == LY_SUCCESS) {
            rc = lyd_new_path(mountData, rawCtx, std::format("{}/inline", mountPoint).c_str(), nullptr, 0, nullptr);
        }
    }
    if (rc == LY_SUCCESS) {
        const lys_module* schemaMount = ly_ctx_get_module_implemented(rawCtx, "ietf-yang-schema-mount");
        if (!schemaMount) {
            rc = LY_EINT;
        } else {
            rc = lyd_validate_module(&mountData, schemaMount, LYD_VALIDATE_OPERATIONAL, nullptr);
        }
    }
    if (rc == LY_SUCCESS) {
        // Merge into the validated tree: the other direction would mark the
        // schema-mounts subtree LYD_NEW again.
        rc = lyd_merge_siblings(&mountData, yangLibrary, LYD_MERGE_DESTRUCT);
        yangLibrary = nullptr;
    }
    lyd_free_all(yangLibrary);

    if (rc != LY_SUCCESS) {
        lyd_free_all(mountData);
        return rc;
    }
    *out = mountData;
    return LY_SUCCESS;
}

/// Sysrepo behavior: no auto-provisioning of missing mount-instance
/// yang-library. Mount data is used only when explicitly present in
/// operational data.
LY_ERR provisionMissingInstance(lyd_node** /*operational*/, const lyd_node* /*parent*/)
{
    return LY_SUCCESS;
}

LY_ERR schemaMountExtData(const lysc_ext_instance* ext, const lyd_node* parent, void*,
    void** extData, ly_bool* extDataFree)
{
    *extData = nullptr;
    *extDataFree = 0;
    if (inCallback) {
        // Recursive call while building the mounted schema: no data.
        return LY_SUCCESS;
    }
    if (std::strcmp(ext->def->module->name, "ietf-yang-schema-mount")
        || std::strcmp(ext->def->name, "mount-point")) {
        return LY_EINVAL;
    }

    inCallback = true;
    LY_ERR rc = LY_SUCCESS;
    lyd_node* result = nullptr;

    bool useOperational = false;
    if (g_operational && *g_operational) {
        lyd_node* sm = nullptr;
        useOperational = lyd_find_path(getRawNode(**g_operational),
            "/ietf-yang-schema-mount:schema-mounts", 0, &sm) == LY_SUCCESS;
    }
    if (useOperational) {
        // Serve the consolidated operational datastore (sysrepo's
        // sr_ly_ext_data_clb). The plugin may free the data, so hand it a copy.
        rc = lyd_dup_siblings(getRawNode(**g_operational), nullptr, LYD_DUP_RECURSIVE, &result);
        if (rc == LY_SUCCESS && parent) {
            rc = provisionMissingInstance(&result, parent);
        }
        if (rc == LY_SUCCESS) {
            const lys_module* schemaMount = ly_ctx_get_module_implemented(ext->module->ctx,
                "ietf-yang-schema-mount");
            if (!schemaMount) {
                rc = LY_EINT;
            } else {
                // Validate only the schema-mount module: full operational
                // validation would demand every mandatory state node.
                rc = lyd_validate_module(&result, schemaMount, LYD_VALIDATE_OPERATIONAL, nullptr);
            }
        }
    } else {
        rc = buildInlineExtData(ext, &result);
    }

    inCallback = false;
    if (rc != LY_SUCCESS) {
        lyd_free_all(result);
        return rc;
    }
    *extData = result;
    *extDataFree = 1;
    return LY_SUCCESS;
}

} // namespace

OperationalScope::OperationalScope(const std::optional<libyang::DataNode>& data)
    : m_previous(g_operational)
{
    g_operational = &data;
}

OperationalScope::~OperationalScope()
{
    g_operational = m_previous;
}

void installSchemaMountCallback(libyang::Context& context)
{
    ly_ctx_set_ext_data_clb(retrieveContext(context), schemaMountExtData, nullptr);
}

namespace {

template <typename Callback>
void forEachMountPoint(libyang::Context& context, Callback callback)
{
    ly_ctx* ctx = retrieveContext(context);
    for (const char* mountPath : {
             "/ietf-network-instance:network-instances/network-instance/vrf-root",
             "/ietf-network-instance:network-instances/network-instance/vsi-root",
             "/ietf-network-instance:network-instances/network-instance/vv-root",
             "/stelleri-jail:jails/jail/stelleri-vnet:vnet-root",
         }) {
        const lysc_node* node = lys_find_path(ctx, nullptr, mountPath, 0);
        if (!node) {
            continue;
        }
        LYA_COUNT_T u;
        LYA_FOR(node->exts, u)
        {
            auto* ext = &node->exts[u];
            if (std::strcmp(ext->def->module->name, "ietf-yang-schema-mount")
                || std::strcmp(ext->def->name, "mount-point")) {
                continue;
            }
            callback(ext);
        }
    }
}

} // namespace

Result<> createSharedMountContexts(libyang::Context& context,
    const std::optional<libyang::DataNode>& operational)
{
    if (!operational) {
        return {};
    }

    OperationalScope scope(operational);
    std::optional<Error> failure;
    forEachMountPoint(context, [&failure, &operational](lysc_ext_instance* ext) {
        const std::string label = ext->argument ? ext->argument : "<unknown>";

        // Only create shared contexts for mount points explicitly configured
        // as shared-schema in operational data (sysrepo-style).
        const std::string mpPath = std::format(
            "/ietf-yang-schema-mount:schema-mounts/mount-point[module='{}'][label='{}']/shared-schema",
            ext->module->name, label);
        if (lyd_find_path(getRawNode(*operational), mpPath.c_str(), 0, nullptr) != LY_SUCCESS) {
            return;
        }

        void* extData = nullptr;
        ly_bool extDataFree = 0;
        LY_ERR rc = schemaMountExtData(ext, nullptr, nullptr, &extData, &extDataFree);
        if (rc == LY_SUCCESS && !extData) {
            rc = LY_EINT;
        }
        if (rc == LY_SUCCESS) {
            rc = lyplg_ext_schema_mount_create_shared_context(ext,
                static_cast<lyd_node*>(extData));
        }
        if (extDataFree) {
            lyd_free_all(static_cast<lyd_node*>(extData));
        }
        if (rc != LY_SUCCESS && !failure) {
            failure = Error(std::format(
                "cannot create shared schema-mount context for '{}' (libyang error {})",
                label, static_cast<int>(rc)));
        }
    });
    if (failure) {
        return std::unexpected(*failure);
    }
    return {};
}

std::vector<std::string> takeProvisionedMountInstances()
{
    std::vector<std::string> result;
    result.swap(g_provisionedInstances);
    return result;
}

void recordProvisionedMountInstances(const std::vector<std::string>& instances)
{
    for (const auto& instance : instances) {
        if (std::find(g_provisionedInstances.begin(), g_provisionedInstances.end(), instance)
            == g_provisionedInstances.end()) {
            g_provisionedInstances.push_back(instance);
        }
    }
}

void destroySharedMountContexts(libyang::Context& context)
{
    forEachMountPoint(context, [](lysc_ext_instance* ext) {
        lyplg_ext_schema_mount_destroy_shared_contexts(ext);
    });
}

} // namespace stelleri
