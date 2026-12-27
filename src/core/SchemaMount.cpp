#include "core/SchemaMount.hpp"

#include "core/YangLibrary.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang/libyang.h>

#include <cstring>
#include <string>

namespace stelleri {

namespace {

thread_local const std::optional<libyang::DataNode>* g_operational = nullptr;
thread_local bool inCallback = false;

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
        const std::string mountPoint = std::string("mount-point[module='ietf-network-instance'][label='")
            + ext->argument + "']";
        rc = lyd_new_path(mountData, rawCtx, mountPoint.c_str(), nullptr, 0, nullptr);
        if (rc == LY_SUCCESS) {
            rc = lyd_new_path(mountData, rawCtx, (mountPoint + "/inline").c_str(), nullptr, 0, nullptr);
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

/// When a shared context already exists, a newly configured mount instance can
/// reuse it: duplicate the yang-library subtree of an existing instance below
/// the new mount point in the operational copy.
void provisionMissingInstance(lyd_node* operational, const lyd_node* parent)
{
    char* parentPath = lyd_path(parent, LYD_PATH_STD, nullptr, 0);
    if (!parentPath) {
        return;
    }

    lyd_node* target = nullptr;
    if (lyd_find_path(operational, parentPath, 0, &target) == LY_ENOTFOUND) {
        // The instance is not in operational data yet; add its mount chain.
        lyd_node* created = nullptr;
        if (lyd_new_path(nullptr, LYD_CTX(operational), parentPath, nullptr, 0, &created) == LY_SUCCESS) {
            (void)lyd_merge_siblings(&operational, created, LYD_MERGE_DESTRUCT);
            (void)lyd_find_path(operational, parentPath, 0, &target);
        }
    }
    free(parentPath);

    if (!target) {
        return;
    }
    lyd_node* existing = nullptr;
    if (lyd_find_path(target, "ietf-yang-library:yang-library", 0, &existing) != LY_ENOTFOUND) {
        return;
    }

    ly_set* set = nullptr;
    if (lyd_find_xpath(operational, "//ietf-yang-library:yang-library", &set) != LY_SUCCESS) {
        return;
    }
    for (uint32_t i = 0; i < set->count; ++i) {
        lyd_node* parentNode = lyd_parent(set->dnodes[i]);
        if (!parentNode) {
            continue;
        }
        const auto* name = LYD_NAME(parentNode);
        if (std::strcmp(name, "vrf-root") != 0
            && std::strcmp(name, "vsi-root") != 0
            && std::strcmp(name, "vv-root") != 0) {
            continue;
        }
        lyd_node* duplicate = nullptr;
        if (lyd_dup_single(set->dnodes[i], target, LYD_DUP_RECURSIVE, &duplicate) == LY_SUCCESS) {
            break;
        }
    }
    ly_set_free(set, nullptr);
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

    if (g_operational && *g_operational) {
        // Serve the consolidated operational datastore (sysrepo's
        // sr_ly_ext_data_clb). The plugin may free the data, so hand it a copy.
        rc = lyd_dup_siblings(getRawNode(**g_operational), nullptr, LYD_DUP_RECURSIVE, &result);
        if (rc == LY_SUCCESS && parent) {
            provisionMissingInstance(result, parent);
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

    std::optional<Error> error;
    OperationalScope scope(operational);
    forEachMountPoint(context, [&](lysc_ext_instance* ext) {
        if (error) {
            return;
        }
        void* extData = nullptr;
        ly_bool extDataFree = 0;
        if (schemaMountExtData(ext, nullptr, nullptr, &extData, &extDataFree) != LY_SUCCESS) {
            error = Error{std::string("schema-mount ext-data callback failed for ")
                + (ext->argument ? ext->argument : "<unknown>")};
            return;
        }
        if (extData) {
            if (lyplg_ext_schema_mount_create_shared_context(ext, static_cast<lyd_node*>(extData)) != LY_SUCCESS) {
                error = Error{std::string("cannot create shared schema-mount context for ")
                    + (ext->argument ? ext->argument : "<unknown>")};
            }
        }
        if (extDataFree) {
            lyd_free_all(static_cast<lyd_node*>(extData));
        }
    });
    if (error) {
        return std::unexpected(*error);
    }
    return {};
}

void destroySharedMountContexts(libyang::Context& context)
{
    forEachMountPoint(context, [](lysc_ext_instance* ext) {
        lyplg_ext_schema_mount_destroy_shared_contexts(ext);
    });
}

} // namespace stelleri
