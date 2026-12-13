#include "core/SchemaMount.hpp"

#include <libyang/libyang.h>

#include <cstring>
#include <string>

namespace netrepo {

namespace {

// These are C API calls with no libyang-cpp equivalent: extension-data
// callbacks, yang-library data generation and module-scoped validation.

/// Remove a module from yang-library data so it is not mounted recursively.
void pruneModule(lyd_node* yangLibrary, const char* moduleName)
{
    ly_set* set = nullptr;
    if (lyd_find_xpath(yangLibrary,
            (std::string("/ietf-yang-library:yang-library/module-set/module[name='") + moduleName + "']").c_str(),
            &set)
        != LY_SUCCESS) {
        return;
    }
    for (uint32_t i = 0; i < set->count; ++i) {
        lyd_unlink_tree(set->dnodes[i]);
        lyd_free_all(set->dnodes[i]);
    }
    ly_set_free(set, nullptr);

    set = nullptr;
    if (lyd_find_xpath(yangLibrary,
            (std::string("/ietf-yang-library:yang-library/module-set/import-only-module[name='") + moduleName + "']")
                .c_str(),
            &set)
        != LY_SUCCESS) {
        return;
    }
    for (uint32_t i = 0; i < set->count; ++i) {
        lyd_unlink_tree(set->dnodes[i]);
        lyd_free_all(set->dnodes[i]);
    }
    ly_set_free(set, nullptr);
}

LY_ERR schemaMountExtData(const lysc_ext_instance* ext, const lyd_node*, void*,
    void** extData, ly_bool* extDataFree)
{
    static thread_local bool inCallback = false;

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
    const ly_ctx* ctx = ext->module->ctx;

    lyd_node* yangLibrary = nullptr;
    LY_ERR rc = ly_ctx_get_yanglib_data(ctx, &yangLibrary, "%u", ly_ctx_get_change_count(ctx));
    if (rc != LY_SUCCESS) {
        inCallback = false;
        return rc;
    }
    pruneModule(yangLibrary, "ietf-network-instance");
    // netrepo imports ietf-network-instance, so it cannot be mounted without it.
    pruneModule(yangLibrary, "netrepo");

    // Inline mount point for this extension label. The data is operational
    // (config false), so it is validated with the schema-mount module only -
    // validating the whole operational tree would demand every mandatory
    // state node of every module.
    lyd_node* mountData = nullptr;
    rc = lyd_new_path(nullptr, ctx, "/ietf-yang-schema-mount:schema-mounts", nullptr, 0, &mountData);
    if (rc == LY_SUCCESS) {
        const std::string mountPoint = std::string("mount-point[module='ietf-network-instance'][label='")
            + ext->argument + "']";
        rc = lyd_new_path(mountData, ctx, mountPoint.c_str(), nullptr, 0, nullptr);
        if (rc == LY_SUCCESS) {
            rc = lyd_new_path(mountData, ctx, (mountPoint + "/inline").c_str(), nullptr, 0, nullptr);
        }
    }
    if (rc == LY_SUCCESS) {
        const lys_module* schemaMount = ly_ctx_get_module_implemented(ctx, "ietf-yang-schema-mount");
        if (!schemaMount) {
            rc = LY_EINT;
        } else {
            rc = lyd_validate_module(&mountData, schemaMount, LYD_VALIDATE_OPERATIONAL, nullptr);
        }
    }
    if (rc == LY_SUCCESS) {
        // Merge into the validated tree: merging the other way around would
        // mark the schema-mounts subtree LYD_NEW again.
        rc = lyd_merge_siblings(&mountData, yangLibrary, LYD_MERGE_DESTRUCT);
        yangLibrary = nullptr;
    }
    lyd_free_all(yangLibrary);

    if (rc != LY_SUCCESS) {
        lyd_free_all(mountData);
        inCallback = false;
        return rc;
    }

    *extData = mountData;
    *extDataFree = 1;
    inCallback = false;
    return LY_SUCCESS;
}

} // namespace

void installSchemaMountCallback(libyang::Context& context)
{
    ly_ctx_set_ext_data_clb(retrieveContext(context), schemaMountExtData, nullptr);
}

} // namespace netrepo
