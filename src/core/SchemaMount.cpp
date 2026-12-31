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

const SchemaMountPoint* findMountPoint(const char* module, const char* label)
{
    for (const auto& point : schemaMountPoints()) {
        if (std::strcmp(point.module, module) == 0
            && std::strcmp(point.label, label) == 0) {
            return &point;
        }
    }
    return nullptr;
}

std::string mountPointEntryPath(const SchemaMountPoint& point)
{
    return std::string("/ietf-yang-schema-mount:schema-mounts/mount-point[module='")
        + point.module + "'][label='" + point.label + "']";
}

bool isMountRootName(const char* name)
{
    return std::strcmp(name, "vrf-root") == 0
        || std::strcmp(name, "vsi-root") == 0
        || std::strcmp(name, "vv-root") == 0
        || std::strcmp(name, "vnet-root") == 0;
}

/// Insert a yang-library below `target` in an ext-data copy: copied
/// from another mount instance when one is present (shared-schema
/// instances must carry the identical yang-library), otherwise
/// generated from the parent context. Generation is provisioning,
/// not an inline schema: the schema-mounts entry in operational data
/// already says shared-schema, and the generated tree is recorded
/// so the Datastore persists it into the operational datastore.
LY_ERR insertYangLibrary(lyd_node* operational, lyd_node* target,
    const ly_ctx* rawCtx)
{
    ly_set* set = nullptr;
    LY_ERR rc = lyd_find_xpath(operational, "//ietf-yang-library:yang-library", &set);
    if (rc != LY_SUCCESS) {
        return rc;
    }
    for (uint32_t i = 0; i < set->count; ++i) {
        lyd_node* owner = lyd_parent(set->dnodes[i]);
        if (!owner || owner == target || !isMountRootName(LYD_NAME(owner))) {
            continue;
        }
        lyd_node* duplicate = nullptr;
        rc = lyd_dup_single(set->dnodes[i], target, LYD_DUP_RECURSIVE, &duplicate);
        ly_set_free(set, nullptr);
        return rc;
    }
    ly_set_free(set, nullptr);

    auto ctx = libyang::createUnmanagedContext(const_cast<ly_ctx*>(rawCtx), nullptr);
    auto generated = generateYangLibrary(ctx);
    if (!generated) {
        return LY_EINT;
    }
    lyd_node* duplicate = nullptr;
    return lyd_dup_single(libyang::getRawNode(*generated), target,
        LYD_DUP_RECURSIVE, &duplicate);
}

/// Ensure the ext-data copy can serve mount point `point`: the
/// schema-mounts entry must exist (absent operational schema-mount
/// data is a hard failure, never an invented inline schema), and a
/// shared-schema instance must carry a yang-library. With a parent
/// instance, a missing yang-library is provisioned into the copy
/// and recorded for persistence. Without one (shared-context
/// creation before any instance exists), a skeleton instance with a
/// generated yang-library is added to the copy only; it is not
/// recorded and never reaches the operational datastore.
LY_ERR provisionMissingInstance(lyd_node** operational,
    const SchemaMountPoint& point, const lyd_node* parent,
    const ly_ctx* rawCtx)
{
    const std::string entryPath = mountPointEntryPath(point);
    lyd_node* entry = nullptr;
    LY_ERR rc = lyd_find_path(*operational, entryPath.c_str(), 0, &entry);
    if (rc != LY_SUCCESS) {
        // No schema-mounts entry for this mount point in operational
        // data. sysrepo fails the parse here; so do we.
        return LY_ENOTFOUND;
    }
    lyd_node* shared = nullptr;
    rc = lyd_find_path(entry, "shared-schema", 0, &shared);
    if (rc == LY_ENOTFOUND) {
        // Inline mount point: its yang-library is operational data
        // the operator supplied per instance. Nothing to provision;
        // if it is absent the plugin fails the parse, as it should.
        return LY_SUCCESS;
    }
    if (rc != LY_SUCCESS) {
        return rc;
    }

    std::string instancePath;
    if (parent) {
        char* rawParentPath = lyd_path(parent, LYD_PATH_STD, nullptr, 0);
        if (!rawParentPath) {
            return LY_EINT;
        }
        instancePath = rawParentPath;
        free(rawParentPath);
    } else {
        instancePath = point.skeletonInstancePath;
    }

    lyd_node* target = nullptr;
    rc = lyd_find_path(*operational, instancePath.c_str(), 0, &target);
    if (rc == LY_ENOTFOUND) {
        // The instance is not in operational data yet; add its mount chain.
        lyd_node* created = nullptr;
        rc = lyd_new_path(nullptr, LYD_CTX(*operational), instancePath.c_str(),
            nullptr, 0, &created);
        if (rc != LY_SUCCESS) {
            return rc;
        }
        rc = lyd_merge_siblings(operational, created, LYD_MERGE_DESTRUCT);
        if (rc != LY_SUCCESS) {
            return rc;
        }
        rc = lyd_find_path(*operational, instancePath.c_str(), 0, &target);
    }
    if (rc != LY_SUCCESS) {
        return rc;
    }
    if (!target) {
        return LY_EINT;
    }
    lyd_node* existing = nullptr;
    rc = lyd_find_path(target, "ietf-yang-library:yang-library", 0, &existing);
    if (rc == LY_SUCCESS) {
        return LY_SUCCESS; // already provisioned in operational data
    }
    if (rc != LY_ENOTFOUND) {
        return rc;
    }
    rc = insertYangLibrary(*operational, target, rawCtx);
    if (rc == LY_SUCCESS && parent
        && std::find(g_provisionedInstances.begin(), g_provisionedInstances.end(),
               instancePath)
            == g_provisionedInstances.end()) {
        g_provisionedInstances.push_back(instancePath);
    }
    return rc;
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
    const SchemaMountPoint* point = findMountPoint(ext->module->name, ext->argument);
    if (!point) {
        return LY_EINVAL;
    }
    if (!g_operational || !*g_operational) {
        // No operational data in scope: absent schema-mount
        // operational data is a hard parse failure. There is no
        // inline fallback; provisioning happens in the Datastore
        // before mounted data is parsed.
        return LY_ENOTFOUND;
    }

    inCallback = true;
    // Serve the consolidated operational datastore (sysrepo's
    // sr_ly_ext_data_clb). The plugin may free the data, so hand it a copy.
    lyd_node* result = nullptr;
    LY_ERR rc = lyd_dup_siblings(getRawNode(**g_operational), nullptr,
        LYD_DUP_RECURSIVE, &result);
    if (rc == LY_SUCCESS) {
        rc = provisionMissingInstance(&result, *point, parent, ext->module->ctx);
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
    inCallback = false;
    if (rc != LY_SUCCESS) {
        lyd_free_all(result);
        return rc;
    }
    *extData = result;
    *extDataFree = 1;
    return LY_SUCCESS;
}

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

/// Whether operational data already has a mount instance carrying a
/// yang-library for `label`, so its shared context can be created
/// from real data instead of the bootstrap skeleton.
bool hasInstanceYangLibrary(const libyang::DataNode& operational, const char* label)
{
    try {
        for (auto node : operational.findXPath("//ietf-yang-library:yang-library")) {
            auto owner = node.parent();
            if (owner && owner->schema().name() == label) {
                return true;
            }
        }
    } catch (const std::exception&) {
        return false;
    }
    return false;
}

} // namespace

const std::vector<SchemaMountPoint>& schemaMountPoints()
{
    // Parent-references bring the network-instance list into the
    // mounted schema's accessible tree, so leafrefs below a mount
    // point (bind-ni-name in the mounted ietf-interfaces /
    // ietf-network-instance) resolve against the parent instances
    // (RFC 8528 section 3.2, RFC 8529 section 5). The vnet root
    // also references the jail list that owns it.
    static const std::vector<SchemaMountPoint> points = {
        {"ietf-network-instance", "vrf-root",
            "/ietf-network-instance:network-instances"
            "/network-instance[name='stelleri-schema-mount-bootstrap']/vrf-root",
            {"/ni:network-instances/ni:network-instance"}},
        {"ietf-network-instance", "vsi-root",
            "/ietf-network-instance:network-instances"
            "/network-instance[name='stelleri-schema-mount-bootstrap']/vsi-root",
            {"/ni:network-instances/ni:network-instance"}},
        {"ietf-network-instance", "vv-root",
            "/ietf-network-instance:network-instances"
            "/network-instance[name='stelleri-schema-mount-bootstrap']/vv-root",
            {"/ni:network-instances/ni:network-instance"}},
        {"stelleri-vnet", "vnet-root",
            "/stelleri-jail:jails/jail[name='stelleri-schema-mount-bootstrap']"
            "/stelleri-vnet:vnet-root",
            {"/ni:network-instances/ni:network-instance",
                "/st-jail:jails/st-jail:jail"}},
    };
    return points;
}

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

Result<bool> provisionSchemaMountOperational(libyang::Context& context,
    std::optional<libyang::DataNode>& operational)
{
    // Inserting a yang-library below a mount instance may consult
    // the ext-data callback; serve it the tree being provisioned.
    OperationalScope scope(operational);
    try {
        bool changed = false;
        auto ensurePath = [&](const std::string& path,
                              const std::optional<std::string>& value) {
            if (operational && operational->findPath(path)
                && path.find("parent-reference") == std::string::npos) {
                return;
            }
            if (!operational) {
                operational = value ? context.newPath(path, *value)
                                    : context.newPath(path);
            } else if (value && path.find("parent-reference") != std::string::npos) {
                // Leaf-list entry: lyd_new_path adds an entry;
                // CreationOptions::Update would replace the first.
                if (lyd_new_path(getRawNode(*operational), retrieveContext(context),
                        path.c_str(), value->c_str(), 0, nullptr)
                    != LY_SUCCESS) {
                    throw std::runtime_error("cannot add parent-reference " + *value);
                }
            } else if (value) {
                operational->newPath(path, *value, libyang::CreationOptions::Update);
            } else {
                operational->newPath(path, libyang::CreationOptions::Update);
            }
            operational = operational->firstSibling();
            changed = true;
        };

        // Namespace prefix mappings for the parent-reference XPaths.
        ensurePath("/ietf-yang-schema-mount:schema-mounts"
                   "/namespace[prefix='ni']/uri",
            "urn:ietf:params:xml:ns:yang:ietf-network-instance");
        ensurePath("/ietf-yang-schema-mount:schema-mounts"
                   "/namespace[prefix='st-jail']/uri",
            "urn:stelleri:params:xml:ns:yang:stelleri-jail");

        for (const auto& point : schemaMountPoints()) {
            const std::string entry = mountPointEntryPath(point);
            if (operational && operational->findPath(entry)) {
                continue; // existing entry (shared or inline) stands
            }
            ensurePath(entry + "/shared-schema", std::nullopt);
            for (const char* reference : point.parentReferences) {
                // Leaf-list: existence is per value, not per path.
                const std::string leafList = entry + "/shared-schema/parent-reference";
                if (operational
                    && operational->findPath(leafList + "[.='" + reference + "']")) {
                    continue;
                }
                ensurePath(leafList, reference);
            }
        }

        // A yang-library below every mount instance already in the
        // tree. One generated tree, duplicated: identical content-id
        // at every instance of every mount point.
        std::optional<libyang::DataNode> yangLibrary;
        for (const char* rootPath : {
                 "//ietf-network-instance:network-instances/network-instance/vrf-root",
                 "//ietf-network-instance:network-instances/network-instance/vsi-root",
                 "//ietf-network-instance:network-instances/network-instance/vv-root",
                 "//stelleri-jail:jails/jail/stelleri-vnet:vnet-root",
             }) {
            std::vector<libyang::DataNode> roots;
            for (auto root : operational->findXPath(rootPath)) {
                roots.push_back(root);
            }
            for (auto& root : roots) {
                bool present = false;
                for (auto child : root.immediateChildren()) {
                    if (child.schema().name() == "yang-library"
                        && child.schema().module().name() == "ietf-yang-library") {
                        present = true;
                    }
                }
                if (present) {
                    continue;
                }
                if (!yangLibrary) {
                    yangLibrary = generateYangLibrary(context);
                    if (!yangLibrary) {
                        return fail("cannot generate yang-library for schema-mount provisioning");
                    }
                }
                root.insertChild(yangLibrary->duplicate(
                    libyang::DuplicationOptions::Recursive));
                changed = true;
            }
        }
        return changed;
    } catch (const std::exception& e) {
        return fail(std::string("cannot provision schema-mount operational data: ")
            + e.what());
    }
}

Result<> createSharedMountContexts(libyang::Context& context,
    const std::optional<libyang::DataNode>& operational)
{
    if (!operational
        || !operational->findPath("/ietf-yang-schema-mount:schema-mounts")) {
        return fail("schema-mount operational data is not provisioned; "
                    "refusing to parse mounted data without it");
    }

    OperationalScope scope(operational);
    std::optional<Error> failure;
    forEachMountPoint(context, [&failure, &operational](lysc_ext_instance* ext) {
        const std::string label = ext->argument ? ext->argument : "<unknown>";
        const SchemaMountPoint* point = findMountPoint(ext->module->name, label.c_str());
        if (!point || failure) {
            return;
        }
        // Only create shared contexts for mount points explicitly configured
        // as shared-schema in operational data (sysrepo-style); an
        // operator-configured inline entry stands and gets none.
        const std::string mpPath = std::format(
            "/ietf-yang-schema-mount:schema-mounts/mount-point[module='{}'][label='{}']/shared-schema",
            ext->module->name, label);
        if (lyd_find_path(getRawNode(*operational), mpPath.c_str(), 0, nullptr) != LY_SUCCESS) {
            return;
        }
        // Pre-create the contexts production parses through (vrf-root,
        // vnet-root) and any mount point that already has a real
        // instance yang-library. vsi-root/vv-root are registered but
        // not implemented by plugins; their shared context is created
        // by libyang on first use from the provisioned operational
        // data, or here once an instance exists.
        const bool implemented = std::strcmp(point->label, "vrf-root") == 0
            || std::strcmp(point->label, "vnet-root") == 0;
        if (!implemented && !hasInstanceYangLibrary(*operational, point->label)) {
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
