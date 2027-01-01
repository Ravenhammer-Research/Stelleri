#include "core/SchemaMount.hpp"

#include "core/YangLibrary.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang/libyang.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

namespace {

thread_local const std::optional<libyang::DataNode>* g_operational = nullptr;
std::atomic<const std::optional<libyang::DataNode>*> g_globalOperational{nullptr};
thread_local bool inCallback = false;
thread_local const char* g_extDataStage = "";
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
    // Generate from the parent context rather than duplicating
    // another instance's mounted yang-library: that node lives in
    // a mounted context, and duplicating it below a freshly
    // created mount root returns LY_ERECOMPILE. Generation is
    // deterministic (identical module set, identical content-id),
    // so shared-schema instances still carry the identical
    // yang-library. The operational tree argument is kept for
    // signature symmetry with provisionMissingInstance.
    [[maybe_unused]] const auto& unused = operational;
    auto ctx = libyang::createUnmanagedContext(const_cast<ly_ctx*>(rawCtx), nullptr);
    auto generated = generateYangLibrary(ctx);
    if (!generated) {
        return LY_EINT;
    }
    lyd_node* duplicate = nullptr;
    return lyd_dup_single(libyang::getRawNode(*generated), target,
        LYD_DUP_RECURSIVE, &duplicate);
}


/// Find the mount root node for `instancePath` by walking siblings
/// and children by schema name and list-key value. lyd_find_path
/// on a tree containing mounted data can return LY_ERECOMPILE
/// after the parent context recompiled, even for a node that was
/// just merged in; walking does not recompile paths.
lyd_node* findMountRootByWalk(lyd_node* root, const SchemaMountPoint& point,
    const std::string& instancePath)
{
    // Instance name from the [name='...'] predicate, if any.
    std::string instanceName;
    const auto pred = instancePath.find("[name='");
    if (pred != std::string::npos) {
        const auto end = instancePath.find("']", pred);
        if (end != std::string::npos) {
            instanceName = instancePath.substr(pred + 7, end - pred - 7);
        }
    }
    for (lyd_node* node = root; node; node = node->next) {
        // Depth-first walk looking for the mount root whose
        // ancestor list entry carries the instance name.
        std::vector<lyd_node*> stack{node};
        while (!stack.empty()) {
            lyd_node* current = stack.back();
            stack.pop_back();
            if (std::strcmp(LYD_NAME(current), point.label) == 0) {
                if (instanceName.empty()) {
                    return current;
                }
                for (lyd_node* ancestor = lyd_parent(current); ancestor;
                     ancestor = lyd_parent(ancestor)) {
                    for (lyd_node* child = lyd_child(ancestor); child;
                         child = child->next) {
                        if (std::strcmp(LYD_NAME(child), "name") == 0
                            && lyd_get_value(child)
                            && instanceName == lyd_get_value(child)) {
                            return current;
                        }
                    }
                }
            }
            for (lyd_node* child = lyd_child(current); child; child = child->next) {
                stack.push_back(child);
            }
        }
    }
    return nullptr;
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
    g_extDataStage = "provision-find-entry";
    LY_ERR rc = lyd_find_path(*operational, entryPath.c_str(), 0, &entry);
    if (rc != LY_SUCCESS) {
        // No schema-mounts entry for this mount point in operational
        // data. sysrepo fails the parse here; so do we.
        return LY_ENOTFOUND;
    }
    lyd_node* shared = nullptr;
    g_extDataStage = "provision-find-shared";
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

    if (!parent) {
        // Shared-context creation only needs some instance carrying
        // a yang-library in the ext data. When a real instance
        // already does, do not add a skeleton instance (and do not
        // duplicate its mounted yang-library into one).
        ly_set* set = nullptr;
        rc = lyd_find_xpath(*operational, "//ietf-yang-library:yang-library", &set);
        if (rc == LY_SUCCESS) {
            bool present = false;
            for (uint32_t i = 0; i < set->count; ++i) {
                lyd_node* owner = lyd_parent(set->dnodes[i]);
                if (owner && std::strcmp(LYD_NAME(owner), point.label) == 0) {
                    present = true;
                }
            }
            ly_set_free(set, nullptr);
            if (present) {
                return LY_SUCCESS;
            }
        }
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
    g_extDataStage = "provision-find-instance";
    rc = lyd_find_path(*operational, instancePath.c_str(), 0, &target);
    // LY_ERECOMPILE/LY_EINCOMPLETE here: the operational copy contains mounted
    // data from a context the parent has since recompiled past;
    // the instance being provisioned is by definition not in it
    // yet (a present instance is found before recompilation is
    // needed), so treat it as absent and create the mount chain.
    if (rc == LY_ENOTFOUND || rc == LY_ERECOMPILE || rc == LY_EINCOMPLETE) {
        // The instance is not in operational data yet; add its mount chain.
        lyd_node* created = nullptr;
        g_extDataStage = "provision-new-path";
        rc = lyd_new_path(nullptr, LYD_CTX(*operational), instancePath.c_str(),
            nullptr, 0, &created);
        if (rc != LY_SUCCESS) {
            return rc;
        }
        g_extDataStage = "provision-merge";
        rc = lyd_merge_siblings(operational, created, LYD_MERGE_DESTRUCT);
        if (rc != LY_SUCCESS) {
            return rc;
        }
        g_extDataStage = "provision-find-merged";
        target = findMountRootByWalk(*operational, point, instancePath);
        rc = target ? LY_SUCCESS : LY_EINT;
    }
    if (rc != LY_SUCCESS) {
        return rc;
    }
    if (!target) {
        return LY_EINT;
    }
    // The instance root in the ext-data copy is explicit
    // provisioning, not an implicit NP container: keep the
    // schema-mount-module validation below from auto-deleting
    // it (and the yang-library inserted under it) as a
    // leftover default choice-case node.
    target->flags &= ~LYD_DEFAULT;
    lyd_node* existing = nullptr;
    g_extDataStage = "provision-find-yang-library";
    rc = lyd_find_path(target, "ietf-yang-library:yang-library", 0, &existing);
    if (rc == LY_SUCCESS) {
        return LY_SUCCESS; // already provisioned in operational data
    }
    if (rc != LY_ENOTFOUND && rc != LY_ERECOMPILE && rc != LY_EINCOMPLETE) {
        return rc;
    }
    g_extDataStage = "provision-insert-yang-library";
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
    const auto* operational = g_operational ? g_operational : g_globalOperational.load();
    if (!operational || !*operational) {
        // No operational data in scope: absent schema-mount
        // operational data is a hard parse failure. There is no
        // inline fallback; provisioning happens in the Datastore
        // before mounted data is parsed.
        return LY_ENOTFOUND;
    }

    inCallback = true;
    // Serve the consolidated operational datastore (sysrepo's
    // sr_ly_ext_data_clb). The plugin may free the data, so hand it a copy.
    // LY_ERECOMPILE means the parent context changed since the
    // operational data was created (modules implemented after
    // parsing): recompile and retry the whole build once, as
    // libyang's error contract prescribes.
    lyd_node* result = nullptr;
    LY_ERR rc = LY_SUCCESS;
    for (int attempt = 0; attempt < 2; ++attempt) {
        result = nullptr;
        g_extDataStage = "dup";
        rc = lyd_dup_siblings(getRawNode(**operational), nullptr,
            LYD_DUP_RECURSIVE, &result);
        if (rc == LY_SUCCESS) {
            // The top-level yang-library/modules-state are the
            // parent context's RFC 8525 state, not mount data.
            // Leaving them in the ext-data copy makes the plugin
            // treat the top-level yang-library as a mounted
            // instance's schema and cache pointers into this copy,
            // which it then frees (poisoned parent on the next
            // parse below a mount point). Strip them from the copy;
            // the operational datastore itself keeps them.
            for (lyd_node* node = result; node;) {
                lyd_node* next = node->next;
                if (std::strcmp(LYD_NAME(node), "yang-library") == 0
                    || std::strcmp(LYD_NAME(node), "modules-state") == 0) {
                    lyd_unlink_tree(node);
                    lyd_free_tree(node);
                    if (result == node) {
                        result = next;
                    }
                }
                node = next;
            }
            g_extDataStage = "provision";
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
                g_extDataStage = "validate";
                rc = lyd_validate_module(&result, schemaMount, LYD_VALIDATE_OPERATIONAL, nullptr);
            }
        }
        if (rc != LY_ERECOMPILE) {
            break;
        }
        lyd_free_all(result);
        result = nullptr;
        g_extDataStage = "compile";
        rc = ly_ctx_compile(ext->module->ctx);
        if (rc != LY_SUCCESS) {
            break;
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
    // Parent-references bring the network-instance names into the
    // mounted schema's accessible tree, so leafrefs below a mount
    // point (bind-ni-name in the mounted ietf-interfaces /
    // ietf-network-instance) resolve against the parent instances
    // (RFC 8528 section 3.2, RFC 8529 section 5). The vnet root
    // also references the jail names that own it. Name leaves
    // only: referencing the whole list entry duplicates it into
    // the mounted context with an empty mount root, and the
    // mandatory root-type choice then fails validation of the
    // accessible-tree copy (see stelleri-mounted-deviations,
    // which additionally deviates root-type to optional inside
    // mounted contexts).
    static const std::vector<SchemaMountPoint> points = {
        {"ietf-network-instance", "vrf-root",
            "/ietf-network-instance:network-instances"
            "/network-instance[name='stelleri-schema-mount-bootstrap']/vrf-root",
            {"/ni:network-instances/ni:network-instance/ni:name"}},
        {"ietf-network-instance", "vsi-root",
            "/ietf-network-instance:network-instances"
            "/network-instance[name='stelleri-schema-mount-bootstrap']/vsi-root",
            {"/ni:network-instances/ni:network-instance/ni:name"}},
        {"ietf-network-instance", "vv-root",
            "/ietf-network-instance:network-instances"
            "/network-instance[name='stelleri-schema-mount-bootstrap']/vv-root",
            {"/ni:network-instances/ni:network-instance/ni:name"}},
        {"stelleri-vnet", "vnet-root",
            "/stelleri-jail:jails/jail[name='stelleri-schema-mount-bootstrap']"
            "/stelleri-vnet:vnet-root",
            {"/ni:network-instances/ni:network-instance/ni:name",
                "/st-jail:jails/st-jail:jail/st-jail:name"}},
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

void setGlobalOperational(const std::optional<libyang::DataNode>* data)
{
    g_globalOperational.store(data);
}

void markMountRootsExplicit(std::optional<libyang::DataNode>& tree)
{
    if (!tree) {
        return;
    }
    for (auto sibling : tree->siblings()) {
        std::vector<libyang::DataNode> nodes{sibling};
        for (auto node : sibling.childrenDfs()) {
            nodes.push_back(node);
        }
        for (auto& node : nodes) {
            if (isMountRootName(node.schema().name().c_str())) {
                getRawNode(node)->flags &= ~LYD_DEFAULT;
            }
        }
    }
}

bool isMountRoot(const libyang::DataNode& node)
{
    return isMountRootName(node.schema().name().c_str());
}

std::optional<libyang::DataNode> mountRootAncestor(const libyang::DataNode& node)
{
    for (auto parent = node.parent(); parent; parent = parent->parent()) {
        if (isMountRoot(*parent)) {
            return parent;
        }
    }
    return std::nullopt;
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
            // parent-reference is a leaf-list: findPath on it
            // without a predicate is LY_EVALID, and existence is
            // per value (checked by the caller), so skip the
            // existence check for it entirely.
            if (operational
                && path.find("parent-reference") == std::string::npos
                && operational->findPath(path)) {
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
                operational->newPath(path, std::nullopt, libyang::CreationOptions::Update);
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

        // Top-level yang-library, complete with content-id: the
        // container is non-presence, so validation materializes it
        // implicitly and then requires the mandatory content-id.
        // It is also the server's RFC 8525 yang-library, which
        // operational reads serve.
        if (!operational->findPath(
                "/ietf-yang-library:yang-library/content-id")) {
            if (!yangLibrary) {
                yangLibrary = generateYangLibrary(context);
                if (!yangLibrary) {
                    return fail("cannot generate yang-library for schema-mount provisioning");
                }
            }
            operational->mergeWithSiblings(yangLibrary->duplicate(
                libyang::DuplicationOptions::Recursive));
            operational = operational->firstSibling();
            changed = true;
        }

        // modules-state/module-set-id is mandatory in
        // ietf-yang-library (deprecated, but still mandatory):
        // any operational tree carrying a yang-library (top-level
        // or mounted) fails Present/full validation without it.
        // Provision it with the yang-library content-id, which
        // changes exactly when the module set changes.
        if (!operational->findPath(
                "/ietf-yang-library:modules-state/module-set-id")) {
            if (!yangLibrary) {
                yangLibrary = generateYangLibrary(context);
                if (!yangLibrary) {
                    return fail("cannot generate yang-library for schema-mount provisioning");
                }
            }
            std::string contentId;
            for (auto child : yangLibrary->immediateChildren()) {
                if (child.schema().name() == "content-id" && child.isTerm()) {
                    contentId = child.asTerm().valueStr();
                }
            }
            if (contentId.empty()) {
                return fail("generated yang-library has no content-id");
            }
            ensurePath("/ietf-yang-library:modules-state/module-set-id",
                contentId);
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

    // A persisted yang-library whose contents do not hash to its
    // content-id is corrupt or hand-edited: libyang keys shared
    // contexts by content-id and would silently reuse a context
    // built from different modules, so refuse it here.
    try {
        for (auto root : operational->siblings()) {
            for (auto node : root.childrenDfs()) {
                if (node.schema().name() == "yang-library"
                    && node.schema().module().name() == "ietf-yang-library"
                    && node.parent()
                    && isMountRootName(node.parent()->schema().name().c_str())
                    && !yangLibraryContentIdMatches(node)) {
                    return fail(std::format(
                        "yang-library below {} does not match its content-id; "
                        "refusing to create shared schema-mount contexts from it",
                        node.parent()->path()));
                }
            }
        }
    } catch (const std::exception& e) {
        return fail(std::string("cannot validate yang-library content-id: ")
            + e.what());
    }

    OperationalScope scope(operational);
    std::optional<Error> failure;
    forEachMountPoint(context, [&failure, &operational, &context](lysc_ext_instance* ext) {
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
        const char* stage = g_extDataStage;
        if (rc == LY_SUCCESS && !extData) {
            rc = LY_EINT;
        }
        if (rc == LY_SUCCESS) {
            stage = "create-shared-context";
            rc = lyplg_ext_schema_mount_create_shared_context(ext,
                static_cast<lyd_node*>(extData));
        }
        if (extDataFree) {
            lyd_free_all(static_cast<lyd_node*>(extData));
        }
        if (rc != LY_SUCCESS && !failure) {
            const ly_err_item* last = ly_err_last(retrieveContext(context));
            failure = Error(std::format(
                "cannot create shared schema-mount context for '{}' at {} (libyang error {}: {})",
                label, stage, static_cast<int>(rc),
                last && last->msg ? last->msg : "no detail"));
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

namespace {

/// Split a data path into segments at '/' outside predicates.
std::vector<std::string> pathSegments(const std::string& path)
{
    std::vector<std::string> segments;
    std::string current;
    int depth = 0;
    bool quoted = false;
    for (const char c : path) {
        if (c == '\'') {
            quoted = !quoted;
        } else if (!quoted && c == '[') {
            ++depth;
        } else if (!quoted && c == ']') {
            --depth;
        }
        if (c == '/' && depth == 0 && !quoted) {
            if (!current.empty()) {
                segments.push_back(current);
                current.clear();
            }
            continue;
        }
        current += c;
    }
    if (!current.empty()) {
        segments.push_back(current);
    }
    return segments;
}

std::string segmentLocalName(const std::string& segment)
{
    const auto bracket = segment.find('[');
    const std::string name = segment.substr(0, bracket);
    const auto colon = name.rfind(':');
    return colon == std::string::npos ? name : name.substr(colon + 1);
}

std::string joinSegments(const std::vector<std::string>& segments,
    std::size_t first, std::size_t last, bool absolute)
{
    std::string result;
    for (std::size_t i = first; i < last; ++i) {
        result += '/';
        result += segments[i];
    }
    if (!absolute && !result.empty()) {
        result.erase(result.begin());
    }
    return result;
}

libyang::DataNode treeRootOf(libyang::DataNode node)
{
    while (auto parent = node.parent()) {
        node = *parent;
    }
    return node.firstSibling();
}

} // namespace

std::optional<libyang::DataNode> createPathAcrossMount(
    libyang::Context& context,
    std::optional<libyang::DataNode>& tree,
    const std::string& path,
    const std::optional<std::string>& value,
    std::optional<libyang::CreationOptions> options)
{
    const auto segments = pathSegments(path);
    std::size_t mount = segments.size();
    for (std::size_t i = 0; i < segments.size(); ++i) {
        if (isMountRootName(segmentLocalName(segments[i]).c_str())) {
            mount = i;
            break;
        }
    }
    // No mount point, or nothing below the first mounted node:
    // a single newPath compiles no mounted predicate.
    if (mount + 2 >= segments.size()) {
        if (!tree) {
            auto created = context.newPath(path, value, options);
            tree = treeRootOf(created);
            return created;
        }
        auto created = tree->newPath(path, value,
            options.value_or(libyang::CreationOptions::Update));
        tree = treeRootOf(*tree);
        return created;
    }

    const std::string head = joinSegments(segments, 0, mount + 2, true);
    const std::string tail = joinSegments(segments, mount + 2,
        segments.size(), false);
    if (!tree) {
        tree = treeRootOf(context.newPath(head));
    } else {
        tree->newPath(head, std::nullopt, libyang::CreationOptions::Update);
        tree = treeRootOf(*tree);
    }
    auto mountedTop = tree->findPath(head);
    if (!mountedTop) {
        throw std::runtime_error("cannot create mounted node " + head);
    }
    auto created = mountedTop->newPath(tail, value,
        options.value_or(libyang::CreationOptions::Update));
    tree = treeRootOf(*tree);
    return created;
}

} // namespace stelleri
