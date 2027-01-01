#include "core/Datastore.hpp"

#include "core/ModInfo.hpp"
#include "core/SchemaMount.hpp"
#include "core/YangLibrary.hpp"

#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/Module.hpp>
#include <libyang-cpp/Utils.hpp>
#include <libyang/libyang.h>

#include <algorithm>
#include <format>
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>
#include <utility>

namespace stelleri {

namespace {

std::optional<libyang::DataNode> findSubtree(
    const std::optional<libyang::DataNode>& forest, const std::string& xpath)
{
    if (!forest) {
        return std::nullopt;
    }
    if (xpath.empty() || xpath == "/") {
        return forest;
    }
    try {
        return forest->findPath(xpath);
    } catch (const std::exception&) {
        // Paths below a mount point, and paths ending at a
        // leaf-list without a predicate, are not valid
        // lyd_find_path input even when the node exists.
        // Match by canonical data path instead.
        for (auto root : forest->siblings()) {
            if (root.path() == xpath) {
                return root;
            }
            for (auto node : root.childrenDfs()) {
                const std::string path = node.path();
                // Leaf-list entries carry a [='value'] predicate in
                // their canonical path; a predicate-less query
                // selects the first entry.
                if (path == xpath
                    || (path.starts_with(xpath) && path.size() > xpath.size()
                        && path[xpath.size()] == '[')) {
                    return node;
                }
            }
        }
        return std::nullopt;
    }
}

std::optional<libyang::DataNode> duplicateTree(const std::optional<libyang::DataNode>& tree)
{
    return tree ? std::optional(tree->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
                : std::nullopt;
}

/// Build a detached tree containing only `node`, its keys and its ancestors.
/// Selecting a node with lyd_find_path would otherwise drag in every sibling
/// when the reply is printed. Built by duplicating the node's root and
/// pruning everything off the ancestor chain: recreating the chain with
/// newPath mixes parent and mounted contexts (identityref predicates,
/// grafted children) and aborts or fails in libyang.
std::optional<libyang::DataNode> selectWithAncestors(
    libyang::Context&, const libyang::DataNode& node)
{
    try {
        std::vector<libyang::DataNode> chain;
        for (std::optional<libyang::DataNode> current = node; current;
            current = current->parent()) {
            chain.push_back(*current);
        }
        std::reverse(chain.begin(), chain.end());
        libyang::DataNode duplicate =
            chain.front().duplicate(libyang::DuplicationOptions::Recursive);
        libyang::DataNode level = duplicate;
        for (std::size_t i = 1; i < chain.size(); ++i) {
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
                if (children[j].schema().nodeType() == libyang::NodeType::Leaf
                    && children[j].schema().asLeaf().isKey()) {
                    continue;
                }
                children[j].unlink();
            }
            level = children[index];
        }
        return duplicate.firstSibling();
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

void ensureYangLibrary(std::optional<libyang::DataNode>& root, libyang::Context& ctx)
{
    if (root && root->findPath("/ietf-yang-library:yang-library")) {
        return;
    }
    auto yangLibrary = generateYangLibrary(ctx);
    if (!yangLibrary) {
        return;
    }
    if (!root) {
        root = std::move(yangLibrary);
    } else {
        root->mergeWithSiblings(std::move(*yangLibrary));
    }
}

bool hasMountedData(const std::optional<libyang::DataNode>& tree)
{
    if (!tree) {
        return false;
    }
    try {
        for (auto sibling : tree->siblings()) {
            std::vector<libyang::DataNode> nodes{sibling};
            for (auto node : sibling.childrenDfs()) {
                nodes.push_back(node);
            }
            for (auto node : nodes) {
                const auto path = node.path();
                if (path.find("/vrf-root/") != std::string::npos
                    || path.find("/vsi-root/") != std::string::npos
                    || path.find("/vv-root/") != std::string::npos
                    || path.find("/vnet-root/") != std::string::npos) {
                    return true;
                }
            }
        }
    } catch (const std::exception&) {
        // Treat an unreadable tree as having mounted data: safer to refuse.
        return true;
    }
    return false;
}

std::string printTree(const std::optional<libyang::DataNode>& tree)
{
    if (!tree) {
        return {};
    }
    // Explicit mode (the printer default) keeps every node the user set,
    // including leaves set to their default value, but drops implicit
    // defaults. Persisting implicit defaults would turn them into explicit
    // configuration when the file is parsed back - e.g. the NACM defaults
    // would switch NACM from "not configured" to enforcing.
    // EmptyContainers: an empty mount root (vrf-root with no
    // mounted config yet) is explicit configuration selecting
    // the root-type case; without the flag the JSON printer
    // drops the default-flagged NP container and the persisted
    // tree no longer parses back (mandatory choice missing).
    return tree
        ->printStr(libyang::DataFormat::JSON,
            libyang::PrintFlags::Siblings | libyang::PrintFlags::EmptyContainers)
        .value_or(std::string{});
}

/// The schema-mount-relevant slice of an operational tree:
/// schema-mounts plus every yang-library (top-level and below mount
/// instances). A change here invalidates shared mount contexts.
std::string printMountData(const std::optional<libyang::DataNode>& tree)
{
    if (!tree) {
        return {};
    }
    std::string result = printTree(findSubtree(tree, "/ietf-yang-schema-mount:schema-mounts"));
    try {
        for (auto node : tree->findXPath("//ietf-yang-library:yang-library")) {
            result += node.path();
            result += printTree(std::optional(node));
        }
    } catch (const std::exception&) {
        result += "<unreadable yang-library>";
    }
    return result;
}

std::string operationOf(const libyang::DataNode& node)
{
    for (const auto& meta : node.meta()) {
        if (meta.name() == "operation") {
            return meta.valueStr();
        }
    }
    return "merge";
}

/// Unlink `target`, keeping the forest root valid when the root itself goes
/// away.
void unlinkFromForest(libyang::DataNode& target, std::optional<libyang::DataNode>& forest)
{
    const bool isRoot = forest && target.path() == forest->path();
    auto next = target.nextSibling();
    target.unlink();
    if (isRoot) {
        forest = next ? std::optional(std::move(*next)) : std::nullopt;
    }
}

bool isBlank(const std::string& data)
{
    return data.find_first_not_of(" \t\r\n") == std::string::npos;
}

std::string readFile(const std::filesystem::path& path)
{
    std::ifstream in(path);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

} // namespace

const char* toString(DatastoreType type)
{
    switch (type) {
    case DatastoreType::Running: return "running";
    case DatastoreType::Candidate: return "candidate";
    case DatastoreType::Startup: return "startup";
    case DatastoreType::Operational: return "operational";
    }
    return "unknown";
}

Datastore::Datastore(SchemaContext& schema,
    std::span<Plugin*> plugins,
    std::filesystem::path startupPath,
    bool persistOnCommit,
    std::filesystem::path operationalPath)
    : m_schema(schema)
    , m_plugins(plugins.begin(), plugins.end())
    , m_startupPath(std::move(startupPath))
    , m_operationalPath(operationalPath.empty() ? m_startupPath.parent_path() / "operational.json"
                                                : std::move(operationalPath))
    , m_persistOnCommit(persistOnCommit)
{
    // libnetconf2 parses payloads on worker threads with no
    // OperationalScope; the ext-data callback reaches the
    // operational datastore through this registration.
    setGlobalOperational(&m_operational);
}

Datastore::~Datastore()
{
    setGlobalOperational(nullptr);
}

std::size_t Datastore::index(DatastoreType type) const
{
    return static_cast<std::size_t>(type);
}

std::optional<libyang::DataNode>& Datastore::tree(DatastoreType type)
{
    switch (type) {
    case DatastoreType::Running: return m_running;
    case DatastoreType::Candidate: return m_candidate;
    case DatastoreType::Startup: return m_startup;
    case DatastoreType::Operational: return m_operational;
    }
    return m_running;
}

const std::optional<libyang::DataNode>& Datastore::tree(DatastoreType type) const
{
    switch (type) {
    case DatastoreType::Running: return m_running;
    case DatastoreType::Candidate: return m_candidate;
    case DatastoreType::Startup: return m_startup;
    case DatastoreType::Operational: return m_operational;
    }
    return m_running;
}

Result<> Datastore::checkLockedBy(SessionId session, DatastoreType type) const
{
    const auto& owner = m_locks[index(type)];
    if (owner && *owner != session) {
        return fail(std::format("datastore {} is locked by another session", toString(type)));
    }
    return {};
}

Result<> Datastore::checkMigrationLocked() const
{
    if (m_migrationFailed) {
        return fail("schema-mount context migration is pending after a failure; "
                    "retry Datastore::tick() before modifying the datastore");
    }
    return {};
}

Result<std::vector<std::string>> Datastore::applyProvisionedLocked(
    std::optional<libyang::DataNode>& operationalTree)
{
    const auto instances = takeProvisionedMountInstances();
    if (instances.empty()) {
        return std::vector<std::string>{};
    }
    OperationalScope scope(operationalTree);
    try {
        std::vector<std::string> applied;
        for (const auto& instancePath : instances) {
            auto parent = findSubtree(operationalTree, instancePath);
            if (parent) {
                bool present = false;
                for (auto child : parent->immediateChildren()) {
                    if (child.schema().name() == "yang-library"
                        && child.schema().module().name() == "ietf-yang-library") {
                        present = true;
                    }
                }
                if (present) {
                    continue;
                }
            }
            std::optional<libyang::DataNode> existing;
            if (operationalTree) {
                for (auto node : operationalTree->findXPath("//ietf-yang-library:yang-library")) {
                    auto owner = node.parent();
                    if (!owner) {
                        continue;
                    }
                    const auto ownerName = owner->schema().name();
                    if (ownerName != "vrf-root" && ownerName != "vsi-root" && ownerName != "vv-root"
                        && ownerName != "vnet-root") {
                        continue;
                    }
                    if (owner->path() == instancePath) {
                        continue;
                    }
                    existing = node;
                    break;
                }
            }
            if (!existing) {
                // First mount instance: nothing to copy from, so
                // generate the yang-library (identical content-id to
                // every later copy) instead of failing.
                existing = generateYangLibrary(m_schema.context());
                if (!existing) {
                    recordProvisionedMountInstances(instances);
                    return fail(std::format(
                        "cannot generate yang-library for mount instance {}", instancePath));
                }
            }
            if (!parent) {
                auto skeleton = m_schema.context().newPath(instancePath);
                auto root = skeleton.firstSibling();
                if (!operationalTree) {
                    operationalTree = std::move(root);
                } else {
                    operationalTree->mergeWithSiblings(std::move(root));
                }
                parent = findSubtree(operationalTree, instancePath);
                if (!parent) {
                    recordProvisionedMountInstances(instances);
                    return fail(
                        std::format("cannot create mount instance {} in the operational datastore",
                            instancePath));
                }
            }
            // lyd_dup_single, not insertChild(duplicate): the
            // generated yang-library is a parent-context node and
            // insertChild rejects it below a mount root whose
            // mounted schema expects its own yang-library node.
            lyd_node* inserted = nullptr;
            if (lyd_dup_single(libyang::getRawNode(*existing), libyang::getRawNode(*parent),
                    LYD_DUP_RECURSIVE, &inserted)
                != LY_SUCCESS) {
                recordProvisionedMountInstances(instances);
                return fail(std::format(
                    "cannot insert yang-library below mount instance {}", instancePath));
            }
            applied.push_back(instancePath);
        }
        return applied;
    } catch (const std::exception& e) {
        recordProvisionedMountInstances(instances);
        return fail(std::string("cannot persist auto-provisioned yang-library: ") + e.what());
    }
}

Result<bool> Datastore::persistProvisionedLocked()
{
    auto before = duplicateTree(m_operational);
    auto applied = applyProvisionedLocked(m_operational);
    if (!applied) {
        m_operational = std::move(before);
        splitOperationalModules();
        return std::unexpected(applied.error());
    }
    if (applied->empty()) {
        return false;
    }
    splitOperationalModules();
    if (auto saved = saveOperationalLocked(); !saved) {
        m_operational = std::move(before);
        splitOperationalModules();
        recordProvisionedMountInstances(*applied);
        return std::unexpected(saved.error());
    }
    return true;
}

Result<> Datastore::provisionMountOperationalLocked()
{
    auto before = duplicateTree(m_operational);
    auto provisioned = provisionSchemaMountOperational(m_schema.context(), m_operational);
    if (!provisioned) {
        m_operational = std::move(before);
        splitOperationalModules();
        return std::unexpected(provisioned.error());
    }
    if (!m_mountProvisioned) {
        if (auto created = createSharedMountContexts(m_schema.context(), m_operational); !created) {
            m_operational = std::move(before);
            splitOperationalModules();
            return created;
        }
        m_mountProvisioned = true;
    }
    if (*provisioned) {
        splitOperationalModules();
        // A legacy single-file operational path cannot hold the
        // per-module files; provisioning stays in memory there
        // instead of failing the load (production uses a directory).
        if (!std::filesystem::is_regular_file(m_operationalPath)) {
            if (auto saved = saveOperationalLocked(); !saved) {
                m_operational = std::move(before);
                splitOperationalModules();
                return saved;
            }
        }
    }
    return {};
}

Result<> Datastore::loadStartup()
{
    std::lock_guard lock(m_mutex);
    if (auto ready = checkMigrationLocked(); !ready) {
        return ready;
    }
    // Schema-mount operational data and shared contexts before the
    // startup parse: mounted startup data has no fallback schema.
    if (auto provisioned = provisionMountOperationalLocked(); !provisioned) {
        return provisioned;
    }
    try {
        std::optional<libyang::DataNode> startup;
        if (std::filesystem::exists(m_startupPath)) {
            const auto data = readFile(m_startupPath);
            if (!isBlank(data)) {
                OperationalScope scope(m_operational);
                // ParseOnly, then normalize + validate by hand:
                // parser-internal validation auto-deletes an
                // empty mount root before we can mark it
                // explicit (see markMountRootsExplicit).
                startup = m_schema.context().parseData(data, libyang::DataFormat::JSON,
                    libyang::ParseOptions::ParseOnly, libyang::ValidationOptions::NoState);
                markMountRootsExplicit(startup);
                libyang::validateAll(startup, libyang::ValidationOptions::NoState);
            }
        }
        // Parsing mounted startup data may have auto-provisioned yang-library
        // for a mount instance; persist it before reconciling.
        if (auto provisioned = persistProvisionedLocked(); !provisioned) {
            return std::unexpected(provisioned.error());
        }
        auto running = duplicateTree(startup);
        auto candidate = duplicateTree(running);
        // Apply the loaded configuration to the kernel now: at boot nothing
        // else commits, so without this the startup datastore would be
        // reported running/operational but never actually configured.
        // Plugins whose roots are absent from the tree are not applied.
        // Nothing is installed when reconcile fails.
        if (running || m_running) {
            if (auto applied = reconcileLocked(running, m_running); !applied) {
                return fail(std::format(
                    "cannot apply the startup configuration: {}", applied.error().message));
            }
        }
        m_startup = std::move(startup);
        m_running = std::move(running);
        m_candidate = std::move(candidate);
        ++m_generation;
        refreshMigrationSnapshotLocked();
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot load startup datastore: ") + e.what());
    }
}

Result<> Datastore::saveStartup(SessionId session)
{
    std::lock_guard lock(m_mutex);
    if (auto ready = checkMigrationLocked(); !ready) {
        return ready;
    }
    if (auto locked = checkLockedBy(session, DatastoreType::Startup); !locked) {
        return locked;
    }
    return writeTree(m_startup, m_startupPath);
}

void Datastore::splitOperationalModules()
{
    m_operationalModules.clear();
    if (!m_operational) {
        return;
    }
    for (auto sibling : m_operational->siblings()) {
        const auto module = sibling.schema().module().name();
        auto duplicate = sibling.duplicate(libyang::DuplicationOptions::Recursive);
        if (auto it = m_operationalModules.find(module); it != m_operationalModules.end()) {
            it->second.mergeWithSiblings(std::move(duplicate));
        } else {
            m_operationalModules.emplace(module, duplicate);
        }
    }
}

std::optional<libyang::DataNode> Datastore::consolidateOperational(
    const std::map<std::string, libyang::DataNode>& modules) const
{
    std::vector<std::string> names;
    names.reserve(modules.size());
    for (const auto& [module, tree] : modules) {
        [[maybe_unused]] const auto& moduleTree = tree;
        names.push_back(module);
    }

    auto ordered = dependencyOrder(m_schema.context(), names);
    if (!ordered) {
        // Fall back to deterministic name order; callers expect a best-effort view.
        ordered = names;
        std::sort(ordered->begin(), ordered->end());
    }

    std::optional<libyang::DataNode> result;
    for (const auto& module : *ordered) {
        const auto it = modules.find(module);
        if (it == modules.end()) {
            continue;
        }
        auto duplicate = it->second.duplicateWithSiblings(libyang::DuplicationOptions::Recursive);
        if (!result) {
            result = std::move(duplicate);
        } else {
            result->mergeWithSiblings(std::move(duplicate));
        }
    }
    return result;
}

Result<> Datastore::loadOperational()
{
    std::lock_guard lock(m_mutex);
    if (auto ready = checkMigrationLocked(); !ready) {
        return ready;
    }

    const auto previousOperational = m_operational;
    const auto previousModules = m_operationalModules;
    const bool previousProvisioned = m_mountProvisioned;
    auto restorePrevious = [this, &previousOperational, &previousModules, previousProvisioned](
                               const Error& cause) -> Result<> {
        // Restore the previous operational data. Shared mount
        // contexts are never destroyed while mounted data exists
        // (that is a use-after-free in the data trees); libyang
        // keys them by content-id, so contexts created for the
        // rejected data simply go unused.
        // Instances recorded while parsing the rejected data must
        // not leak into a later operation's persistence.
        [[maybe_unused]] auto discarded = takeProvisionedMountInstances();
        m_operational = previousOperational;
        m_operationalModules = previousModules;
        m_mountProvisioned = previousProvisioned;
        if (previousOperational) {
            if (auto recreated = createSharedMountContexts(m_schema.context(), m_operational);
                !recreated) {
                m_pendingMigration = captureMigrationLocked();
                m_migrationFailed = true;
                return fail(std::format(
                    "{}; restoring the previous mount contexts also failed: {}; migration pending, retry with Datastore::tick()",
                    cause.message, recreated.error().message));
            }
            m_mountProvisioned = true;
        }
        return Result<>{std::unexpected(cause)};
    };
    try {
        std::map<std::string, libyang::DataNode> modules;
        auto absorb = [&modules](const std::optional<libyang::DataNode>& parsed) {
            if (!parsed) {
                return;
            }
            for (auto sibling : parsed->siblings()) {
                const auto module = sibling.schema().module().name();
                auto duplicate = sibling.duplicate(libyang::DuplicationOptions::Recursive);
                if (auto it = modules.find(module); it != modules.end()) {
                    it->second.mergeWithSiblings(std::move(duplicate));
                } else {
                    modules.emplace(module, duplicate);
                }
            }
        };
        auto parseText = [this](const std::string& data, const std::string& what) {
            if (isBlank(data)) {
                throw std::runtime_error(std::format("{} is empty", what));
            }
            try {
                // Operational data contains state nodes, so validation is skipped.
                return m_schema.context().parseData(data, libyang::DataFormat::JSON,
                    libyang::ParseOptions::ParseOnly, libyang::ValidationOptions::NoState);
            } catch (const std::exception& e) {
                throw std::runtime_error(std::format("cannot parse {}: {}", what, e.what()));
            }
        };
        auto parseFile = [&parseText](const std::filesystem::path& path) {
            return parseText(readFile(path), "operational file " + path.string());
        };

        // Load order (sysrepo-faithful): the schema-mounts file
        // first, provision whatever schema-mount operational data is
        // missing, create the shared mount contexts, and only then
        // parse the instance files under OperationalScope. Mounted
        // operational data (a yang-library below a vrf-root) has no
        // fallback schema to parse against.
        std::optional<libyang::DataNode> mountData;
        std::vector<std::filesystem::path> instanceFiles;
        std::optional<std::string> singleFile;
        if (std::filesystem::is_directory(m_operationalPath)) {
            for (const auto& entry : std::filesystem::directory_iterator(m_operationalPath)) {
                if (!entry.is_regular_file() || entry.path().extension() != ".json") {
                    continue;
                }
                if (entry.path().filename() == "ietf-yang-schema-mount.json") {
                    mountData = parseFile(entry.path());
                } else {
                    instanceFiles.push_back(entry.path());
                }
            }
            std::sort(instanceFiles.begin(), instanceFiles.end());
        } else if (std::filesystem::exists(m_operationalPath)) {
            singleFile = readFile(m_operationalPath);
        }

        if (auto provisioned = provisionSchemaMountOperational(m_schema.context(), mountData);
            !provisioned) {
            return std::unexpected(provisioned.error());
        }
        absorb(mountData);
        if (auto created = createSharedMountContexts(m_schema.context(), mountData); !created) {
            return restorePrevious(created.error());
        }
        {
            OperationalScope scope(mountData);
            for (const auto& path : instanceFiles) {
                absorb(parseFile(path));
            }
            if (singleFile) {
                absorb(parseText(*singleFile, "operational file " + m_operationalPath.string()));
            }
        }

        auto operational = consolidateOperational(modules);
        // Per-instance yang-library for instances whose files lacked
        // one (and schema-mounts entries a single-file tree lacked).
        auto provisioned = provisionSchemaMountOperational(m_schema.context(), operational);
        if (!provisioned) {
            return restorePrevious(provisioned.error());
        }
        m_operationalModules = std::move(modules);
        m_operational = std::move(operational);
        splitOperationalModules();
        // Create shared contexts from the real operational data
        // too: a persisted yang-library whose content-id differs
        // from the bootstrap one gets its own context here, and
        // one that does not describe a loadable schema fails the
        // load here, not at the first mounted edit. Existing
        // contexts are kept: mounted data parsed with them is
        // still alive, and libyang keys contexts by content-id.
        if (auto created = createSharedMountContexts(m_schema.context(), m_operational); !created) {
            return restorePrevious(created.error());
        }
        m_mountProvisioned = true;
        // Persist provisioning (and any yang-library the ext-data
        // callback auto-provisioned while parsing instance files).
        if (std::filesystem::is_regular_file(m_operationalPath)) {
            [[maybe_unused]] auto discarded = takeProvisionedMountInstances();
        } else if (auto persisted = persistProvisionedLocked(); !persisted) {
            return restorePrevious(persisted.error());
        }
        if (*provisioned && !std::filesystem::is_regular_file(m_operationalPath)) {
            if (auto saved = saveOperationalLocked(); !saved) {
                return restorePrevious(saved.error());
            }
        }
        ++m_generation;
        refreshMigrationSnapshotLocked();
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot load operational datastore: ") + e.what());
    }
}

Result<> Datastore::saveOperationalLocked()
{
    std::filesystem::create_directories(m_operationalPath);
    std::set<std::string> expected;
    for (const auto& [module, tree] : m_operationalModules) {
        const auto filename = std::format("{}.json", module);
        expected.insert(filename);
        auto duplicate = tree.duplicateWithSiblings(libyang::DuplicationOptions::Recursive);
        if (auto res = writeTree(std::optional(std::move(duplicate)), m_operationalPath / filename);
            !res) {
            return res;
        }
    }
    for (const auto& entry : std::filesystem::directory_iterator(m_operationalPath)) {
        if (entry.is_regular_file() && !expected.contains(entry.path().filename().string())) {
            std::filesystem::remove(entry.path());
        }
    }
    return {};
}

Result<> Datastore::saveOperational()
{
    std::lock_guard lock(m_mutex);
    if (auto ready = checkMigrationLocked(); !ready) {
        return ready;
    }
    if (auto provisioned = persistProvisionedLocked(); !provisioned) {
        return std::unexpected(provisioned.error());
    }
    return saveOperationalLocked();
}

Result<> Datastore::lock(SessionId session, DatastoreType type)
{
    std::lock_guard lock(m_mutex);
    auto& owner = m_locks[index(type)];
    if (owner && *owner != session) {
        return fail(std::format("datastore {} is locked by another session", toString(type)));
    }
    owner = session;
    return {};
}

Result<> Datastore::unlock(SessionId session, DatastoreType type)
{
    std::lock_guard lock(m_mutex);
    auto& owner = m_locks[index(type)];
    if (!owner || *owner != session) {
        return fail(std::format("datastore {} is not locked by this session", toString(type)));
    }
    owner.reset();
    return {};
}

std::optional<SessionId> Datastore::lockOwner(DatastoreType type) const
{
    std::lock_guard lock(m_mutex);
    return m_locks[index(type)];
}

Result<std::uint32_t> Datastore::subscribeModuleChange(const std::string& module,
    DatastoreType datastore,
    const std::optional<std::string>& xpath,
    std::uint32_t priority,
    ChangeSubscriptionOptions options,
    ChangeCallback callback)
{
    std::lock_guard lock(m_mutex);
    if (!callback) {
        return fail("a change subscription needs a callback");
    }
    if (!m_schema.context().getModuleLatest(module)) {
        return fail(std::format("module '{}' is not loaded", module));
    }
    if (xpath) {
        // The XPath must select at least one node of the module (sysrepo
        // checks the schema nodes of the expression).
        ModInfo info(datastore);
        auto res = info.collectXpath(m_schema.context(), *xpath, datastore);
        if (!res) {
            return std::unexpected(res.error());
        }
        if (!info.contains(module)) {
            return fail(
                std::format("XPath '{}' does not select any data of module '{}'", *xpath, module));
        }
    }

    const auto id = m_nextChangeSubscriptionId++;
    m_changeSubscriptions.push_back(ChangeSubscriptionEntry{
        .id = id,
        .module = module,
        .datastore = datastore,
        .xpath = xpath,
        .priority = priority,
        .options = options,
        .callback = std::move(callback),
    });
    return id;
}

Result<> Datastore::unsubscribeModuleChange(std::uint32_t subscriptionId)
{
    std::lock_guard lock(m_mutex);
    const auto it = std::find_if(m_changeSubscriptions.begin(), m_changeSubscriptions.end(),
        [subscriptionId](
            const ChangeSubscriptionEntry& entry) { return entry.id == subscriptionId; });
    if (it == m_changeSubscriptions.end()) {
        return fail(std::format("change subscription {} does not exist", subscriptionId));
    }
    m_changeSubscriptions.erase(it);
    return {};
}

void Datastore::setCommitNotification(CommitNotification notification)
{
    std::lock_guard lock(m_mutex);
    m_commitNotification = std::move(notification);
}

Result<std::vector<Datastore::ChangeSubscriptionEntry>> Datastore::matchingSubscriptions(
    const ModInfo& info) const
{
    std::vector<ChangeSubscriptionEntry> result;
    for (const auto& entry : m_changeSubscriptions) {
        if (entry.datastore != info.datastore()) {
            continue;
        }
        const auto* mod = info.find(entry.module);
        if (!mod || !hasState(mod->state, ModInfoState::Changed)
            || mod->permission != ModInfoPermission::Write) {
            // Dependency/inverse-dependency modules are validated against,
            // not changed; their subscribers must not fire.
            continue;
        }
        if (entry.xpath) {
            if (!info.notifyDiff()) {
                continue;
            }
            try {
                if (info.notifyDiff()->findXPath(*entry.xpath).empty()) {
                    continue;
                }
            } catch (const std::exception& e) {
                return fail(std::format(
                    "cannot evaluate subscription XPath '{}' against the change diff: {}",
                    *entry.xpath, e.what()));
            }
        }
        result.push_back(entry);
    }

    // Higher priority first, then subscription order.
    std::stable_sort(result.begin(), result.end(),
        [](const ChangeSubscriptionEntry& a, const ChangeSubscriptionEntry& b) {
            return a.priority > b.priority;
        });
    return result;
}

Result<> Datastore::deliverEvent(ChangeEvent event,
    const ModInfo& info,
    const std::vector<ChangeSubscriptionEntry>& subscriptions,
    std::vector<std::uint32_t>* delivered) const
{
    for (const auto& entry : subscriptions) {
        switch (event) {
        case ChangeEvent::Update:
            if (!entry.options.update) {
                continue;
            }
            break;
        case ChangeEvent::Change:
        case ChangeEvent::Abort:
            if (entry.options.doneOnly) {
                continue;
            }
            break;
        case ChangeEvent::Done: break;
        }
        if (event == ChangeEvent::Abort && delivered
            && std::find(delivered->begin(), delivered->end(), entry.id) == delivered->end()) {
            // The subscriber did not successfully process Change.
            continue;
        }

        Result<> res;
        try {
            res = entry.callback(event, info);
        } catch (const std::exception& e) {
            return fail(std::string("change subscriber failed: ") + e.what());
        }
        if (!res) {
            return res;
        }
        if (event == ChangeEvent::Change && delivered) {
            delivered->push_back(entry.id);
        }
    }
    return {};
}

Result<Datastore::PreparedChange> Datastore::prepareChangeLocked(DatastoreType type,
    const std::optional<libyang::DataNode>& before,
    const std::optional<libyang::DataNode>& next) const
{
    try {
        return prepareChangeChecked(type, before, next);
    } catch (const std::exception& e) {
        return fail(std::string("cannot prepare datastore change: ") + e.what());
    }
}

Result<Datastore::PreparedChange> Datastore::prepareChangeChecked(DatastoreType type,
    const std::optional<libyang::DataNode>& before,
    const std::optional<libyang::DataNode>& next) const
{
    ModInfo info(type);
    // Consolidation rebuilds per-module handles, creating mounted
    // nodes again; that needs schema-mount operational data in
    // scope, like every other mounted-data creation.
    OperationalScope scope(m_operational);
    info.data() = duplicateTree(next);
    if (auto diffs = info.createDiffs(before); !diffs) {
        return std::unexpected(diffs.error());
    }
    if (auto consolidated = info.consolidate(m_schema.context()); !consolidated) {
        return std::unexpected(consolidated.error());
    }
    auto subscriptions = matchingSubscriptions(info);
    if (!subscriptions) {
        return std::unexpected(subscriptions.error());
    }
    return PreparedChange{.info = std::move(info), .subscriptions = std::move(*subscriptions)};
}

Datastore::Transaction Datastore::makeTransactionLocked(std::vector<PreparedChange> changes) const
{
    Transaction transaction;
    transaction.changes = std::move(changes);
    transaction.commitNotification = m_commitNotification;
    transaction.generation = m_generation;
    return transaction;
}

Result<> Datastore::runTransaction(Transaction&& transaction,
    SessionId session,
    const std::vector<DatastoreType>& lockChecks,
    const std::function<Result<>()>& applyLocked,
    bool notifyRunning)
{
    transaction.deliveredChange.assign(transaction.changes.size(), {});
    auto abortAll = [this, &transaction]() {
        std::string errors;
        for (std::size_t i = 0; i < transaction.changes.size(); ++i) {
            auto& change = transaction.changes[i];
            if (auto res = deliverEvent(ChangeEvent::Abort, change.info, change.subscriptions,
                    &transaction.deliveredChange[i]);
                !res) {
                if (!errors.empty()) {
                    errors += "; ";
                }
                errors += res.error().message;
            }
        }
        return errors;
    };

    for (auto& change : transaction.changes) {
        if (auto res =
                deliverEvent(ChangeEvent::Update, change.info, change.subscriptions, nullptr);
            !res) {
            return res;
        }
    }
    for (std::size_t i = 0; i < transaction.changes.size(); ++i) {
        auto& change = transaction.changes[i];
        if (auto res = deliverEvent(ChangeEvent::Change, change.info, change.subscriptions,
                &transaction.deliveredChange[i]);
            !res) {
            const auto abortErrors = abortAll();
            return fail(abortErrors.empty() ? res.error().message
                                            : std::format("{}; Abort delivery also failed: {}",
                                                  res.error().message, abortErrors));
        }
    }

    Result<> outcome;
    {
        std::lock_guard lock(m_mutex);
        if (m_generation != transaction.generation) {
            outcome = fail("the datastore was modified by a change subscriber");
        } else if (auto ready = checkMigrationLocked(); !ready) {
            outcome = ready;
        } else {
            for (const auto type : lockChecks) {
                if (auto locked = checkLockedBy(session, type); !locked) {
                    outcome = locked;
                    break;
                }
            }
            if (outcome) {
                try {
                    outcome = applyLocked();
                } catch (const std::exception& e) {
                    outcome = fail(std::string("datastore operation failed: ") + e.what());
                }
            }
        }
        ++m_generation;
        refreshMigrationSnapshotLocked();
    }

    if (!outcome) {
        const auto abortErrors = abortAll();
        return fail(abortErrors.empty() ? outcome.error().message
                                        : std::format("{}; Abort delivery also failed: {}",
                                              outcome.error().message, abortErrors));
    }

    // The config-change notification is generated before the Done event, so
    // a subscription created by a Done callback does not receive it.
    if (notifyRunning && transaction.commitNotification) {
        for (const auto& change : transaction.changes) {
            if (change.info.datastore() == DatastoreType::Running && change.info.notifyDiff()) {
                try {
                    transaction.commitNotification(change.info, session);
                } catch (const std::exception&) {
                    // The change is already applied; a failing notification
                    // sink cannot undo it and must not fail the operation.
                }
            }
        }
    }
    for (const auto& change : transaction.changes) {
        // Done cannot veto: the change is already applied, so a failing Done
        // callback is not reported as an operation failure.
        [[maybe_unused]] auto delivered =
            deliverEvent(ChangeEvent::Done, change.info, change.subscriptions, nullptr);
    }
    return {};
}

std::optional<libyang::DataNode> Datastore::getConfig(
    DatastoreType type, const std::string& xpath) const
{
    std::lock_guard lock(m_mutex);
    auto selected = findSubtree(tree(type), xpath);
    if (!selected || xpath.empty() || xpath == "/") {
        return selected;
    }
    return selectWithAncestors(m_schema.context(), *selected);
}

std::optional<libyang::DataNode> Datastore::subtree(
    const std::optional<libyang::DataNode>& forest, const std::string& xpath) const
{
    return findSubtree(forest, xpath);
}

Result<std::optional<libyang::DataNode>> Datastore::getData(const std::string& xpath)
{
    std::lock_guard lock(m_mutex);
    try {
        std::optional<libyang::DataNode> root = duplicateTree(m_running);

        if (m_operational) {
            auto operational = duplicateTree(m_operational);
            if (!root) {
                root = std::move(operational);
            } else {
                root->mergeWithSiblings(std::move(*operational));
            }
        }
        ensureYangLibrary(root, m_schema.context());

        for (auto* plugin : m_plugins) {
            auto res = plugin->provideOperational(root, m_schema.context());
            if (!res) {
                return fail(std::format(
                    "operational data from {}: {}", plugin->name(), res.error().message));
            }
        }
        // Plugins may insert new top-level trees before the current root.
        if (root) {
            root = root->firstSibling();
        }

        if (xpath.empty() || xpath == "/") {
            return root;
        }
        auto selected = findSubtree(root, xpath);
        if (!selected) {
            return std::nullopt;
        }
        return selectWithAncestors(m_schema.context(), *selected);
    } catch (const std::exception& e) {
        return fail(std::string("cannot collect operational data: ") + e.what());
    }
}

Result<std::optional<libyang::DataNode>> Datastore::getOperational(const std::string& xpath)
{
    std::lock_guard lock(m_mutex);
    try {
        std::optional<libyang::DataNode> root = duplicateTree(m_operational);
        ensureYangLibrary(root, m_schema.context());

        for (auto* plugin : m_plugins) {
            auto res = plugin->provideOperational(root, m_schema.context());
            if (!res) {
                return fail(std::format(
                    "operational data from {}: {}", plugin->name(), res.error().message));
            }
        }
        // Plugins may insert new top-level trees before the current root.
        if (root) {
            root = root->firstSibling();
        }

        if (xpath.empty() || xpath == "/") {
            return root;
        }
        auto selected = findSubtree(root, xpath);
        if (!selected) {
            return std::nullopt;
        }
        return selectWithAncestors(m_schema.context(), *selected);
    } catch (const std::exception& e) {
        return fail(std::string("cannot collect operational data: ") + e.what());
    }
}

Result<> Datastore::applyEditForest(const libyang::DataNode& edit,
    std::optional<libyang::DataNode>& target,
    bool validate,
    bool configOnly)
{
    const auto validationOptions = configOnly ? libyang::ValidationOptions::NoState
                                              : static_cast<libyang::ValidationOptions>(0);
    // Mounted data below the edit validates against the operational
    // datastore's schema-mount ext-data.
    OperationalScope scope(m_operational);
    for (auto node : edit.siblings()) {
        auto res = applyEditNode(node, target);
        if (!res) {
            return res;
        }
    }

    if (validate && target) {
        markMountRootsExplicit(target);
        if (configOnly) {
            // Configuration edits validate without state.
            libyang::validateAll(target, validationOptions);
        } else {
            // Operational edits are sparse (pieces arrive from plugins/pushes);
            // validate only present modules so unrelated mandatory state (e.g.
            // yang-library content-id) is not required, while still rejecting
            // schema-invalid edits within the pushed data. Provision
            // the server-generated schema-mount/yang-library data
            // first: ietf-yang-library is a present module whenever
            // a mounted yang-library exists, and its mandatory
            // content-id/module-set-id must not fail the edit.
            if (auto provisioned = provisionSchemaMountOperational(m_schema.context(), target);
                !provisioned) {
                return std::unexpected(provisioned.error());
            }
            libyang::validateAll(target, libyang::ValidationOptions::Present);
        }
    }
    return {};
}

Result<> Datastore::applyEditNode(
    const libyang::DataNode& edit, std::optional<libyang::DataNode>& forest)
{
    try {
        const auto op = operationOf(edit);
        const auto path = edit.path();
        auto target = findSubtree(forest, path);

        if (op == "delete" || op == "remove") {
            if (!target) {
                if (op == "remove") {
                    return fail(std::format("cannot remove missing node {}", path));
                }
                return {};
            }
            // Deleting a list key leaf would leave a keyless list entry; delete
            // the list instance instead.
            while (target->schema().nodeType() == libyang::NodeType::Leaf
                && target->schema().asLeaf().isKey()) {
                auto owner = target->parent();
                if (!owner) {
                    break;
                }
                target = owner;
            }
            unlinkFromForest(*target, forest);
            return {};
        }

        if (op == "create" && target) {
            return fail(std::format("cannot create existing node {}", path));
        }

        if (op == "replace" && target) {
            unlinkFromForest(*target, forest);
            target.reset();
        }

        if (op == "merge" && target) {
            if (edit.isTerm() && target->isTerm()) {
                target->asTerm().changeValue(edit.asTerm().valueStr());
                return {};
            }
            for (auto child : edit.immediateChildren()) {
                auto res = applyEditNode(child, forest);
                if (!res) {
                    return res;
                }
            }
            return {};
        }

        auto duplicate = edit.duplicate(
            libyang::DuplicationOptions::Recursive | libyang::DuplicationOptions::NoMeta);
        if (!forest) {
            forest = std::move(duplicate);
            return {};
        }
        if (auto parent = edit.parent()) {
            auto targetParent = findSubtree(forest, parent->path());
            if (!targetParent) {
                return fail(std::format("parent node not found: {}", parent->path()));
            }
            targetParent->insertChild(std::move(duplicate));
        } else {
            forest->mergeWithSiblings(std::move(duplicate));
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::format("edit failed at {}: {}", edit.path(), e.what()));
    }
}

Result<> Datastore::editConfig(SessionId session, const libyang::DataNode& edit)
{
    Transaction transaction;
    std::optional<libyang::DataNode> next;
    {
        std::lock_guard lock(m_mutex);
        if (auto ready = checkMigrationLocked(); !ready) {
            return ready;
        }
        if (auto locked = checkLockedBy(session, DatastoreType::Candidate); !locked) {
            return locked;
        }
        if (!m_mountProvisioned) {
            if (auto provisioned = provisionMountOperationalLocked(); !provisioned) {
                return provisioned;
            }
        }
        if (auto provisioned = persistProvisionedLocked(); !provisioned) {
            return std::unexpected(provisioned.error());
        }
        const auto before = duplicateTree(m_candidate);
        next = duplicateTree(m_candidate);
        try {
            if (auto res = applyEditForest(edit, next, true, true); !res) {
                return res;
            }
        } catch (const std::exception& e) {
            return fail(std::string("edit-config failed: ") + e.what());
        }
        if (auto provisioned = persistProvisionedLocked(); !provisioned) {
            return std::unexpected(provisioned.error());
        }
        auto change = prepareChangeLocked(DatastoreType::Candidate, before, next);
        if (!change) {
            return std::unexpected(change.error());
        }
        std::vector<PreparedChange> changes;
        changes.push_back(std::move(*change));
        transaction = makeTransactionLocked(std::move(changes));
    }
    return runTransaction(
        std::move(transaction), session, {DatastoreType::Candidate},
        [this, &next]() -> Result<> {
            m_candidate = next;
            return {};
        },
        false);
}

Result<> Datastore::editData(SessionId session, const libyang::DataNode& edit)
{
    Transaction transaction;
    std::optional<libyang::DataNode> before;
    std::optional<libyang::DataNode> next;
    bool mountDataChanged = false;
    {
        std::lock_guard lock(m_mutex);
        if (auto ready = checkMigrationLocked(); !ready) {
            return ready;
        }
        if (auto locked = checkLockedBy(session, DatastoreType::Operational); !locked) {
            return locked;
        }
        if (!m_mountProvisioned) {
            if (auto provisioned = provisionMountOperationalLocked(); !provisioned) {
                return provisioned;
            }
        }
        if (auto provisioned = persistProvisionedLocked(); !provisioned) {
            return std::unexpected(provisioned.error());
        }
        before = duplicateTree(m_operational);
        next = duplicateTree(m_operational);
        try {
            if (auto res = applyEditForest(edit, next, true, false); !res) {
                return res;
            }
        } catch (const std::exception& e) {
            return fail(std::string("edit-data failed: ") + e.what());
        }
        // Auto-provisioned yang-library belongs in the new operational tree
        // so it is persisted (or discarded) with this edit.
        if (auto provisioned = applyProvisionedLocked(next); !provisioned) {
            return std::unexpected(provisioned.error());
        }
        // Schema-mount operational data is provisioned, not optional:
        // an edit that deletes schema-mounts or a mount instance's
        // yang-library gets it regenerated, never a fallback schema.
        if (auto provisioned = provisionSchemaMountOperational(m_schema.context(), next);
            !provisioned) {
            return std::unexpected(provisioned.error());
        }

        // A change of schema-mount operational data (schema-mounts or
        // any yang-library, top-level or below a mount instance)
        // invalidates mounted schema contexts. Defer migration to
        // tick() when mounted data exists so in-flight RPC trees are
        // not invalidated; otherwise rebuild now.
        mountDataChanged = printMountData(before) != printMountData(next);

        auto change = prepareChangeLocked(DatastoreType::Operational, before, next);
        if (!change) {
            return std::unexpected(change.error());
        }
        std::vector<PreparedChange> changes;
        changes.push_back(std::move(*change));
        transaction = makeTransactionLocked(std::move(changes));
    }
    return runTransaction(
        std::move(transaction), session, {DatastoreType::Operational},
        [this, &before, &next, mountDataChanged]() -> Result<> {
            auto restoreBefore = [this, &before]() {
                m_operational = before;
                splitOperationalModules();
            };
            if (mountDataChanged
                && (m_pendingMigration || hasMountedData(m_running) || hasMountedData(m_candidate)
                    || hasMountedData(m_startup))) {
                m_operational = next;
                splitOperationalModules();
                if (auto saved = saveOperationalLocked(); !saved) {
                    restoreBefore();
                    return saved;
                }
                m_pendingMigration = captureMigrationLocked();
                return {};
            }
            if (mountDataChanged) {
                if (auto rebuilt = createSharedMountContexts(m_schema.context(), next); !rebuilt) {
                    restoreBefore();
                    if (auto recreated =
                            createSharedMountContexts(m_schema.context(), m_operational);
                        !recreated) {
                        m_pendingMigration = captureMigrationLocked();
                        m_migrationFailed = true;
                        return fail(std::format(
                            "{}; restoring the previous mount contexts also failed: {}; migration pending, retry with Datastore::tick()",
                            rebuilt.error().message, recreated.error().message));
                    }
                    return rebuilt;
                }
                m_operational = next;
                splitOperationalModules();
                if (auto saved = saveOperationalLocked(); !saved) {
                    restoreBefore();
                    if (auto recreated =
                            createSharedMountContexts(m_schema.context(), m_operational);
                        !recreated) {
                        m_pendingMigration = captureMigrationLocked();
                        m_migrationFailed = true;
                        return fail(std::format(
                            "{}; restoring the previous mount contexts also failed: {}; migration pending, retry with Datastore::tick()",
                            saved.error().message, recreated.error().message));
                    }
                    return saved;
                }
                return {};
            }
            m_operational = next;
            splitOperationalModules();
            if (auto saved = saveOperationalLocked(); !saved) {
                restoreBefore();
                return saved;
            }
            return {};
        },
        false);
}

Result<> Datastore::writeTree(
    const std::optional<libyang::DataNode>& tree, const std::filesystem::path& path)
{
    try {
        std::filesystem::create_directories(path.parent_path());
        auto json = printTree(tree);
        if (json.empty()) {
            json = "{}\n";
        }
        const auto tmp = std::format("{}.tmp", path.string());
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            return fail(std::format("cannot open {} for writing", tmp));
        }
        out << json;
        if (!out) {
            return fail(std::format("cannot write {}", tmp));
        }
        out.close();
        std::filesystem::rename(tmp, path);
        return {};
    } catch (const std::exception& e) {
        return fail(std::format("cannot write {}: {}", path.string(), e.what()));
    }
}

Result<> Datastore::applyPluginsLocked(const std::optional<libyang::DataNode>& desired,
    const std::optional<libyang::DataNode>& previous,
    bool forceAll)
{
    // One diff for the whole operation: the plugins are only applied when
    // their roots actually changed, unless the caller forces a full
    // reconcile (schema-mount migration, where the kernel state may no
    // longer match any tree the datastore still holds).
    ModInfo info(DatastoreType::Running);
    info.data() = desired;
    if (auto diff = info.createDiffs(previous); !diff) {
        return diff;
    }

    std::vector<Plugin*> applied;
    for (auto* plugin : m_plugins) {
        bool needsApply = forceAll;
        if (!needsApply) {
            for (const auto& root : plugin->roots()) {
                auto changed = info.diffAt(m_schema.context(), root);
                if (!changed) {
                    return std::unexpected(changed.error());
                }
                if (*changed) {
                    needsApply = true;
                    break;
                }
            }
        }
        if (!needsApply) {
            continue;
        }
        auto res = plugin->apply(desired, previous);
        if (!res) {
            // The failing plugin may have applied part of the change.
            std::string message =
                std::format("plugin {} failed: {}", plugin->name(), res.error().message);
            if (auto undo = plugin->apply(previous, desired); !undo) {
                message = std::format(
                    "{}; rollback of failed plugin also failed: {}", message, undo.error().message);
            }
            for (auto it = applied.rbegin(); it != applied.rend(); ++it) {
                if (auto rolled = (*it)->apply(previous, desired); !rolled) {
                    message = std::format("{}; rollback of {} failed: {}", message, (*it)->name(),
                        rolled.error().message);
                }
            }
            return fail(message);
        }
        applied.push_back(plugin);
    }
    return {};
}

Result<> Datastore::reconcileLocked(const std::optional<libyang::DataNode>& desired,
    const std::optional<libyang::DataNode>& previous)
{
    return applyPluginsLocked(desired, previous, false);
}

Result<> Datastore::rollbackPending(SessionId notifySession,
    const std::vector<DatastoreType>& lockChecks,
    const std::function<Result<>()>& validateLocked)
{
    Transaction transaction;
    std::optional<libyang::DataNode> nextRunning;
    std::chrono::steady_clock::time_point deadline;
    std::optional<std::string> persistToken;
    std::optional<SessionId> owner;
    {
        std::lock_guard lock(m_mutex);
        if (auto ready = checkMigrationLocked(); !ready) {
            return ready;
        }
        if (!m_pendingCommit) {
            return fail("no confirmed commit is pending");
        }
        if (validateLocked) {
            if (auto valid = validateLocked(); !valid) {
                return valid;
            }
        }
        deadline = m_pendingCommit->deadline;
        persistToken = m_pendingCommit->persistToken;
        owner = m_pendingCommit->owner;
        nextRunning = duplicateTree(m_pendingCommit->previousRunning);

        std::vector<PreparedChange> changes;
        auto running = prepareChangeLocked(DatastoreType::Running, m_running, nextRunning);
        if (!running) {
            return std::unexpected(running.error());
        }
        changes.push_back(std::move(*running));
        auto candidate = prepareChangeLocked(DatastoreType::Candidate, m_candidate, nextRunning);
        if (!candidate) {
            return std::unexpected(candidate.error());
        }
        changes.push_back(std::move(*candidate));
        if (m_persistOnCommit) {
            auto startup = prepareChangeLocked(DatastoreType::Startup, m_startup, nextRunning);
            if (!startup) {
                return std::unexpected(startup.error());
            }
            changes.push_back(std::move(*startup));
        }
        transaction = makeTransactionLocked(std::move(changes));
    }
    return runTransaction(
        std::move(transaction), notifySession, lockChecks,
        [this, &nextRunning, deadline, &persistToken, &owner, &validateLocked]() -> Result<> {
            if (!m_pendingCommit) {
                return fail("no confirmed commit is pending");
            }
            if (m_pendingCommit->deadline != deadline
                || m_pendingCommit->persistToken != persistToken
                || m_pendingCommit->owner != owner) {
                return fail("the pending confirmed commit changed during rollback");
            }
            if (validateLocked) {
                if (auto valid = validateLocked(); !valid) {
                    return valid;
                }
            }
            // Reconcile and persist before installing anything: on failure
            // the running tree and the pending commit are retained, so the
            // rollback can be retried instead of diverging from the kernel.
            if (auto res = reconcileLocked(nextRunning, m_running); !res) {
                return res;
            }
            if (m_persistOnCommit) {
                if (auto written = writeTree(nextRunning, m_startupPath); !written) {
                    return written;
                }
            }
            m_running = nextRunning;
            m_candidate = duplicateTree(nextRunning);
            if (m_persistOnCommit) {
                m_startup = duplicateTree(nextRunning);
            }
            m_pendingCommit.reset();
            return {};
        },
        true);
}

Result<> Datastore::commit(SessionId session, const CommitOptions& options)
{
    auto checkPending = [&options, session](
                            const std::optional<PendingCommit>& pending) -> Result<> {
        if (pending) {
            if (pending->persistToken) {
                if (!options.persistId || *options.persistId != *pending->persistToken) {
                    return fail("persist-id does not match the pending confirmed commit");
                }
            } else {
                if (options.persistId) {
                    return fail("persist-id given but the pending commit is not persistent");
                }
                if (pending->owner && *pending->owner != session) {
                    return fail("the pending confirmed commit belongs to another session");
                }
            }
        } else if (options.persistId) {
            return fail("persist-id given without a pending confirmed commit");
        }
        return {};
    };

    Transaction transaction;
    std::optional<libyang::DataNode> candidateSnapshot;
    std::optional<libyang::DataNode> previousRunning;
    std::vector<DatastoreType> lockChecks{DatastoreType::Candidate, DatastoreType::Running};
    if (m_persistOnCommit) {
        lockChecks.push_back(DatastoreType::Startup);
    }
    {
        std::lock_guard lock(m_mutex);
        if (auto ready = checkMigrationLocked(); !ready) {
            return ready;
        }
        if (auto res = checkPending(m_pendingCommit); !res) {
            return res;
        }
        for (const auto type : lockChecks) {
            if (auto locked = checkLockedBy(session, type); !locked) {
                return locked;
            }
        }
        if (auto provisioned = persistProvisionedLocked(); !provisioned) {
            return std::unexpected(provisioned.error());
        }
        try {
            if (m_candidate) {
                OperationalScope scope(m_operational);
                markMountRootsExplicit(m_candidate);
                libyang::validateAll(m_candidate, libyang::ValidationOptions::NoState);
            }
        } catch (const std::exception& e) {
            return fail(std::string("commit failed: ") + e.what());
        }
        candidateSnapshot = duplicateTree(m_candidate);
        previousRunning = duplicateTree(m_running);

        std::vector<PreparedChange> changes;
        auto running = prepareChangeLocked(DatastoreType::Running, m_running, candidateSnapshot);
        if (!running) {
            return std::unexpected(running.error());
        }
        changes.push_back(std::move(*running));
        // An unconfirmed configuration must not survive a daemon restart, so
        // only a plain (confirming) commit persists into startup.
        if (m_persistOnCommit && !options.confirmed) {
            auto startup =
                prepareChangeLocked(DatastoreType::Startup, m_startup, candidateSnapshot);
            if (!startup) {
                return std::unexpected(startup.error());
            }
            changes.push_back(std::move(*startup));
        }
        transaction = makeTransactionLocked(std::move(changes));
    }

    return runTransaction(
        std::move(transaction), session, lockChecks,
        [this, session, &options, &checkPending, &candidateSnapshot,
            &previousRunning]() -> Result<> {
            if (auto res = checkPending(m_pendingCommit); !res) {
                return res;
            }
            if (auto res = reconcileLocked(candidateSnapshot, m_running); !res) {
                return res;
            }
            if (m_persistOnCommit && !options.confirmed) {
                if (auto written = writeTree(candidateSnapshot, m_startupPath); !written) {
                    // The plugins were already updated. Roll them back so the
                    // reported failure does not leave the commit in effect;
                    // the candidate and any pending confirmed commit are
                    // retained so the commit can be retried.
                    if (auto rolled = reconcileLocked(m_running, candidateSnapshot); !rolled) {
                        return fail(std::format(
                            "commit could not be persisted and rollback also failed: {}; {}",
                            written.error().message, rolled.error().message));
                    }
                    return written;
                }
            }
            m_running = duplicateTree(candidateSnapshot);
            if (options.confirmed) {
                const auto deadline =
                    std::chrono::steady_clock::now() + std::chrono::seconds(options.confirmTimeout);
                if (!m_pendingCommit) {
                    m_pendingCommit = PendingCommit{
                        .previousRunning = std::move(previousRunning),
                        .deadline = deadline,
                        .persistToken = options.persist,
                        .owner = options.persist ? std::nullopt : std::optional(session),
                    };
                } else {
                    // Extend the pending commit; the rollback point stays the
                    // configuration from before the first confirmed commit.
                    m_pendingCommit->deadline = deadline;
                    m_pendingCommit->persistToken = options.persist;
                    m_pendingCommit->owner =
                        options.persist ? std::nullopt : std::optional(session);
                }
            } else {
                // A plain commit confirms any pending one.
                m_pendingCommit.reset();
                if (m_persistOnCommit) {
                    m_startup = duplicateTree(candidateSnapshot);
                }
            }
            return {};
        },
        true);
}

Result<> Datastore::cancelCommit(SessionId session, const std::optional<std::string>& persistId)
{
    auto validate = [this, session, &persistId]() -> Result<> {
        if (!m_pendingCommit) {
            return fail("no confirmed commit is pending");
        }
        if (m_pendingCommit->persistToken) {
            if (!persistId || *persistId != *m_pendingCommit->persistToken) {
                return fail("persist-id does not match the pending confirmed commit");
            }
        } else if (m_pendingCommit->owner && *m_pendingCommit->owner != session) {
            return fail("the pending confirmed commit belongs to another session");
        }
        return {};
    };
    {
        std::lock_guard lock(m_mutex);
        if (auto valid = validate(); !valid) {
            return valid;
        }
    }
    return rollbackPending(session,
        m_persistOnCommit ? std::vector<DatastoreType>{DatastoreType::Startup}
                          : std::vector<DatastoreType>{},
        validate);
}

Result<bool> Datastore::tick()
{
    bool expired = false;
    {
        std::lock_guard lock(m_mutex);
        // Confirmed-commit expiry goes first: a migration that keeps failing
        // must not starve it. The migration snapshot is refreshed by the
        // rollback transaction, so it cannot resurrect the confirmed config.
        expired = !m_migrationFailed && m_pendingCommit
            && std::chrono::steady_clock::now() >= m_pendingCommit->deadline;
    }
    if (expired) {
        auto validate = [this]() -> Result<> {
            if (!m_pendingCommit || std::chrono::steady_clock::now() < m_pendingCommit->deadline) {
                return fail("no confirmed commit has expired");
            }
            return {};
        };
        if (auto res = rollbackPending(0, {}, validate); !res) {
            return std::unexpected(res.error());
        }
        return true;
    }

    std::lock_guard lock(m_mutex);
    if (m_pendingMigration) {
        if (auto migrated = migratePendingLocked(); !migrated) {
            return std::unexpected(migrated.error());
        }
        return true;
    }
    if (m_migrationFailed) {
        return false;
    }
    auto provisioned = persistProvisionedLocked();
    if (!provisioned) {
        return std::unexpected(provisioned.error());
    }
    return *provisioned;
}

bool Datastore::hasPendingMountMigration() const
{
    std::lock_guard lock(m_mutex);
    return m_pendingMigration.has_value();
}

Datastore::PendingMigration Datastore::captureMigrationLocked() const
{
    PendingMigration pending;
    pending.operational = printTree(m_operational);
    pending.running = printTree(m_running);
    pending.candidate = printTree(m_candidate);
    pending.startup = printTree(m_startup);
    if (m_pendingCommit) {
        pending.hasPendingCommit = true;
        pending.pendingPreviousRunning = printTree(m_pendingCommit->previousRunning);
        pending.pendingDeadline = m_pendingCommit->deadline;
        pending.pendingPersistToken = m_pendingCommit->persistToken;
        pending.pendingOwner = m_pendingCommit->owner;
    }
    return pending;
}

void Datastore::refreshMigrationSnapshotLocked()
{
    if (m_pendingMigration && !m_migrationFailed) {
        m_pendingMigration = captureMigrationLocked();
    }
}

Result<> Datastore::migratePendingLocked()
{
    // Retain the pending record until the migration succeeds: it is the only
    // copy of the data once trees referencing the old mounted contexts are
    // dropped, and a failed attempt must be retryable from it.
    const auto pending = *m_pendingMigration;
    auto failMigration = [this](const std::string& message) {
        m_migrationFailed = true;
        ++m_generation;
        return fail(std::format(
            "schema-mount context migration failed: {}; pending migration retained for retry",
            message));
    };

    m_operationalModules.clear();
    m_operational.reset();
    m_running.reset();
    m_candidate.reset();
    m_startup.reset();
    m_pendingCommit.reset();

    try {
        // Rebuild operational data first, exactly like a restart:
        // provisioned schema-mounts in scope and shared contexts
        // created before the operational forest (which carries
        // yang-library below mount instances) is parsed. There is
        // no inline fallback.
        std::optional<libyang::DataNode> mountData;
        if (auto provisioned = provisionSchemaMountOperational(m_schema.context(), mountData);
            !provisioned) {
            return failMigration(provisioned.error().message);
        }
        if (auto created = createSharedMountContexts(m_schema.context(), mountData); !created) {
            return failMigration(created.error().message);
        }
        if (!pending.operational.empty()) {
            OperationalScope scope(mountData);
            m_operational =
                m_schema.context().parseData(pending.operational, libyang::DataFormat::JSON,
                    libyang::ParseOptions::ParseOnly, libyang::ValidationOptions::NoState);
        }
        if (auto provisioned = provisionSchemaMountOperational(m_schema.context(), m_operational);
            !provisioned) {
            return failMigration(provisioned.error().message);
        }
        // Shared contexts from the real operational data, as in
        // loadOperational: a yang-library that does not describe a
        // loadable schema fails the migration, pending retained.
        if (auto created = createSharedMountContexts(m_schema.context(), m_operational); !created) {
            return failMigration(created.error().message);
        }
        m_mountProvisioned = true;

        OperationalScope scope(m_operational);
        auto parseConfig = [this](const std::string& json) -> std::optional<libyang::DataNode> {
            if (json.empty()) {
                return std::nullopt;
            }
            // ParseOnly + normalize + validate, as loadStartup.
            auto parsed = m_schema.context().parseData(json, libyang::DataFormat::JSON,
                libyang::ParseOptions::ParseOnly, libyang::ValidationOptions::NoState);
            markMountRootsExplicit(parsed);
            libyang::validateAll(parsed, libyang::ValidationOptions::NoState);
            return parsed;
        };

        auto running = parseConfig(pending.running);
        auto candidate = parseConfig(pending.candidate);
        auto startup = parseConfig(pending.startup);
        auto pendingPrevious = parseConfig(pending.pendingPreviousRunning);

        m_running = std::move(running);
        m_candidate = std::move(candidate);
        m_startup = std::move(startup);
        if (pending.hasPendingCommit) {
            m_pendingCommit = PendingCommit{
                .previousRunning = std::move(pendingPrevious),
                .deadline = pending.pendingDeadline,
                .persistToken = pending.pendingPersistToken,
                .owner = pending.pendingOwner,
            };
        }
        splitOperationalModules();

        if (m_persistOnCommit) {
            if (auto saved = writeTree(m_startup, m_startupPath); !saved) {
                return failMigration(saved.error().message);
            }
        }
        if (auto saved = saveOperationalLocked(); !saved) {
            return failMigration(saved.error().message);
        }
        // The mounted schema changed under the running configuration, so
        // reconcile the kernel with the migrated tree in full.
        if (auto reconciled = applyPluginsLocked(m_running, std::nullopt, true); !reconciled) {
            return failMigration(
                std::format("reconcile after migration failed: {}", reconciled.error().message));
        }
    } catch (const std::exception& e) {
        return failMigration(e.what());
    }

    m_pendingMigration.reset();
    m_migrationFailed = false;
    ++m_generation;
    return {};
}

Result<> Datastore::sessionClosed(SessionId session)
{
    {
        std::lock_guard lock(m_mutex);
        for (auto& owner : m_locks) {
            if (owner && *owner == session) {
                owner.reset();
            }
        }
        if (!m_pendingCommit || !m_pendingCommit->owner || *m_pendingCommit->owner != session) {
            return {};
        }
        if (m_migrationFailed) {
            // The pending commit is retained in the migration snapshot and
            // expires after the migration completes.
            return {};
        }
    }
    auto validate = [this, session]() -> Result<> {
        if (!m_pendingCommit || !m_pendingCommit->owner || *m_pendingCommit->owner != session) {
            return fail("no confirmed commit is owned by the closed session");
        }
        return {};
    };
    return rollbackPending(session, {}, validate);
}

bool Datastore::hasPendingConfirmedCommit() const
{
    std::lock_guard lock(m_mutex);
    return m_pendingCommit.has_value();
}

Result<> Datastore::discard(SessionId session)
{
    Transaction transaction;
    std::optional<libyang::DataNode> next;
    {
        std::lock_guard lock(m_mutex);
        if (auto ready = checkMigrationLocked(); !ready) {
            return ready;
        }
        if (auto locked = checkLockedBy(session, DatastoreType::Candidate); !locked) {
            return locked;
        }
        next = duplicateTree(m_running);
        auto change = prepareChangeLocked(DatastoreType::Candidate, m_candidate, next);
        if (!change) {
            return std::unexpected(change.error());
        }
        std::vector<PreparedChange> changes;
        changes.push_back(std::move(*change));
        transaction = makeTransactionLocked(std::move(changes));
    }
    return runTransaction(
        std::move(transaction), session, {DatastoreType::Candidate},
        [this, &next]() -> Result<> {
            m_candidate = next;
            return {};
        },
        false);
}

Result<> Datastore::validate(DatastoreType type)
{
    std::lock_guard lock(m_mutex);
    try {
        auto& t = tree(type);
        if (t) {
            OperationalScope scope(m_operational);
            markMountRootsExplicit(t);
            libyang::validateAll(t,
                type == DatastoreType::Operational ? static_cast<libyang::ValidationOptions>(0)
                                                   : libyang::ValidationOptions::NoState);
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("validation failed: ") + e.what());
    }
}

Result<> Datastore::copyConfig(SessionId session, DatastoreType from, DatastoreType to)
{
    Transaction transaction;
    std::optional<libyang::DataNode> before;
    std::optional<libyang::DataNode> next;
    std::vector<DatastoreType> lockChecks{to};
    if (to == DatastoreType::Running && m_persistOnCommit) {
        lockChecks.push_back(DatastoreType::Startup);
    }
    {
        std::lock_guard lock(m_mutex);
        if (auto ready = checkMigrationLocked(); !ready) {
            return ready;
        }
        for (const auto type : lockChecks) {
            if (auto locked = checkLockedBy(session, type); !locked) {
                return locked;
            }
        }
        if (to == DatastoreType::Running && m_pendingCommit) {
            return fail("copy-config to running is refused while a confirmed commit is pending");
        }
        if (auto provisioned = persistProvisionedLocked(); !provisioned) {
            return std::unexpected(provisioned.error());
        }
        before = duplicateTree(tree(to));
        next = duplicateTree(tree(from));
        try {
            if (next) {
                OperationalScope scope(to == DatastoreType::Operational ? next : m_operational);
                markMountRootsExplicit(next);
                libyang::validateAll(next,
                    to == DatastoreType::Operational ? static_cast<libyang::ValidationOptions>(0)
                                                     : libyang::ValidationOptions::NoState);
            }
        } catch (const std::exception& e) {
            return fail(std::string("copy-config failed: ") + e.what());
        }
        std::vector<PreparedChange> changes;
        auto change = prepareChangeLocked(to, before, next);
        if (!change) {
            return std::unexpected(change.error());
        }
        changes.push_back(std::move(*change));
        if (to == DatastoreType::Running && m_persistOnCommit) {
            auto startup = prepareChangeLocked(DatastoreType::Startup, m_startup, next);
            if (!startup) {
                return std::unexpected(startup.error());
            }
            changes.push_back(std::move(*startup));
        }
        transaction = makeTransactionLocked(std::move(changes));
    }
    // Candidate/startup/operational targets do not change the kernel (a
    // candidate copy reconciles when it is committed); a running target
    // reconciles through the plugins like a commit.
    return runTransaction(
        std::move(transaction), session, lockChecks,
        [this, to, &before, &next]() -> Result<> {
            if (to == DatastoreType::Running) {
                if (m_pendingCommit) {
                    return fail(
                        "copy-config to running is refused while a confirmed commit is pending");
                }
                if (auto res = reconcileLocked(next, m_running); !res) {
                    return res;
                }
                if (m_persistOnCommit) {
                    if (auto written = writeTree(next, m_startupPath); !written) {
                        if (auto rolled = reconcileLocked(m_running, next); !rolled) {
                            return fail(std::format(
                                "copy-config could not be persisted and rollback also failed: {}; {}",
                                written.error().message, rolled.error().message));
                        }
                        return written;
                    }
                }
                m_running = next;
                if (m_persistOnCommit) {
                    m_startup = duplicateTree(next);
                }
                return {};
            }
            tree(to) = next;
            if (to == DatastoreType::Operational) {
                // Schema-mount operational data is provisioned into
                // the copy; a change to it rebuilds the shared
                // contexts now, or defers to tick() migration when
                // mounted configuration exists.
                if (auto provisioned =
                        provisionSchemaMountOperational(m_schema.context(), m_operational);
                    !provisioned) {
                    tree(to) = before;
                    splitOperationalModules();
                    return std::unexpected(provisioned.error());
                }
                splitOperationalModules();
                if (auto saved = saveOperationalLocked(); !saved) {
                    tree(to) = before;
                    splitOperationalModules();
                    return saved;
                }
                if (printMountData(before) != printMountData(m_operational)) {
                    if (m_pendingMigration || hasMountedData(m_running)
                        || hasMountedData(m_candidate) || hasMountedData(m_startup)) {
                        m_pendingMigration = captureMigrationLocked();
                    } else {
                        if (auto created =
                                createSharedMountContexts(m_schema.context(), m_operational);
                            !created) {
                            m_pendingMigration = captureMigrationLocked();
                            m_migrationFailed = true;
                            return fail(created.error().message
                                + "; migration pending, retry with Datastore::tick()");
                        }
                        m_mountProvisioned = true;
                    }
                }
            }
            if (to == DatastoreType::Startup) {
                if (auto written = writeTree(next, m_startupPath); !written) {
                    tree(to) = before;
                    return written;
                }
            }
            return {};
        },
        to == DatastoreType::Running);
}

Result<> Datastore::deleteConfig(SessionId session, DatastoreType type)
{
    // RFC 6241 section 7.4: "The running configuration datastore
    // cannot be deleted." The ietf-netconf YANG only models startup
    // (and url, whose feature is not advertised) as a delete-config
    // target; candidate is accepted here for the core API and for a
    // handler that ever receives it, operational never is.
    if (type == DatastoreType::Running) {
        return fail("delete-config: the running datastore cannot be deleted");
    }
    if (type == DatastoreType::Operational) {
        return fail("delete-config: the operational datastore is not a configuration datastore");
    }
    Transaction transaction;
    std::optional<libyang::DataNode> before;
    {
        std::lock_guard lock(m_mutex);
        if (auto ready = checkMigrationLocked(); !ready) {
            return ready;
        }
        if (auto locked = checkLockedBy(session, type); !locked) {
            return locked;
        }
        before = duplicateTree(tree(type));
        std::vector<PreparedChange> changes;
        auto change = prepareChangeLocked(type, before, std::nullopt);
        if (!change) {
            return std::unexpected(change.error());
        }
        changes.push_back(std::move(*change));
        transaction = makeTransactionLocked(std::move(changes));
    }
    // No plugin reconcile: neither target is the applied
    // configuration. A startup deletion is observed at the next
    // loadStartup/copy-config from startup; a candidate deletion is
    // observed at the next commit.
    return runTransaction(
        std::move(transaction), session, {type},
        [this, type, &before]() -> Result<> {
            tree(type).reset();
            if (type == DatastoreType::Startup) {
                std::error_code error;
                std::filesystem::remove(m_startupPath, error);
                if (error) {
                    tree(type) = before;
                    return fail(std::format(
                        "delete-config: cannot remove the startup datastore file {}: {}",
                        m_startupPath.string(), error.message()));
                }
            }
            return {};
        },
        false);
}

} // namespace stelleri
