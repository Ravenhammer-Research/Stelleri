#include "core/Datastore.hpp"

#include "core/ModInfo.hpp"
#include "core/SchemaMount.hpp"
#include "core/YangLibrary.hpp"

#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/Module.hpp>
#include <libyang-cpp/Utils.hpp>

#include <algorithm>
#include <fstream>
#include <set>
#include <iterator>
#include <sstream>
#include <utility>

namespace stelleri {

namespace {

std::optional<libyang::DataNode> findSubtree(const std::optional<libyang::DataNode>& forest, const std::string& xpath)
{
    if (!forest) {
        return std::nullopt;
    }
    if (xpath.empty() || xpath == "/") {
        return forest;
    }
    return forest->findPath(xpath);
}

/// Build a detached tree containing only `node`, its keys and its ancestors.
/// Selecting a node with lyd_find_path would otherwise drag in every sibling
/// when the reply is printed.
std::optional<libyang::DataNode> selectWithAncestors(libyang::Context& ctx, const libyang::DataNode& node)
{
    try {
        libyang::DataNode skeleton = node.isTerm()
            ? ctx.newPath(node.path(), node.asTerm().valueStr())
            : ctx.newPath(node.path());
        if (!node.isTerm()) {
            // lyd_merge() only merges top-level subtrees, so copy the children
            // into the matching node of the fresh ancestor chain.
            auto target = skeleton.findPath(node.path());
            if (!target) {
                return std::nullopt;
            }
            for (auto child : node.immediateChildren()) {
                target->insertChild(child.duplicate(libyang::DuplicationOptions::Recursive));
            }
        }
        return skeleton.firstSibling();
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
            for (auto node : sibling.childrenDfs()) {
                const auto path = node.path();
                if (path.find("/vrf-root/") != std::string::npos
                    || path.find("/vsi-root/") != std::string::npos
                    || path.find("/vv-root/") != std::string::npos) {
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
    return tree->printStr(libyang::DataFormat::JSON, libyang::PrintFlags::Siblings)
        .value_or(std::string{});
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

} // namespace

const char* toString(DatastoreType type)
{
    switch (type) {
    case DatastoreType::Running:
        return "running";
    case DatastoreType::Candidate:
        return "candidate";
    case DatastoreType::Startup:
        return "startup";
    case DatastoreType::Operational:
        return "operational";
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
    , m_operationalPath(operationalPath.empty()
              ? m_startupPath.parent_path() / "operational.json"
              : std::move(operationalPath))
    , m_persistOnCommit(persistOnCommit)
{
}

std::size_t Datastore::index(DatastoreType type) const
{
    return static_cast<std::size_t>(type);
}

std::optional<libyang::DataNode>& Datastore::tree(DatastoreType type)
{
    switch (type) {
    case DatastoreType::Running:
        return m_running;
    case DatastoreType::Candidate:
        return m_candidate;
    case DatastoreType::Startup:
        return m_startup;
    case DatastoreType::Operational:
        return m_operational;
    }
    return m_running;
}

const std::optional<libyang::DataNode>& Datastore::tree(DatastoreType type) const
{
    switch (type) {
    case DatastoreType::Running:
        return m_running;
    case DatastoreType::Candidate:
        return m_candidate;
    case DatastoreType::Startup:
        return m_startup;
    case DatastoreType::Operational:
        return m_operational;
    }
    return m_running;
}

Result<> Datastore::loadStartup()
{
    std::lock_guard lock(m_mutex);
    try {
        if (std::filesystem::exists(m_startupPath)) {
            std::ifstream in(m_startupPath);
            std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if (!data.empty() && data.find_first_not_of(" \t\r\n") != std::string::npos) {
                OperationalScope scope(m_operational);
                auto parsed = m_schema.context().parseData(data,
                    libyang::DataFormat::JSON,
                    libyang::ParseOptions::Strict,
                    libyang::ValidationOptions::NoState);
                if (parsed) {
                    m_startup = std::move(parsed);
                }
            }
        }
        auto running = m_startup
            ? std::optional(m_startup->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;
        auto candidate = running
            ? std::optional(running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;
        // Apply the loaded configuration to the kernel now: at boot nothing
        // else commits, so without this the startup datastore would be
        // reported running/operational but never actually configured.
        // Plugins whose roots are absent from the tree are not applied.
        if (running) {
            if (auto applied = reconcileLocked(running, std::nullopt); !applied) {
                m_startup.reset();
                return fail("cannot apply the startup configuration: " + applied.error().message);
            }
        }
        m_running = std::move(running);
        m_candidate = std::move(candidate);
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot load startup datastore: ") + e.what());
    }
}

Result<> Datastore::saveStartup(SessionId session)
{
    std::lock_guard lock(m_mutex);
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

std::optional<libyang::DataNode> Datastore::consolidateOperational() const
{
    std::vector<std::string> modules;
    modules.reserve(m_operationalModules.size());
    for (const auto& [module, tree] : m_operationalModules) {
        [[maybe_unused]] const auto& moduleTree = tree;
        modules.push_back(module);
    }

    auto ordered = dependencyOrder(m_schema.context(), modules);
    if (!ordered) {
        // Fall back to deterministic name order; callers expect a best-effort view.
        ordered = modules;
        std::sort(ordered->begin(), ordered->end());
    }

    std::optional<libyang::DataNode> result;
    for (const auto& module : *ordered) {
        const auto it = m_operationalModules.find(module);
        if (it == m_operationalModules.end()) {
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
    try {
        if (!std::filesystem::exists(m_operationalPath)) {
            return {};
        }

        m_operationalModules.clear();
        if (std::filesystem::is_directory(m_operationalPath)) {
            std::vector<std::filesystem::path> files;
            for (const auto& entry : std::filesystem::directory_iterator(m_operationalPath)) {
                if (entry.is_regular_file() && entry.path().extension() == ".json") {
                    files.push_back(entry.path());
                }
            }
            std::sort(files.begin(), files.end());
            for (const auto& path : files) {
                std::ifstream in(path);
                std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
                if (data.empty() || data.find_first_not_of(" \t\r\n") == std::string::npos) {
                    continue;
                }
                // Operational data contains state nodes, so validation is skipped.
                auto parsed = m_schema.context().parseData(data,
                    libyang::DataFormat::JSON,
                    libyang::ParseOptions::ParseOnly,
                    libyang::ValidationOptions::NoState);
                if (!parsed) {
                    continue;
                }
                for (auto sibling : parsed->siblings()) {
                    const auto module = sibling.schema().module().name();
                    auto duplicate = sibling.duplicate(libyang::DuplicationOptions::Recursive);
                    if (auto it = m_operationalModules.find(module); it != m_operationalModules.end()) {
                        it->second.mergeWithSiblings(std::move(duplicate));
                    } else {
                        m_operationalModules.emplace(module, duplicate);
                    }
                }
            }
        } else {
            // Legacy single-file operational datastore.
            std::ifstream in(m_operationalPath);
            std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if (!data.empty() && data.find_first_not_of(" \t\r\n") != std::string::npos) {
                auto parsed = m_schema.context().parseData(data,
                    libyang::DataFormat::JSON,
                    libyang::ParseOptions::ParseOnly,
                    libyang::ValidationOptions::NoState);
                if (parsed) {
                    m_operational = std::move(parsed);
                    splitOperationalModules();
                }
            }
        }
        m_operational = consolidateOperational();
        return createSharedMountContexts(m_schema.context(), m_operational);
    } catch (const std::exception& e) {
        return fail(std::string("cannot load operational datastore: ") + e.what());
    }
}

Result<> Datastore::saveOperationalLocked()
{
    std::filesystem::create_directories(m_operationalPath);
    std::set<std::string> expected;
    for (const auto& [module, tree] : m_operationalModules) {
        const auto filename = module + ".json";
        expected.insert(filename);
        auto duplicate = tree.duplicateWithSiblings(libyang::DuplicationOptions::Recursive);
        if (auto res = writeTree(std::optional(std::move(duplicate)), m_operationalPath / filename); !res) {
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
    return saveOperationalLocked();
}

Result<> Datastore::lock(SessionId session, DatastoreType type)
{
    std::lock_guard lock(m_mutex);
    auto& owner = m_locks[index(type)];
    if (owner && *owner != session) {
        return fail(std::string("datastore ") + toString(type) + " is locked by another session");
    }
    owner = session;
    return {};
}

Result<> Datastore::unlock(SessionId session, DatastoreType type)
{
    std::lock_guard lock(m_mutex);
    auto& owner = m_locks[index(type)];
    if (!owner || *owner != session) {
        return fail(std::string("datastore ") + toString(type) + " is not locked by this session");
    }
    owner.reset();
    return {};
}

std::optional<SessionId> Datastore::lockOwner(DatastoreType type) const
{
    std::lock_guard lock(m_mutex);
    return m_locks[index(type)];
}

Result<> Datastore::checkLockedBy(SessionId session, DatastoreType type) const
{
    const auto& owner = m_locks[index(type)];
    if (owner && *owner != session) {
        return fail(std::string("datastore ") + toString(type) + " is locked by another session");
    }
    return {};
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
        return fail("module '" + module + "' is not loaded");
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
            return fail("XPath '" + *xpath + "' does not select any data of module '" + module + "'");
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
        [subscriptionId](const ChangeSubscriptionEntry& entry) { return entry.id == subscriptionId; });
    if (it == m_changeSubscriptions.end()) {
        return fail("change subscription " + std::to_string(subscriptionId) + " does not exist");
    }
    m_changeSubscriptions.erase(it);
    return {};
}

void Datastore::setCommitNotification(CommitNotification notification)
{
    std::lock_guard lock(m_mutex);
    m_commitNotification = std::move(notification);
}

std::vector<Datastore::ChangeSubscriptionEntry> Datastore::matchingSubscriptions(const ModInfo& info) const
{
    std::vector<ChangeSubscriptionEntry> result;
    for (const auto& entry : m_changeSubscriptions) {
        if (entry.datastore != info.datastore() || !info.contains(entry.module)) {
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
            } catch (const std::exception&) {
                continue;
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
        case ChangeEvent::Done:
            break;
        }
        if (event == ChangeEvent::Abort && delivered
            && std::find(delivered->begin(), delivered->end(), entry.id) == delivered->end()) {
            // The subscriber did not successfully process Change.
            continue;
        }

        auto res = entry.callback(event, info);
        if (!res) {
            return res;
        }
        if (event == ChangeEvent::Change && delivered) {
            delivered->push_back(entry.id);
        }
    }
    return {};
}

std::optional<libyang::DataNode> Datastore::getConfig(DatastoreType type, const std::string& xpath) const
{
    std::lock_guard lock(m_mutex);
    auto selected = findSubtree(tree(type), xpath);
    if (!selected || xpath.empty() || xpath == "/") {
        return selected;
    }
    return selectWithAncestors(m_schema.context(), *selected);
}

std::string Datastore::printConfig(DatastoreType type, libyang::DataFormat format) const
{
    std::lock_guard lock(m_mutex);
    const auto& t = tree(type);
    if (!t) {
        return {};
    }
    return t->printStr(format, libyang::PrintFlags::WithDefaultsAll | libyang::PrintFlags::Siblings)
        .value_or(std::string{});
}

std::optional<libyang::DataNode> Datastore::subtree(const std::optional<libyang::DataNode>& forest, const std::string& xpath) const
{
    return findSubtree(forest, xpath);
}

Result<std::optional<libyang::DataNode>> Datastore::getData(const std::string& xpath)
{
    std::lock_guard lock(m_mutex);
    try {
        std::optional<libyang::DataNode> root = m_running
            ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;

        if (m_operational) {
            auto operational = m_operational->duplicateWithSiblings(libyang::DuplicationOptions::Recursive);
            if (!root) {
                root = std::move(operational);
            } else {
                root->mergeWithSiblings(std::move(operational));
            }
        }
        ensureYangLibrary(root, m_schema.context());

        for (auto* plugin : m_plugins) {
            auto res = plugin->provideOperational(root, m_schema.context());
            if (!res) {
                return fail("operational data from " + plugin->name() + ": " + res.error().message);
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
        std::optional<libyang::DataNode> root = m_operational
            ? std::optional(m_operational->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;
        ensureYangLibrary(root, m_schema.context());

        for (auto* plugin : m_plugins) {
            auto res = plugin->provideOperational(root, m_schema.context());
            if (!res) {
                return fail("operational data from " + plugin->name() + ": " + res.error().message);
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

Result<> Datastore::applyEditForest(const std::string& xml,
    std::optional<libyang::DataNode>& target,
    bool validate,
    bool configOnly)
{
    auto parseOptions = libyang::ParseOptions::Opaque | libyang::ParseOptions::ParseOnly;
    const auto validationOptions = configOnly
        ? libyang::ValidationOptions::NoState
        : static_cast<libyang::ValidationOptions>(0);
    if (configOnly) {
        parseOptions = parseOptions | libyang::ParseOptions::NoState;
    }
    OperationalScope scope(m_operational);
    auto edit = m_schema.context().parseData(xml,
        libyang::DataFormat::XML,
        parseOptions,
        validationOptions);
    if (!edit) {
        return fail("edit payload is empty");
    }

    for (auto node : edit->siblings()) {
        auto res = applyEditNode(node, target);
        if (!res) {
            return res;
        }
    }

    if (validate && target && configOnly) {
        libyang::validateAll(target, validationOptions);
    }
    return {};
}

Result<> Datastore::applyEditNode(const libyang::DataNode& edit, std::optional<libyang::DataNode>& forest)
{
    try {
        const auto op = operationOf(edit);
        const auto path = edit.path();
        auto target = findSubtree(forest, path);

        if (op == "delete" || op == "remove") {
            if (!target) {
                if (op == "remove") {
                    return fail("cannot remove missing node " + path);
                }
                return {};
            }
            // Deleting a list key leaf would leave a keyless list entry; delete
            // the list instance instead.
            while (target->isTerm() && target->schema().asLeaf().isKey()) {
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
            return fail("cannot create existing node " + path);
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

        auto duplicate = edit.duplicate(libyang::DuplicationOptions::Recursive
            | libyang::DuplicationOptions::NoMeta);
        if (!forest) {
            forest = std::move(duplicate);
            return {};
        }
        if (auto parent = edit.parent()) {
            auto targetParent = findSubtree(forest, parent->path());
            if (!targetParent) {
                return fail("parent node not found: " + parent->path());
            }
            targetParent->insertChild(std::move(duplicate));
        } else {
            forest->mergeWithSiblings(std::move(duplicate));
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("edit failed at ") + edit.path() + ": " + e.what());
    }
}

Result<> Datastore::editConfig(SessionId session, const std::string& xml)
{
    std::lock_guard lock(m_mutex);
    auto locked = checkLockedBy(session, DatastoreType::Candidate);
    if (!locked) {
        return locked;
    }
    // A failed edit must not leave the candidate modified: validate first and
    // restore the previous candidate on error.
    auto before = m_candidate
        ? std::optional(m_candidate->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    try {
        auto res = applyEditForest(xml, m_candidate, true, true);
        if (!res) {
            m_candidate = std::move(before);
            return res;
        }
        ++m_generation;
        return res;
    } catch (const std::exception& e) {
        m_candidate = std::move(before);
        return fail(std::string("edit-config failed: ") + e.what());
    }
}

Result<> Datastore::editConfig(SessionId session, const libyang::DataNode& edit)
{
    std::lock_guard lock(m_mutex);
    auto locked = checkLockedBy(session, DatastoreType::Candidate);
    if (!locked) {
        return locked;
    }
    auto before = m_candidate
        ? std::optional(m_candidate->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    try {
        for (auto node : edit.siblings()) {
            auto res = applyEditNode(node, m_candidate);
            if (!res) {
                m_candidate = std::move(before);
                return res;
            }
        }
        ++m_generation;
        return {};
    } catch (const std::exception& e) {
        m_candidate = std::move(before);
        return fail(std::string("edit-config failed: ") + e.what());
    }
}

Result<> Datastore::editData(SessionId session, const std::string& xml)
{
    std::lock_guard lock(m_mutex);
    auto locked = checkLockedBy(session, DatastoreType::Operational);
    if (!locked) {
        return locked;
    }
    try {
        auto before = m_operational
            ? std::optional(m_operational->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;

        auto res = applyEditForest(xml, m_operational, true, false);
        if (!res) {
            m_operational = before;
            return res;
        }
        ++m_generation;

        // A change of schema-mount operational data invalidates mounted schema
        // contexts. Defer migration to tick() when mounted data exists so
        // in-flight RPC trees are not invalidated; otherwise rebuild now.
        const bool mountDataChanged
            = printTree(subtree(before, "/ietf-yang-schema-mount:schema-mounts"))
                  != printTree(subtree(m_operational, "/ietf-yang-schema-mount:schema-mounts"))
            || printTree(subtree(before, "/ietf-yang-library:yang-library"))
                != printTree(subtree(m_operational, "/ietf-yang-library:yang-library"));
        if (mountDataChanged) {
            if (hasMountedData(m_running) || hasMountedData(m_candidate) || hasMountedData(m_startup)) {
                // The RPC tree may still reference the old mounted contexts,
                // so migrate between RPCs (Datastore::tick).
                m_pendingMigration = PendingMigration{
                    .operational = printTree(m_operational),
                    .running = printTree(m_running),
                    .candidate = printTree(m_candidate),
                    .startup = printTree(m_startup),
                };
                splitOperationalModules();
                auto saved = saveOperationalLocked();
                if (!saved) {
                    m_pendingMigration.reset();
                    m_operational = before;
                    splitOperationalModules();
                    return saved;
                }
                return {};
            }
            destroySharedMountContexts(m_schema.context());
            if (auto rebuilt = createSharedMountContexts(m_schema.context(), m_operational); !rebuilt) {
                m_operational = before;
                splitOperationalModules();
                return rebuilt;
            }
        }

        splitOperationalModules();
        auto saved = saveOperationalLocked();
        if (!saved) {
            m_operational = before;
            splitOperationalModules();
            return saved;
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("edit-data failed: ") + e.what());
    }
}

Result<> Datastore::persistRunningLocked()
{
    auto before = m_startup
        ? std::optional(m_startup->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    m_startup = m_running
        ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    auto written = writeTree(m_startup, m_startupPath);
    if (!written) {
        m_startup = std::move(before);
        return written;
    }
    return {};
}

Result<> Datastore::writeTree(const std::optional<libyang::DataNode>& tree, const std::filesystem::path& path)
{
    try {
        std::filesystem::create_directories(path.parent_path());
        auto json = printTree(tree);
        if (json.empty()) {
            json = "{}\n";
        }
        const auto tmp = path.string() + ".tmp";
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            return fail("cannot open " + tmp + " for writing");
        }
        out << json;
        if (!out) {
            return fail("cannot write " + tmp);
        }
        out.close();
        std::filesystem::rename(tmp, path);
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot write ") + path.string() + ": " + e.what());
    }
}

Result<> Datastore::reconcileLocked(const std::optional<libyang::DataNode>& desired,
    const std::optional<libyang::DataNode>& previous)
{
    // One diff for the whole operation: the plugins are only applied when
    // their roots actually changed.
    ModInfo info(DatastoreType::Running);
    info.data() = desired;
    if (auto diff = info.createDiffs(previous); !diff) {
        return diff;
    }

    std::vector<Plugin*> applied;
    for (auto* plugin : m_plugins) {
        bool needsApply = false;
        for (const auto& root : plugin->roots()) {
            if (info.diffAt(root)) {
                needsApply = true;
                break;
            }
        }
        if (!needsApply) {
            continue;
        }
        auto res = plugin->apply(desired, previous);
        if (!res) {
            // The failing plugin may have applied part of the change.
            std::string message = "plugin " + plugin->name() + " failed: " + res.error().message;
            if (auto undo = plugin->apply(previous, desired); !undo) {
                message += "; rollback of failed plugin also failed: " + undo.error().message;
            }
            for (auto it = applied.rbegin(); it != applied.rend(); ++it) {
                if (auto rolled = (*it)->apply(previous, desired); !rolled) {
                    message += "; rollback of " + (*it)->name() + " failed: " + rolled.error().message;
                }
            }
            return fail(message);
        }
        applied.push_back(plugin);
    }
    return {};
}

Result<> Datastore::rollbackPendingLocked(ModInfo* info)
{
    if (!m_pendingCommit) {
        return {};
    }
    auto previous = m_pendingCommit->previousRunning;
    if (info) {
        info->data() = previous;
        if (auto diff = info->createDiffs(m_running); !diff) {
            return diff;
        }
        if (auto collected = info->collectDiff(); !collected) {
            return collected;
        }
    }
    auto res = reconcileLocked(previous, m_running);
    m_running = previous
        ? std::optional(previous->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    m_candidate = m_running
        ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    m_pendingCommit.reset();
    ++m_generation;
    if (m_persistOnCommit) {
        auto persisted = persistRunningLocked();
        if (!res) {
            return res;
        }
        return persisted;
    }
    return res;
}

Result<> Datastore::commit(SessionId session, const CommitOptions& options)
{
    // Change subscribers are called outside the datastore lock, between the
    // locked phases, exactly like sysrepo's CHANGE/DONE events.
    ModInfo info(DatastoreType::Running);
    std::vector<ChangeSubscriptionEntry> subscriptions;
    CommitNotification commitNotification;
    std::uint64_t generation = 0;

    auto checkPending = [&options, session](const std::optional<PendingCommit>& pending) -> Result<> {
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

    {
        std::lock_guard lock(m_mutex);
        if (auto res = checkPending(m_pendingCommit); !res) {
            return res;
        }
        auto locked = checkLockedBy(session, DatastoreType::Candidate);
        if (!locked) {
            return locked;
        }
        locked = checkLockedBy(session, DatastoreType::Running);
        if (!locked) {
            return locked;
        }
        if (m_persistOnCommit) {
            locked = checkLockedBy(session, DatastoreType::Startup);
            if (!locked) {
                return locked;
            }
        }

        try {
            if (m_candidate) {
                libyang::validateAll(m_candidate, libyang::ValidationOptions::NoState);
            }
            info.data() = m_candidate;
            if (auto diffs = info.createDiffs(m_running); !diffs) {
                return diffs;
            }
            if (auto collected = info.collectDiff(); !collected) {
                return collected;
            }
            subscriptions = matchingSubscriptions(info);
            commitNotification = m_commitNotification;
            generation = m_generation;
        } catch (const std::exception& e) {
            return fail(std::string("commit failed: ") + e.what());
        }
    }

    if (auto res = deliverEvent(ChangeEvent::Update, info, subscriptions, nullptr); !res) {
        return res;
    }

    std::vector<std::uint32_t> changed;
    if (auto res = deliverEvent(ChangeEvent::Change, info, subscriptions, &changed); !res) {
        [[maybe_unused]] auto delivered_1 = deliverEvent(ChangeEvent::Abort, info, subscriptions, &changed);
        return res;
    }

    Result<> outcome = {};
    bool committed = false;
    {
        std::lock_guard lock(m_mutex);
        if (m_generation != generation) {
            outcome = fail("the datastore was modified by a change subscriber");
        } else if (auto res = checkPending(m_pendingCommit); !res) {
            outcome = std::unexpected(res.error());
        } else {
            auto locked = checkLockedBy(session, DatastoreType::Candidate);
            if (!locked) {
                outcome = locked;
            } else {
                locked = checkLockedBy(session, DatastoreType::Running);
                if (!locked) {
                    outcome = locked;
                } else if (m_persistOnCommit) {
                    locked = checkLockedBy(session, DatastoreType::Startup);
                    if (!locked) {
                        outcome = locked;
                    }
                }
            }
        }

        if (outcome) {
            try {
                auto previousRunning = m_running
                    ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
                    : std::nullopt;

                auto res = reconcileLocked(m_candidate, previousRunning);
                if (!res) {
                    outcome = res;
                } else {
                    m_running = m_candidate
                        ? std::optional(m_candidate->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
                        : std::nullopt;
                    committed = true;
                    ++m_generation;

                    if (options.confirmed) {
                        const auto deadline = std::chrono::steady_clock::now()
                            + std::chrono::seconds(options.confirmTimeout);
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
                            m_pendingCommit->owner = options.persist ? std::nullopt : std::optional(session);
                        }
                    } else if (m_pendingCommit) {
                        // A plain commit confirms the pending one.
                        m_pendingCommit.reset();
                    }

                    // An unconfirmed configuration must not survive a daemon restart.
                    if (m_persistOnCommit && !m_pendingCommit) {
                        outcome = persistRunningLocked();
                        if (!outcome) {
                            // The plugins and running datastore were already updated. Roll back so
                            // the reported failure does not leave the commit in effect.
                            auto rolled = reconcileLocked(previousRunning, m_running);
                            if (!rolled) {
                                outcome = fail("commit could not be persisted and rollback also failed: "
                                    + outcome.error().message + "; " + rolled.error().message);
                            } else {
                                m_running = previousRunning
                                    ? std::optional(previousRunning->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
                                    : std::nullopt;
                                m_candidate = m_running
                                    ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
                                    : std::nullopt;
                                committed = false;
                                ++m_generation;
                            }
                        }
                    }
                }
            } catch (const std::exception& e) {
                outcome = fail(std::string("commit failed: ") + e.what());
            }
        }
    }

    if (!committed) {
        [[maybe_unused]] auto delivered_2 = deliverEvent(ChangeEvent::Abort, info, subscriptions, &changed);
        return outcome;
    }

    // The config-change notification is generated before the Done event, so
    // a subscription created by a Done callback does not receive it.
    if (commitNotification && info.notifyDiff()) {
        commitNotification(info, session);
    }
    [[maybe_unused]] auto delivered_3 = deliverEvent(ChangeEvent::Done, info, subscriptions, nullptr);
    return outcome;
}

Result<> Datastore::cancelCommit(SessionId session, const std::optional<std::string>& persistId)
{
    ModInfo info(DatastoreType::Running);
    std::vector<ChangeSubscriptionEntry> subscriptions;
    CommitNotification commitNotification;
    {
        std::lock_guard lock(m_mutex);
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
        if (m_persistOnCommit) {
            if (auto locked = checkLockedBy(session, DatastoreType::Startup); !locked) {
                return locked;
            }
        }
        if (auto res = rollbackPendingLocked(&info); !res) {
            return res;
        }
        subscriptions = matchingSubscriptions(info);
        commitNotification = m_commitNotification;
    }
    if (commitNotification && info.notifyDiff()) {
        commitNotification(info, session);
    }
    [[maybe_unused]] auto delivered_4 = deliverEvent(ChangeEvent::Done, info, subscriptions, nullptr);
    return {};
}

Result<bool> Datastore::tick()
{
    ModInfo info(DatastoreType::Running);
    std::vector<ChangeSubscriptionEntry> subscriptions;
    CommitNotification commitNotification;
    {
        std::lock_guard lock(m_mutex);

        if (m_pendingMigration) {
            auto migrated = migratePendingLocked();
            if (!migrated) {
                return std::unexpected(migrated.error());
            }
            return true;
        }

        if (!m_pendingCommit || std::chrono::steady_clock::now() < m_pendingCommit->deadline) {
            return false;
        }
        if (auto res = rollbackPendingLocked(&info); !res) {
            return std::unexpected(res.error());
        }
        subscriptions = matchingSubscriptions(info);
        commitNotification = m_commitNotification;
    }
    if (commitNotification && info.notifyDiff()) {
        commitNotification(info, 0);
    }
    [[maybe_unused]] auto delivered_5 = deliverEvent(ChangeEvent::Done, info, subscriptions, nullptr);
    return true;
}

bool Datastore::hasPendingMountMigration() const
{
    std::lock_guard lock(m_mutex);
    return m_pendingMigration.has_value();
}

Result<> Datastore::migratePendingLocked()
{
    auto pending = std::move(*m_pendingMigration);
    m_pendingMigration.reset();

    // Drop every tree that may reference the old mounted contexts. All data
    // is held as JSON in `pending` at this point.
    m_operationalModules.clear();
    m_operational.reset();
    m_running.reset();
    m_candidate.reset();
    m_startup.reset();

    destroySharedMountContexts(m_schema.context());

    try {
        // Rebuild operational data first, without an operational scope: mount
        // points are parsed with the inline fallback, exactly like a restart.
        if (!pending.operational.empty()) {
            m_operational = m_schema.context().parseData(pending.operational,
                libyang::DataFormat::JSON,
                libyang::ParseOptions::ParseOnly,
                libyang::ValidationOptions::NoState);
        }

        if (auto created = createSharedMountContexts(m_schema.context(), m_operational); !created) {
            return created;
        }

        OperationalScope scope(m_operational);
        auto parseConfig = [this](const std::string& json) -> Result<std::optional<libyang::DataNode>> {
            if (json.empty()) {
                return std::optional<libyang::DataNode>{};
            }
            return std::optional(m_schema.context().parseData(json,
                libyang::DataFormat::JSON,
                libyang::ParseOptions::Strict,
                libyang::ValidationOptions::NoState));
        };

        auto running = parseConfig(pending.running);
        if (!running) {
            return std::unexpected(running.error());
        }
        auto candidate = parseConfig(pending.candidate);
        if (!candidate) {
            return std::unexpected(candidate.error());
        }
        auto startup = parseConfig(pending.startup);
        if (!startup) {
            return std::unexpected(startup.error());
        }

        m_running = std::move(*running);
        m_candidate = std::move(*candidate);
        m_startup = std::move(*startup);
        splitOperationalModules();

        if (m_persistOnCommit) {
            if (auto saved = writeTree(m_startup, m_startupPath); !saved) {
                return saved;
            }
        }
        return saveOperationalLocked();
    } catch (const std::exception& e) {
        return fail(std::string("schema-mount context migration failed: ") + e.what());
    }
}

Result<> Datastore::sessionClosed(SessionId session)
{
    ModInfo info(DatastoreType::Running);
    std::vector<ChangeSubscriptionEntry> subscriptions;
    CommitNotification commitNotification;
    bool rolledBack = false;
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
        if (auto res = rollbackPendingLocked(&info); !res) {
            return res;
        }
        subscriptions = matchingSubscriptions(info);
        commitNotification = m_commitNotification;
        rolledBack = true;
    }
    if (rolledBack) {
        if (commitNotification && info.notifyDiff()) {
            commitNotification(info, session);
        }
        [[maybe_unused]] auto delivered_6 = deliverEvent(ChangeEvent::Done, info, subscriptions, nullptr);
    }
    return {};
}

bool Datastore::hasPendingConfirmedCommit() const
{
    std::lock_guard lock(m_mutex);
    return m_pendingCommit.has_value();
}

Result<> Datastore::discard(SessionId session)
{
    std::lock_guard lock(m_mutex);
    auto locked = checkLockedBy(session, DatastoreType::Candidate);
    if (!locked) {
        return locked;
    }
    try {
        m_candidate = m_running
            ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;
        ++m_generation;
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("discard failed: ") + e.what());
    }
}

Result<> Datastore::validate(DatastoreType type)
{
    std::lock_guard lock(m_mutex);
    try {
        auto& t = tree(type);
        if (t) {
            libyang::validateAll(t, libyang::ValidationOptions::NoState);
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("validation failed: ") + e.what());
    }
}

Result<> Datastore::copyConfig(SessionId session, DatastoreType from, DatastoreType to)
{
    std::lock_guard lock(m_mutex);
    auto locked = checkLockedBy(session, to);
    if (!locked) {
        return locked;
    }
    if (to == DatastoreType::Running) {
        return fail("copy-config to running is not supported; use edit-config and commit");
    }
    try {
        auto source = subtree(tree(from), "/");
        auto next = source
            ? std::optional(source->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;
        if (to != DatastoreType::Operational && next) {
            libyang::validateAll(next, libyang::ValidationOptions::NoState);
        }

        auto before = tree(to)
            ? std::optional(tree(to)->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;
        tree(to) = std::move(next);
        ++m_generation;

        if (to == DatastoreType::Operational) {
            splitOperationalModules();
            auto saved = saveOperationalLocked();
            if (!saved) {
                tree(to) = std::move(before);
                splitOperationalModules();
                return saved;
            }
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("copy-config failed: ") + e.what());
    }
}

} // namespace stelleri
