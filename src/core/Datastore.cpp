#include "core/Datastore.hpp"

#include <libyang-cpp/Collection.hpp>
#include <libyang-cpp/Module.hpp>
#include <libyang-cpp/Utils.hpp>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <sstream>
#include <utility>

namespace netrepo {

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

std::string printTree(const std::optional<libyang::DataNode>& tree)
{
    if (!tree) {
        return {};
    }
    return tree->printStr(libyang::DataFormat::JSON,
                             libyang::PrintFlags::WithDefaultsAll | libyang::PrintFlags::Siblings)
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
    }
    return "unknown";
}

Datastore::Datastore(SchemaContext& schema,
    std::span<Plugin*> plugins,
    std::filesystem::path startupPath,
    bool persistOnCommit)
    : m_schema(schema)
    , m_plugins(plugins.begin(), plugins.end())
    , m_startupPath(std::move(startupPath))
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
                auto parsed = m_schema.context().parseData(data,
                    libyang::DataFormat::JSON,
                    libyang::ParseOptions::Strict,
                    libyang::ValidationOptions::NoState);
                if (parsed) {
                    m_startup = std::move(parsed);
                }
            }
        }
        m_running = m_startup ? std::optional(m_startup->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
                              : std::nullopt;
        m_candidate = m_running ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
                                : std::nullopt;
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot load startup datastore: ") + e.what());
    }
}

Result<> Datastore::saveStartup()
{
    std::lock_guard lock(m_mutex);
    try {
        std::filesystem::create_directories(m_startupPath.parent_path());
        auto json = printTree(m_startup);
        if (json.empty()) {
            json = "{}\n";
        }
        const auto tmp = m_startupPath.string() + ".tmp";
        {
            std::ofstream out(tmp, std::ios::trunc);
            if (!out) {
                return fail("cannot open " + tmp + " for writing");
            }
            out << json;
            if (!out) {
                return fail("cannot write " + tmp);
            }
        }
        std::filesystem::rename(tmp, m_startupPath);
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot save startup datastore: ") + e.what());
    }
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

bool Datastore::changed(const std::string& xpath) const
{
    return printTree(subtree(m_running, xpath)) != printTree(subtree(m_candidate, xpath));
}

Result<std::optional<libyang::DataNode>> Datastore::getData(const std::string& xpath)
{
    std::lock_guard lock(m_mutex);
    try {
        std::optional<libyang::DataNode> root = m_running
            ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;

        for (auto* plugin : m_plugins) {
            auto res = plugin->provideOperational(root, m_schema.context());
            if (!res) {
                return fail("operational data from " + plugin->name() + ": " + res.error().message);
            }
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

Result<> Datastore::applyEditForest(const std::string& xml)
{
    auto edit = m_schema.context().parseData(xml,
        libyang::DataFormat::XML,
        libyang::ParseOptions::Opaque | libyang::ParseOptions::NoState | libyang::ParseOptions::ParseOnly,
        libyang::ValidationOptions::NoState);
    if (!edit) {
        return fail("edit-config payload is empty");
    }

    for (auto node : edit->siblings()) {
        auto res = applyEditNode(node, m_candidate);
        if (!res) {
            return res;
        }
    }

    if (m_candidate) {
        libyang::validateAll(m_candidate, libyang::ValidationOptions::NoState);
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
    try {
        return applyEditForest(xml);
    } catch (const std::exception& e) {
        return fail(std::string("edit-config failed: ") + e.what());
    }
}

Result<> Datastore::persistRunningLocked()
{
    m_startup = m_running
        ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    std::filesystem::create_directories(m_startupPath.parent_path());
    auto json = printTree(m_startup);
    if (json.empty()) {
        json = "{}\n";
    }
    const auto tmp = m_startupPath.string() + ".tmp";
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) {
        return fail("cannot open " + tmp + " for writing");
    }
    out << json;
    out.close();
    std::filesystem::rename(tmp, m_startupPath);
    return {};
}

Result<> Datastore::reconcileLocked(const std::optional<libyang::DataNode>& desired,
    const std::optional<libyang::DataNode>& previous)
{
    std::vector<Plugin*> applied;
    for (auto* plugin : m_plugins) {
        bool needsApply = false;
        for (const auto& root : plugin->roots()) {
            if (printTree(subtree(previous, root)) != printTree(subtree(desired, root))) {
                needsApply = true;
                break;
            }
        }
        if (!needsApply) {
            continue;
        }
        auto res = plugin->apply(desired, previous);
        if (!res) {
            for (auto it = applied.rbegin(); it != applied.rend(); ++it) {
                (void)(*it)->apply(previous, desired);
            }
            return fail("plugin " + plugin->name() + " failed: " + res.error().message);
        }
        applied.push_back(plugin);
    }
    return {};
}

Result<> Datastore::rollbackPendingLocked()
{
    if (!m_pendingCommit) {
        return {};
    }
    auto previous = m_pendingCommit->previousRunning;
    auto res = reconcileLocked(previous, m_running);
    m_running = previous
        ? std::optional(previous->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    m_candidate = m_running
        ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
        : std::nullopt;
    m_pendingCommit.reset();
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
    std::lock_guard lock(m_mutex);

    if (m_pendingCommit) {
        if (m_pendingCommit->persistToken) {
            if (!options.persistId || *options.persistId != *m_pendingCommit->persistToken) {
                return fail("persist-id does not match the pending confirmed commit");
            }
        } else if (options.persistId) {
            return fail("persist-id given but the pending commit is not persistent");
        }
    } else if (options.persistId) {
        return fail("persist-id given without a pending confirmed commit");
    }

    auto locked = checkLockedBy(session, DatastoreType::Candidate);
    if (!locked) {
        return locked;
    }
    locked = checkLockedBy(session, DatastoreType::Running);
    if (!locked) {
        return locked;
    }

    try {
        if (m_candidate) {
            libyang::validateAll(m_candidate, libyang::ValidationOptions::NoState);
        }

        auto previousRunning = m_running
            ? std::optional(m_running->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;

        auto res = reconcileLocked(m_candidate, previousRunning);
        if (!res) {
            return res;
        }

        m_running = m_candidate
            ? std::optional(m_candidate->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;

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
            return persistRunningLocked();
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("commit failed: ") + e.what());
    }
}

Result<> Datastore::cancelCommit(SessionId, const std::optional<std::string>& persistId)
{
    std::lock_guard lock(m_mutex);
    if (!m_pendingCommit) {
        return fail("no confirmed commit is pending");
    }
    if (m_pendingCommit->persistToken) {
        if (!persistId || *persistId != *m_pendingCommit->persistToken) {
            return fail("persist-id does not match the pending confirmed commit");
        }
    }
    return rollbackPendingLocked();
}

Result<bool> Datastore::tick()
{
    std::lock_guard lock(m_mutex);
    if (!m_pendingCommit || std::chrono::steady_clock::now() < m_pendingCommit->deadline) {
        return false;
    }
    auto res = rollbackPendingLocked();
    if (!res) {
        return std::unexpected(res.error());
    }
    return true;
}

Result<> Datastore::sessionClosed(SessionId session)
{
    std::lock_guard lock(m_mutex);
    if (m_pendingCommit && m_pendingCommit->owner && *m_pendingCommit->owner == session) {
        return rollbackPendingLocked();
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

Result<> Datastore::copyConfig(DatastoreType from, DatastoreType to)
{
    std::lock_guard lock(m_mutex);
    try {
        auto source = subtree(tree(from), "/");
        tree(to) = source
            ? std::optional(source->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("copy-config failed: ") + e.what());
    }
}

} // namespace netrepo
