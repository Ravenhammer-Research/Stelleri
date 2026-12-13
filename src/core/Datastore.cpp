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
    return findSubtree(tree(type), xpath);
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
        return findSubtree(root, xpath);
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

Result<> Datastore::commit(SessionId session)
{
    std::lock_guard lock(m_mutex);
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

        std::vector<Plugin*> applied;
        for (auto* plugin : m_plugins) {
            bool needsApply = false;
            for (const auto& root : plugin->roots()) {
                if (changed(root)) {
                    needsApply = true;
                    break;
                }
            }
            if (!needsApply) {
                continue;
            }
            auto previous = m_running ? std::optional(m_running) : std::nullopt;
            auto res = plugin->apply(m_candidate, previous);
            if (!res) {
                for (auto it = applied.rbegin(); it != applied.rend(); ++it) {
                    (void)(*it)->apply(m_running, m_candidate);
                }
                return fail("plugin " + plugin->name() + " failed: " + res.error().message);
            }
            applied.push_back(plugin);
        }

        m_running = m_candidate
            ? std::optional(m_candidate->duplicateWithSiblings(libyang::DuplicationOptions::Recursive))
            : std::nullopt;
        if (m_persistOnCommit) {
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
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("commit failed: ") + e.what());
    }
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
