#include "core/Nacm.hpp"

#include "core/YangUtils.hpp"

#include <libyang-cpp/Set.hpp>

// libyang-cpp exposes no schema-extension accessor, so reading the
// nacm:default-deny-* annotations off a data node's schema (and its
// schema ancestors, which include choice/case nodes that never appear
// in a data tree) uses the libyang C API, isolated in defaultDenyFor().
#include <libyang/libyang.h>

#include <cstring>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>

#include <format>
#include <functional>
#include <set>
#include <sstream>
#include <string_view>

namespace stelleri {

namespace {

bool matches(const std::string& pattern, const std::string& value)
{
    return pattern == "*" || pattern == value;
}

/// The system administrator group. It acts as a built-in default rule-list
/// granting the group every operation: configured rules are evaluated first,
/// so an explicit deny still wins, but otherwise members are never locked out
/// by a default-deny policy. Transport groups are only included when
/// enable-external-groups is true (see groupsFor()).
constexpr std::string_view kAdminGroup = "wheel";

bool isAdministrator(const std::set<std::string>& groups)
{
    return groups.count(std::string(kAdminGroup)) != 0;
}

std::set<std::string> groupsFor(const libyang::DataNode& nacm, const NacmSubject& subject)
{
    std::set<std::string> groups;

    if (auto groupsContainer = yang::child(nacm, "groups", "ietf-netconf-acm")) {
        for (auto group : yang::children(*groupsContainer, "group", "ietf-netconf-acm")) {
            auto name = yang::value(group, "name", "ietf-netconf-acm");
            if (!name) {
                continue;
            }
            for (auto user : yang::children(group, "user-name", "ietf-netconf-acm")) {
                if (user.asTerm().valueStr() == subject.user) {
                    groups.insert(*name);
                    break;
                }
            }
        }
    }

    if (yang::boolean(nacm, "enable-external-groups", "ietf-netconf-acm").value_or(true)) {
        groups.insert(subject.transportGroups.begin(), subject.transportGroups.end());
    }
    return groups;
}

bool accessOperationsMatch(const libyang::DataNode& rule, std::string_view required)
{
    auto operations = yang::value(rule, "access-operations", "ietf-netconf-acm");
    if (!operations || *operations == "*") {
        return true;
    }
    std::istringstream stream(*operations);
    std::string token;
    while (stream >> token) {
        if (token == required) {
            return true;
        }
    }
    return false;
}

} // namespace

NacmSubject Nacm::subjectForUser(const std::string& user)
{
    NacmSubject subject;
    subject.user = user;

    passwd* pw = ::getpwnam(user.c_str());
    if (!pw) {
        return subject;
    }

    int count = 16;
    std::vector<gid_t> gids(static_cast<std::size_t>(count));
    if (::getgrouplist(user.c_str(), pw->pw_gid, gids.data(), &count) < 0) {
        gids.resize(static_cast<std::size_t>(count));
        if (::getgrouplist(user.c_str(), pw->pw_gid, gids.data(), &count) < 0) {
            return subject;
        }
    }
    gids.resize(static_cast<std::size_t>(count));

    for (const auto gid : gids) {
        if (const auto* gr = ::getgrgid(gid)) {
            subject.transportGroups.emplace_back(gr->gr_name);
        }
    }
    return subject;
}

Result<bool> Nacm::checkExec(const std::optional<libyang::DataNode>& nacm,
    const NacmSubject& subject,
    const std::string& module,
    const std::string& rpcName)
{
    // No NACM data: the YANG defaults are enable-nacm true and
    // exec-default permit.
    if (!nacm) {
        return true;
    }
    if (!yang::boolean(*nacm, "enable-nacm", "ietf-netconf-acm").value_or(true)) {
        return true;
    }

    const auto groups = groupsFor(*nacm, subject);
    for (auto ruleList : yang::children(*nacm, "rule-list", "ietf-netconf-acm")) {
        bool groupMatches = false;
        for (auto group : yang::children(ruleList, "group", "ietf-netconf-acm")) {
            const auto name = group.asTerm().valueStr();
            if (name == "*" || groups.contains(name)) {
                groupMatches = true;
                break;
            }
        }
        if (!groupMatches) {
            continue;
        }

        for (auto rule : yang::children(ruleList, "rule", "ietf-netconf-acm")) {
            const auto moduleName =
                yang::value(rule, "module-name", "ietf-netconf-acm").value_or("*");
            if (!matches(moduleName, module)) {
                continue;
            }
            auto rpc = yang::value(rule, "rpc-name", "ietf-netconf-acm");
            if (!rpc || !matches(*rpc, rpcName)) {
                continue;
            }
            if (!accessOperationsMatch(rule, "exec")) {
                continue;
            }
            const auto action = yang::value(rule, "action", "ietf-netconf-acm").value_or("deny");
            return action == "permit";
        }
    }

    // Built-in default rule-list for the administrator group: permit
    // everything no configured rule matched first.
    if (isAdministrator(groups)) {
        return true;
    }

    return yang::value(*nacm, "exec-default", "ietf-netconf-acm").value_or("permit") == "permit";
}

bool Nacm::isConfigured(const libyang::DataNode& nacm)
{
    for (auto child : nacm.immediateChildren()) {
        const auto name = child.schema().name();
        if (name == "rule-list") {
            return true;
        }
        if ((name == "groups" || name == "users") && child.child()) {
            return true;
        }
        if (child.isTerm() && !child.asTerm().isImplicitDefault()) {
            return true;
        }
    }
    return false;
}

NacmEvaluator::NacmEvaluator(const libyang::DataNode& nacm,
    NacmSubject subject,
    const std::optional<libyang::DataNode>& data)
    : m_nacm(nacm)
    , m_subject(std::move(subject))
    , m_data(data)
{
    m_groups = groupsFor(m_nacm, m_subject);
}

std::vector<std::string> NacmEvaluator::selectedPaths(const std::string& xpath) const
{
    if (auto it = m_pathCache.find(xpath); it != m_pathCache.end()) {
        return it->second;
    }
    std::vector<std::string> result;
    if (m_data) {
        try {
            for (auto node : m_data->findXPath(xpath)) {
                result.push_back(node.path());
            }
        } catch (const std::exception&) {
            // An unevaluable rule path matches nothing.
        }
    }
    m_pathCache[xpath] = result;
    return result;
}

bool NacmEvaluator::check(NacmOperation operation, const libyang::DataNode& node) const
{
    return check(operation, node.schema().module().name(), node.path(), std::nullopt, std::nullopt,
        defaultDenyFor(node));
}

bool NacmEvaluator::checkNotification(const libyang::DataNode& notification) const
{
    return check(NacmOperation::Exec, notification.schema().module().name(), notification.path(),
        std::nullopt, notification.schema().name(), defaultDenyFor(notification));
}

NacmEvaluator::DefaultDeny NacmEvaluator::defaultDenyFor(const libyang::DataNode& node)
{
    const lyd_node* raw = libyang::getRawNode(node);
    if (!raw || !raw->schema) {
        return DefaultDeny::None;
    }
    // The annotation on a container/list/choice covers its whole
    // subtree (writing a keystore entry's name leaf is writing the
    // keystore), so walk the schema ancestors, not just the node.
    // default-deny-all anywhere on the chain wins over
    // default-deny-write closer to the node.
    DefaultDeny result = DefaultDeny::None;
    for (const lysc_node* schema = raw->schema; schema; schema = schema->parent) {
        LYA_COUNT_T u;
        LYA_FOR(schema->exts, u)
        {
            const lysc_ext_instance* ext = &schema->exts[u];
            if (!ext->def || !ext->def->module
                || std::strcmp(ext->def->module->name, "ietf-netconf-acm") != 0) {
                continue;
            }
            if (std::strcmp(ext->def->name, "default-deny-all") == 0) {
                return DefaultDeny::All;
            }
            if (std::strcmp(ext->def->name, "default-deny-write") == 0) {
                result = DefaultDeny::Write;
            }
        }
    }
    return result;
}

bool NacmEvaluator::check(NacmOperation operation,
    const std::string& module,
    const std::string& path,
    const std::optional<std::string>& rpcName,
    const std::optional<std::string>& notificationName) const
{
    // No data node, so no schema annotation is known; callers checking
    // data must use the DataNode overload.
    return check(operation, module, path, rpcName, notificationName, DefaultDeny::None);
}

bool NacmEvaluator::check(NacmOperation operation,
    const std::string& module,
    const std::string& path,
    const std::optional<std::string>& rpcName,
    const std::optional<std::string>& notificationName,
    DefaultDeny defaultDeny) const
{
    if (!Nacm::isConfigured(m_nacm)) {
        return true;
    }
    if (!yang::boolean(m_nacm, "enable-nacm", "ietf-netconf-acm").value_or(true)) {
        return true;
    }

    for (auto ruleList : yang::children(m_nacm, "rule-list", "ietf-netconf-acm")) {
        bool groupMatches = false;
        for (auto group : yang::children(ruleList, "group", "ietf-netconf-acm")) {
            const auto name = group.asTerm().valueStr();
            if (name == "*" || m_groups.contains(name)) {
                groupMatches = true;
                break;
            }
        }
        if (!groupMatches) {
            continue;
        }

        for (auto rule : yang::children(ruleList, "rule", "ietf-netconf-acm")) {
            const auto moduleName =
                yang::value(rule, "module-name", "ietf-netconf-acm").value_or("*");
            if (!matches(moduleName, module)) {
                continue;
            }

            if (operation == NacmOperation::Exec) {
                if (notificationName) {
                    auto notification = yang::value(rule, "notification-name", "ietf-netconf-acm");
                    if (!notification || !matches(*notification, *notificationName)) {
                        continue;
                    }
                } else {
                    auto rpc = yang::value(rule, "rpc-name", "ietf-netconf-acm");
                    if (!rpc || !matches(*rpc, rpcName.value_or(""))) {
                        continue;
                    }
                }
            } else if (auto rulePath = yang::value(rule, "path", "ietf-netconf-acm")) {
                bool applies = false;
                for (const auto& selected : selectedPaths(*rulePath)) {
                    if (path == selected || path.starts_with(std::format("{}/", selected))) {
                        applies = true;
                        break;
                    }
                }
                if (!applies) {
                    continue;
                }
            } else if (yang::value(rule, "rpc-name", "ietf-netconf-acm")
                || yang::value(rule, "notification-name", "ietf-netconf-acm")) {
                // Rule is scoped to an RPC or notification, not data.
                continue;
            }

            auto operations = yang::value(rule, "access-operations", "ietf-netconf-acm");
            if (operations && *operations != "*") {
                bool allowedByOperation = false;
                std::istringstream stream(*operations);
                std::string token;
                while (stream >> token) {
                    if (operation == NacmOperation::Exec && token == "exec") {
                        allowedByOperation = true;
                    } else if (operation == NacmOperation::Read && token == "read") {
                        allowedByOperation = true;
                    } else if (operation == NacmOperation::Create && token == "create") {
                        allowedByOperation = true;
                    } else if (operation == NacmOperation::Update && token == "update") {
                        allowedByOperation = true;
                    } else if (operation == NacmOperation::Delete && token == "delete") {
                        allowedByOperation = true;
                    }
                }
                if (!allowedByOperation) {
                    continue;
                }
            }

            const auto action = yang::value(rule, "action", "ietf-netconf-acm").value_or("deny");
            return action == "permit";
        }
    }

    // No configured rule matched. A nacm:default-deny-all /
    // default-deny-write schema annotation then denies the operation
    // outright: it overrides the *-default leaves and the built-in
    // wheel rule-list below, so a reader permitted by read-default (or
    // by wheel membership) still does not get keystore/truststore
    // secret leaves, and a writer permitted by write-default still
    // cannot write them. Only an explicit matching permit rule,
    // evaluated above, allows access.
    if (defaultDeny == DefaultDeny::All
        || (defaultDeny == DefaultDeny::Write && operation != NacmOperation::Read)) {
        return false;
    }

    // Built-in default rule-list for the administrator group: permit
    // everything no configured rule matched first.
    if (isAdministrator(m_groups)) {
        return true;
    }

    switch (operation) {
    case NacmOperation::Exec:
        return yang::value(m_nacm, "exec-default", "ietf-netconf-acm").value_or("permit")
            == "permit";
    case NacmOperation::Read:
        return yang::value(m_nacm, "read-default", "ietf-netconf-acm").value_or("permit")
            == "permit";
    case NacmOperation::Create:
    case NacmOperation::Update:
    case NacmOperation::Delete:
        return yang::value(m_nacm, "write-default", "ietf-netconf-acm").value_or("deny")
            == "permit";
    }
    return false;
}

std::optional<libyang::DataNode> Nacm::filterReadable(const std::optional<libyang::DataNode>& data,
    const libyang::DataNode& nacm,
    const NacmSubject& subject)
{
    if (!data) {
        return std::nullopt;
    }
    if (!isConfigured(nacm)) {
        return data->duplicateWithSiblings(libyang::DuplicationOptions::Recursive);
    }

    NacmEvaluator evaluator(nacm, subject, data);
    auto result = data->duplicateWithSiblings(libyang::DuplicationOptions::Recursive);

    std::vector<libyang::DataNode> siblings;
    for (auto sibling : result.siblings()) {
        siblings.push_back(sibling);
    }

    std::function<bool(libyang::DataNode)> prune = [&](libyang::DataNode node) {
        if (!evaluator.check(NacmOperation::Read, node)) {
            return false;
        }
        std::vector<libyang::DataNode> children;
        for (auto child : node.immediateChildren()) {
            children.push_back(child);
        }
        for (auto child : children) {
            if (!prune(child)) {
                child.unlink();
            }
        }
        return true;
    };

    std::vector<libyang::DataNode> kept;
    for (auto sibling : siblings) {
        if (prune(sibling)) {
            kept.push_back(sibling);
        } else {
            sibling.unlink();
        }
    }
    if (kept.empty()) {
        return std::nullopt;
    }
    return kept.front();
}

Result<> Nacm::checkWritable(
    const libyang::DataNode& edit, const libyang::DataNode& nacm, const NacmSubject& subject)
{
    if (!isConfigured(nacm)) {
        return {};
    }

    auto operationFor = [](const libyang::DataNode& node) {
        auto op = yang::metaValue(node, "operation");
        if (!op || *op == "merge" || *op == "replace" || *op == "none") {
            return NacmOperation::Update;
        }
        if (*op == "create") {
            return NacmOperation::Create;
        }
        if (*op == "delete" || *op == "remove") {
            return NacmOperation::Delete;
        }
        return NacmOperation::Update;
    };

    NacmEvaluator evaluator(nacm, subject, edit);
    std::function<Result<>(libyang::DataNode)> walk = [&](libyang::DataNode node) -> Result<> {
        if (!evaluator.check(operationFor(node), node)) {
            return fail(std::format("NACM denies write access to {}", node.path()));
        }
        for (auto child : node.immediateChildren()) {
            auto res = walk(child);
            if (!res) {
                return res;
            }
        }
        return {};
    };

    for (auto sibling : edit.siblings()) {
        auto res = walk(sibling);
        if (!res) {
            return res;
        }
    }
    return {};
}

} // namespace stelleri
