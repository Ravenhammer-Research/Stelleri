#include "core/Nacm.hpp"

#include "core/YangUtils.hpp"

#include <grp.h>
#include <pwd.h>
#include <unistd.h>

#include <set>
#include <sstream>
#include <string_view>

namespace netrepo {

namespace {

bool matches(const std::string& pattern, const std::string& value)
{
    return pattern == "*" || pattern == value;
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
            const auto moduleName = yang::value(rule, "module-name", "ietf-netconf-acm").value_or("*");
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

    return yang::value(*nacm, "exec-default", "ietf-netconf-acm").value_or("permit") == "permit";
}

} // namespace netrepo
