#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace stelleri {

struct NacmSubject {
    std::string user;
    std::vector<std::string> transportGroups;
};

enum class NacmOperation {
    Exec,
    Read,
    Create,
    Update,
    Delete,
};

/// Access-control evaluation for ietf-netconf-acm against a data tree.
///
/// Data-node rules use their XPath `path` leaf, evaluated against the tree
/// passed to the constructor. A rule applies when it selects the checked node
/// or one of its ancestors.
class NacmEvaluator {
public:
    NacmEvaluator(const libyang::DataNode& nacm,
        NacmSubject subject,
        const std::optional<libyang::DataNode>& data);

    bool check(NacmOperation operation, const libyang::DataNode& node) const;
    bool check(NacmOperation operation, const std::string& module, const std::string& path,
        const std::optional<std::string>& rpcName = std::nullopt,
        const std::optional<std::string>& notificationName = std::nullopt) const;

    /// Evaluate notification access (exec rules matching notification-name).
    bool checkNotification(const libyang::DataNode& notification) const;

private:
    std::vector<std::string> selectedPaths(const std::string& xpath) const;

    libyang::DataNode m_nacm;
    NacmSubject m_subject;
    std::optional<libyang::DataNode> m_data;
    std::set<std::string> m_groups;
    mutable std::map<std::string, std::vector<std::string>> m_pathCache;
};

/// Access-control evaluation for ietf-netconf-acm.
class Nacm {
public:
    /// Groups for a user: system groups from the password database.
    static NacmSubject subjectForUser(const std::string& user);

    /// Evaluate the exec permission for an RPC.
    ///
    /// `nacm` is the /ietf-netconf-acm:nacm subtree, or nullopt when the
    /// datastore has no NACM configuration (YANG defaults then apply).
    static Result<bool> checkExec(const std::optional<libyang::DataNode>& nacm,
        const NacmSubject& subject,
        const std::string& module,
        const std::string& rpcName);

    /// Remove all nodes the subject may not read. Returns nullopt when
    /// nothing remains.
    static std::optional<libyang::DataNode> filterReadable(
        const std::optional<libyang::DataNode>& data,
        const libyang::DataNode& nacm,
        const NacmSubject& subject);

    /// Check write access for every node of an edit tree. Returns the first
    /// denied path.
    static Result<> checkWritable(const libyang::DataNode& edit,
        const libyang::DataNode& nacm,
        const NacmSubject& subject);

    /// True when the nacm subtree contains actual configuration rather than
    /// only libyang-created defaults.
    static bool isConfigured(const libyang::DataNode& nacm);
};

} // namespace stelleri
