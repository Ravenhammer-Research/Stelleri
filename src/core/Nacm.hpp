#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <string>
#include <vector>

namespace netrepo {

struct NacmSubject {
    std::string user;
    std::vector<std::string> transportGroups;
};

/// Access-control evaluation for ietf-netconf-acm.
///
/// Only protocol-operation ("exec") checks are implemented so far; data-node
/// read/write rules are evaluated neither for datastores nor for replies.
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
};

} // namespace netrepo
