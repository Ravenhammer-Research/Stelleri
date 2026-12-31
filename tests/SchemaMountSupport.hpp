#pragma once

#include "core/SchemaContext.hpp"
#include "core/SchemaMount.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <stdexcept>

namespace stelleri::test {

/// Provisioned schema-mount operational data for a test context.
/// Building or parsing data below a mount point requires it in
/// OperationalScope; there is no inline fallback schema.
inline std::optional<libyang::DataNode> mountOperational(SchemaContext& schema)
{
    std::optional<libyang::DataNode> operational;
    auto provisioned = provisionSchemaMountOperational(schema.context(), operational);
    if (!provisioned) {
        throw std::runtime_error(provisioned.error().message);
    }
    return operational;
}

/// RAII: provisioned schema-mount operational data in scope for
/// building mounted data nodes in a test.
class MountedScope {
public:
    explicit MountedScope(SchemaContext& schema)
        : m_operational(mountOperational(schema))
        , m_scope(m_operational)
    {
    }

    ~MountedScope()
    {
        // Building mounted data records auto-provisioned instances
        // for a Datastore to persist; a test scope has no datastore,
        // so discard the records instead of leaking them into the
        // next test on this thread.
        [[maybe_unused]] auto discarded = takeProvisionedMountInstances();
    }

    const std::optional<libyang::DataNode>& operational() const { return m_operational; }

private:
    std::optional<libyang::DataNode> m_operational;
    OperationalScope m_scope;
};

} // namespace stelleri::test
