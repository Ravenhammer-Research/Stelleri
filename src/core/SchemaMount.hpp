#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <optional>

namespace stelleri {

/// Install the schema-mount extension-data callback.
///
/// The callback serves the consolidated operational datastore, like sysrepo's
/// sr_ly_ext_data_clb. When no operational data is available (schema-only
/// tests, early startup) it falls back to an inline schema built from the
/// current context.
void installSchemaMountCallback(libyang::Context& context);

/// Makes operational data visible to the ext-data callback on this thread for
/// the lifetime of the object.
class OperationalScope {
public:
    explicit OperationalScope(const std::optional<libyang::DataNode>& data);
    ~OperationalScope();

    OperationalScope(const OperationalScope&) = delete;
    OperationalScope& operator=(const OperationalScope&) = delete;

private:
    const std::optional<libyang::DataNode>* m_previous;
};

/// Create shared mount contexts for all mount points found in operational
/// data. Must run before configuration below a shared mount point is parsed.
Result<> createSharedMountContexts(libyang::Context& context,
    const std::optional<libyang::DataNode>& operational);

/// Destroy all shared mount contexts. Only safe when no data parsed with them
/// exists anymore.
void destroySharedMountContexts(libyang::Context& context);

} // namespace stelleri
