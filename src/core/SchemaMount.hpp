#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>

#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

/// Install the schema-mount extension-data callback.
///
/// The callback serves the consolidated operational datastore, like sysrepo's
/// sr_ly_ext_data_clb. When no operational data is in scope it falls back to
/// an inline schema built from the current context. Callback failures are
/// returned to libyang, so the parse that needed the mounted schema fails.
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
/// Ext-data and context-creation failures are propagated; on failure some
/// mount points may already have contexts, so the caller must call
/// destroySharedMountContexts() before retrying.
Result<> createSharedMountContexts(libyang::Context& context,
    const std::optional<libyang::DataNode>& operational);

/// Drain the mount-instance paths whose yang-library was auto-provisioned
/// in an ext-data copy on this thread since the last drain. The Datastore
/// persists them into the operational datastore.
std::vector<std::string> takeProvisionedMountInstances();

/// Put drained provisioned instances back, e.g. when persisting them failed
/// and a later operation should retry.
void recordProvisionedMountInstances(const std::vector<std::string>& instances);

/// Destroy all shared mount contexts. Only safe when no data parsed with them
/// exists anymore.
void destroySharedMountContexts(libyang::Context& context);

} // namespace stelleri
