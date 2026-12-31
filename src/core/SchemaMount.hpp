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
/// The callback serves the consolidated operational datastore, like
/// sysrepo's sr_ly_ext_data_clb. There is no fallback schema: when no
/// operational data is in scope, or it carries no schema-mounts entry
/// for the mount point being parsed, the callback fails and so does
/// the parse that needed the mounted schema. Schema-mount operational
/// data is provisioned into the operational datastore before anything
/// below a mount point is parsed (provisionSchemaMountOperational),
/// exactly as a sysrepo application populates it before use.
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

/// One schema-mount point stelleri registers: the module and label of
/// the mount-point extension, the parent-reference XPath expressions
/// of its shared schema (RFC 8528 section 3), and a skeleton instance
/// path used only inside ext-data copies to bootstrap shared-context
/// creation before any real instance exists.
struct SchemaMountPoint {
    const char* module;
    const char* label;
    const char* skeletonInstancePath;
    std::vector<const char*> parentReferences;
};

/// All mount points: the ietf-network-instance roots (RFC 8529) and
/// the per-jail stelleri-vnet root. Every one is shared-schema: the
/// same module set as the parent context, so every instance carries
/// a yang-library with the identical content-id.
const std::vector<SchemaMountPoint>& schemaMountPoints();

/// Provision schema-mount operational data into `operational`
/// (created when empty): namespace prefix mappings, a shared-schema
/// mount-point entry with parent-references for every mount point
/// that has no entry yet (existing entries, inline included, are
/// left alone), and a generated yang-library below every mount
/// instance already present in the tree that lacks one. Returns true
/// when the tree changed and should be persisted. This is the
/// production provisioning the daemon runs before parsing startup
/// configuration; it never invents network instances.
Result<bool> provisionSchemaMountOperational(libyang::Context& context,
    std::optional<libyang::DataNode>& operational);

/// Create shared mount contexts for the mount points in operational
/// data. Must run before configuration below a shared mount point is
/// parsed. Absent operational data, or operational data without
/// schema-mounts, is an error: there is no fallback schema.
/// Ext-data and context-creation failures are propagated; on failure
/// some mount points may already have contexts, so the caller must
/// call destroySharedMountContexts() before retrying.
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
