#pragma once

#include <libyang-cpp/Context.hpp>

namespace netrepo {

/// Install the schema-mount extension-data callback.
///
/// ietf-network-instance's vrf-root/vsi-root/vv-root containers are
/// ietf-yang-schema-mount mount points. libyang asks the context for
/// operational data describing the mounted schema; we provide
/// ietf-yang-library data for the current context (minus
/// ietf-network-instance, to avoid recursive mounts) plus an inline
/// mount-point entry.
void installSchemaMountCallback(libyang::Context& context);

} // namespace netrepo
