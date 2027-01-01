#pragma once

#include <cstdint>

namespace stelleri {

  using SessionId = std::uint32_t;

  enum class DatastoreType {
    Running = 0,
    Candidate = 1,
    Startup = 2,
    Operational = 3,
  };

  const char* toString(DatastoreType type);

} // namespace stelleri
