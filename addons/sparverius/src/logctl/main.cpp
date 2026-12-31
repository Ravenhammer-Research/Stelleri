#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <format>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "sparv/ipc.hpp"
#include "sparv/platform.hpp"
#include "sparv/raven.hpp"
#include "sparv/version.hpp"

namespace {

struct Arguments {
  std::string socket{"/var/run/raven/control.sock"};
  std::vector<std::string> units;
  bool kernel{false};
  std::optional<std::uint8_t> priority;
  std::optional<int> boot;
  std::optional<std::uint64_t> since;
  std::optional<std::uint64_t> until;
  std::uint64_t lines{0};
  bool follow{false};
  std::string output{"short"};
  bool disk_usage{false};
  std::optional<std::uint64_t> vacuum_size;
  bool rotate{false};
  bool show_help{false};
  bool show_version{false};
};

void print_usage(std::FILE* output) {
  std::fprintf(output,
               "usage: logctl [options]\n"
               "\n"
               "  -u, --unit UNIT      show entries for UNIT (repeatable, globs allowed)\n"
               "  -k, --kernel         show kernel messages only\n"
               "  -p, --priority LEVEL show entries at or above LEVEL (err, warning, info, ...)\n"
               "  -b, --boot [N]       show entries from a boot (0 = current, -1 = previous)\n"
               "      --since TIME     show entries at or after TIME\n"
               "      --until TIME     show entries at or before TIME\n"
               "  -n, --lines N        show at most N entries\n"
               "  -f, --follow         follow new entries\n"
               "  -o, --output MODE    short, verbose or cat (default: short)\n"
               "      --socket PATH    ravend control socket "
               "(default: /var/run/raven/control.sock)\n"
               "      --disk-usage     show the journal size\n"
               "      --vacuum-size S  drop the oldest entries until S bytes remain\n"
               "      --rotate         start a new journal file\n"
               "      --version        print the version and exit\n"
               "      --help           print this help and exit\n"
               "\n"
               "TIME is @EPOCH, HH:MM[:SS] or \"YYYY-MM-DD HH:MM[:SS]\".\n");
}

[[nodiscard]] sparv::Result<std::uint64_t> parse_time(std::string_view text) {
  if (text.empty()) {
    return sparv::fail(sparv::ErrorCode::invalid_argument, "empty time");
  }
  if (text.front() == '@') {
    std::uint64_t seconds = 0;
    const auto digits = text.substr(1);
    for (const char character : digits) {
      if (character < '0' || character > '9') {
        return sparv::fail(sparv::ErrorCode::invalid_argument,
                           std::format("invalid time '{}'", text));
      }
      seconds = seconds * 10 + static_cast<std::uint64_t>(character - '0');
    }
    return seconds * 1'000'000;
  }

  std::string normalized(text);
  for (char& character : normalized) {
    if (character == 'T') {
      character = ' ';
    }
  }

  std::tm value{};
  const std::time_t now = std::time(nullptr);
  ::localtime_r(&now, &value);

  if (normalized.find('-') != std::string::npos) {
    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    const int matched = std::sscanf(normalized.c_str(), "%d-%d-%d %d:%d:%d", &year, &month, &day,
                                    &hour, &minute, &second);
    if (matched < 3) {
      return sparv::fail(sparv::ErrorCode::invalid_argument,
                         std::format("invalid time '{}'", text));
    }
    value.tm_year = year - 1900;
    value.tm_mon = month - 1;
    value.tm_mday = day;
    if (matched >= 5) {
      value.tm_hour = hour;
      value.tm_min = minute;
    }
    if (matched >= 6) {
      value.tm_sec = second;
    }
  } else {
    int hour = 0;
    int minute = 0;
    int second = 0;
    if (std::sscanf(normalized.c_str(), "%d:%d:%d", &hour, &minute, &second) < 2) {
      return sparv::fail(sparv::ErrorCode::invalid_argument,
                         std::format("invalid time '{}'", text));
    }
    value.tm_hour = hour;
    value.tm_min = minute;
    value.tm_sec = second;
  }
  value.tm_isdst = -1;
  const std::time_t seconds = std::mktime(&value);
  if (seconds == static_cast<std::time_t>(-1)) {
    return sparv::fail(sparv::ErrorCode::invalid_argument, std::format("invalid time '{}'", text));
  }
  return static_cast<std::uint64_t>(seconds) * 1'000'000;
}

[[nodiscard]] sparv::Result<std::uint64_t> parse_size(std::string_view value) {
  std::string_view text = value;
  std::uint64_t factor = 1;
  if (!text.empty()) {
    switch (text.back()) {
    case 'k':
    case 'K':
      factor = 1024;
      text.remove_suffix(1);
      break;
    case 'm':
    case 'M':
      factor = 1024 * 1024;
      text.remove_suffix(1);
      break;
    case 'g':
    case 'G':
      factor = 1024ULL * 1024 * 1024;
      text.remove_suffix(1);
      break;
    default:
      break;
    }
  }
  if (text.empty()) {
    return sparv::fail(sparv::ErrorCode::invalid_argument, std::format("invalid size '{}'", value));
  }
  std::uint64_t number = 0;
  for (const char character : text) {
    if (character < '0' || character > '9') {
      return sparv::fail(sparv::ErrorCode::invalid_argument,
                         std::format("invalid size '{}'", value));
    }
    number = number * 10 + static_cast<std::uint64_t>(character - '0');
  }
  return number * factor;
}

[[nodiscard]] bool looks_like_boot_number(std::string_view text) {
  if (text.empty()) {
    return false;
  }
  std::size_t index = text.front() == '-' ? 1 : 0;
  if (index >= text.size()) {
    return false;
  }
  for (; index < text.size(); ++index) {
    if (text[index] < '0' || text[index] > '9') {
      return false;
    }
  }
  return true;
}

[[nodiscard]] sparv::Result<Arguments> parse_arguments(int argc, char** argv) {
  Arguments arguments;
  for (int index = 1; index < argc; ++index) {
    const std::string_view argument = argv[index];
    const auto next_value = [&](std::string_view option) -> sparv::Result<std::string> {
      if (index + 1 >= argc) {
        return sparv::fail(sparv::ErrorCode::invalid_argument,
                           std::format("{} requires an argument", option));
      }
      return std::string(argv[++index]);
    };

    if (argument == "-u" || argument == "--unit") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.units.push_back(*value);
    } else if (argument == "-k" || argument == "--kernel") {
      arguments.kernel = true;
    } else if (argument == "-p" || argument == "--priority") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      auto severity = sparv::raven::parse_severity(*value);
      if (!severity)
        return std::unexpected(severity.error());
      arguments.priority = *severity;
    } else if (argument == "-b" || argument == "--boot") {
      arguments.boot = 0;
      if (index + 1 < argc && looks_like_boot_number(argv[index + 1])) {
        arguments.boot = std::atoi(argv[++index]);
      }
    } else if (argument.starts_with("--boot=")) {
      arguments.boot = std::atoi(std::string(argument.substr(7)).c_str());
    } else if (argument == "--since" || argument == "--until") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      auto time = parse_time(*value);
      if (!time)
        return std::unexpected(time.error());
      if (argument == "--since") {
        arguments.since = *time;
      } else {
        arguments.until = *time;
      }
    } else if (argument == "-n" || argument == "--lines") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.lines = std::strtoull(value->c_str(), nullptr, 10);
    } else if (argument == "-f" || argument == "--follow") {
      arguments.follow = true;
    } else if (argument == "-o" || argument == "--output") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      if (*value != "short" && *value != "verbose" && *value != "cat") {
        return sparv::fail(sparv::ErrorCode::invalid_argument,
                           std::format("unknown output mode '{}'", *value));
      }
      arguments.output = *value;
    } else if (argument == "--socket") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.socket = *value;
    } else if (argument == "--disk-usage") {
      arguments.disk_usage = true;
    } else if (argument == "--vacuum-size") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      auto size = parse_size(*value);
      if (!size)
        return std::unexpected(size.error());
      arguments.vacuum_size = *size;
    } else if (argument == "--rotate") {
      arguments.rotate = true;
    } else if (argument == "--version") {
      arguments.show_version = true;
    } else if (argument == "--help" || argument == "-h") {
      arguments.show_help = true;
    } else {
      return sparv::fail(sparv::ErrorCode::invalid_argument,
                         std::format("unknown option '{}'", argument));
    }
  }
  return arguments;
}

[[nodiscard]] std::string human_size(std::uint64_t bytes) {
  static constexpr std::array<std::string_view, 5> suffixes{"B", "K", "M", "G", "T"};
  double value = static_cast<double>(bytes);
  std::size_t suffix = 0;
  while (value >= 1024.0 && suffix + 1 < suffixes.size()) {
    value /= 1024.0;
    ++suffix;
  }
  return suffix == 0 ? std::format("{:.0f}{}", value, suffixes[suffix])
                     : std::format("{:.1f}{}", value, suffixes[suffix]);
}

[[nodiscard]] std::string timestamp(std::uint64_t usec) {
  const auto seconds = static_cast<std::time_t>(usec / 1'000'000ULL);
  std::tm local{};
  ::localtime_r(&seconds, &local);
  char stamp[32]{};
  (void)std::strftime(stamp, sizeof(stamp), "%b %e %H:%M:%S", &local);
  return stamp;
}

[[nodiscard]] std::string sanitize(std::string_view message) {
  std::string result;
  result.reserve(message.size());
  for (const char character : message) {
    if (character == '\n') {
      result += "\n    ";
      continue;
    }
    if (character == '\t') {
      result.push_back('\t');
      continue;
    }
    if (static_cast<unsigned char>(character) < 0x20 || character == 0x7f) {
      result += std::format("\\x{:02x}", static_cast<unsigned char>(character));
      continue;
    }
    result.push_back(character);
  }
  return result;
}

[[nodiscard]] std::string field(const sparv::Value& entry, std::string_view key) {
  const auto* value = entry.find(key);
  if (value == nullptr || value->get_string() == nullptr) {
    return {};
  }
  return *value->get_string();
}

[[nodiscard]] std::uint64_t number_field(const sparv::Value& entry, std::string_view key) {
  const auto* value = entry.find(key);
  if (value == nullptr || !value->is_number()) {
    return 0;
  }
  if (value->is_unsigned_integer()) {
    return *value->get_if<std::uint64_t>();
  }
  return static_cast<std::uint64_t>(*value->get_if<std::int64_t>());
}

void print_entry(const sparv::Value& entry, const Arguments& arguments) {
  const auto time = number_field(entry, "time_usec");
  const auto priority = static_cast<std::uint8_t>(number_field(entry, "priority"));
  std::string unit = field(entry, "unit");
  if (unit.empty()) {
    unit = "-";
  }
  const auto message = sanitize(field(entry, "message"));

  if (arguments.output == "cat") {
    std::printf("%s\n", message.c_str());
    return;
  }
  if (arguments.output == "verbose") {
    std::printf("TIME     %s\n", timestamp(time).c_str());
    std::printf("UNIT     %s\n", unit.c_str());
    std::printf("PID      %llu\n", static_cast<unsigned long long>(number_field(entry, "pid")));
    std::printf("PRIORITY %s (%u)\n", std::string(sparv::raven::to_string(priority)).c_str(),
                priority & 7U);
    std::printf("MESSAGE  %s\n\n", message.c_str());
    return;
  }
  std::printf("%s %s %s[%llu]: %s\n", timestamp(time).c_str(), sparv::platform::hostname().c_str(),
              unit.c_str(), static_cast<unsigned long long>(number_field(entry, "pid")),
              message.c_str());
}

[[nodiscard]] sparv::Value build_params(const Arguments& arguments,
                                        std::optional<std::uint64_t> since) {
  sparv::Value params = sparv::Value::Object{};
  std::vector<std::string> units = arguments.units;
  if (arguments.kernel) {
    units.push_back("kernel");
  }
  if (!units.empty()) {
    sparv::Value list = sparv::Value::Array{};
    for (const auto& unit : units) {
      list.push(unit);
    }
    params.set("units", std::move(list));
  }
  if (arguments.priority) {
    params.set("priority", static_cast<std::uint64_t>(*arguments.priority));
  }
  if (arguments.boot) {
    params.set("boot", *arguments.boot);
  }
  if (since) {
    params.set("since_usec", *since);
  } else if (arguments.since) {
    params.set("since_usec", *arguments.since);
  }
  if (arguments.until) {
    params.set("until_usec", *arguments.until);
  }
  if (arguments.lines != 0) {
    params.set("limit", arguments.lines);
  }
  return params;
}

} // namespace

int main(int argc, char** argv) {
  auto parsed = parse_arguments(argc, argv);
  if (!parsed) {
    std::fprintf(stderr, "logctl: %s\n", parsed.error().describe().c_str());
    print_usage(stderr);
    return 2;
  }
  auto& arguments = *parsed;

  if (arguments.show_help) {
    print_usage(stdout);
    return 0;
  }
  if (arguments.show_version) {
    std::printf("logctl %s\n", std::string(sparv::project_version).c_str());
    return 0;
  }

  auto client = sparv::ipc::Client::connect(arguments.socket);
  if (!client) {
    std::fprintf(stderr, "logctl: %s\n", client.error().describe().c_str());
    return 1;
  }

  if (arguments.disk_usage) {
    auto stats = client->call("stats");
    if (!stats) {
      std::fprintf(stderr, "logctl: %s\n", stats.error().describe().c_str());
      return 1;
    }
    const auto usage = number_field(*stats, "disk_usage");
    const auto files = number_field(*stats, "files");
    std::printf("Raven journal is using %s (%llu file(s)).\n", human_size(usage).c_str(),
                static_cast<unsigned long long>(files));
    return 0;
  }
  if (arguments.vacuum_size) {
    sparv::Value params = sparv::Value::Object{};
    params.set("max_size", *arguments.vacuum_size);
    auto result = client->call("vacuum", std::move(params));
    if (!result) {
      std::fprintf(stderr, "logctl: %s\n", result.error().describe().c_str());
      return 1;
    }
    std::printf("Vacuumed %llu file(s), %s remain.\n",
                static_cast<unsigned long long>(number_field(*result, "removed")),
                human_size(number_field(*result, "disk_usage")).c_str());
    return 0;
  }
  if (arguments.rotate) {
    auto result = client->call("rotate");
    if (!result) {
      std::fprintf(stderr, "logctl: %s\n", result.error().describe().c_str());
      return 1;
    }
    std::printf("Rotated journal (%llu file(s)).\n",
                static_cast<unsigned long long>(number_field(*result, "files")));
    return 0;
  }

  const auto print_entries = [&arguments](const sparv::Value& result) {
    const auto* entries = result.find("entries");
    if (entries == nullptr || !entries->is_array()) {
      return;
    }
    for (const auto& entry : *entries->get_array()) {
      print_entry(entry, arguments);
    }
  };

  if (!arguments.follow) {
    auto result = client->call("query", build_params(arguments, std::nullopt));
    if (!result) {
      std::fprintf(stderr, "logctl: %s\n", result.error().describe().c_str());
      return 1;
    }
    print_entries(*result);
    return 0;
  }

  // Follow: poll with an inclusive cursor and skip entries already printed.
  if (arguments.lines == 0) {
    // Show a short tail first, like journalctl -f.
    arguments.lines = 10;
  }
  std::uint64_t cursor = arguments.since.value_or(0);
  std::set<std::string> seen;
  for (;;) {
    auto result = client->call("query", build_params(arguments, cursor));
    if (!result) {
      std::fprintf(stderr, "logctl: %s\n", result.error().describe().c_str());
      return 1;
    }
    const auto* entries = result->find("entries");
    if (entries != nullptr && entries->is_array()) {
      for (const auto& entry : *entries->get_array()) {
        const auto time = number_field(entry, "time_usec");
        const auto key = std::format("{}|{}|{}|{}", time, field(entry, "unit"),
                                     number_field(entry, "pid"), field(entry, "message"));
        if (time == cursor && seen.contains(key)) {
          continue;
        }
        if (time > cursor) {
          cursor = time;
          seen.clear();
        }
        seen.insert(key);
        print_entry(entry, arguments);
      }
    }
    std::fflush(stdout);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
}
