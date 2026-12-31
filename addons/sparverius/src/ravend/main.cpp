#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <string>
#include <string_view>

#include "sparv/log.hpp"
#include "sparv/platform.hpp"
#include "sparv/version.hpp"

#include "daemon.hpp"

namespace {

struct Arguments {
  sparv::ravend::Options options;
  bool daemonize{false};
  bool show_help{false};
  bool show_version{false};
};

void print_usage(std::FILE* output) {
  std::fprintf(output,
               "usage: ravend [options]\n"
               "\n"
               "  --storage-dir DIR    journal directory (default: /var/log/raven)\n"
               "  --runtime-dir DIR    runtime directory (default: /var/run/raven)\n"
               "  --log-socket PATH    native sender socket (default: <runtime>/log.sock)\n"
               "  --syslog-socket PATH classic syslog socket (default: /var/run/log)\n"
               "  --forward TARGET     forward to TARGET (host[:port], UDP, default port 514)\n"
               "  --max-file-size SIZE rotate a journal file at SIZE (default: 64M)\n"
               "  --max-total-size SIZE keep at most SIZE on disk (default: 1G)\n"
               "  --log-level LEVEL    debug, info, warning or error (default: info)\n"
               "  --daemonize          detach from the terminal\n"
               "  --version            print the version and exit\n"
               "  --help               print this help and exit\n");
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
    case 't':
    case 'T':
      factor = 1024ULL * 1024 * 1024 * 1024;
      text.remove_suffix(1);
      break;
    default:
      break;
    }
  }
  if (text.empty()) {
    return sparv::fail(sparv::ErrorCode::invalid_argument,
                       std::format("invalid size '{}'", value));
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

    if (argument == "--storage-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.storage_dir = *value;
    } else if (argument == "--runtime-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.runtime_dir = *value;
    } else if (argument == "--log-socket") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.log_socket = *value;
    } else if (argument == "--syslog-socket") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.syslog_socket = *value;
    } else if (argument == "--forward") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.forward.push_back(*value);
    } else if (argument == "--max-file-size" || argument == "--max-total-size") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      auto size = parse_size(*value);
      if (!size)
        return std::unexpected(size.error());
      if (argument == "--max-file-size") {
        arguments.options.max_file_size = *size;
      } else {
        arguments.options.max_total_size = *size;
      }
    } else if (argument == "--log-level") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.options.log_level = sparv::log_level_from_string(*value);
    } else if (argument == "--daemonize") {
      arguments.daemonize = true;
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

} // namespace

int main(int argc, char** argv) {
  auto parsed = parse_arguments(argc, argv);
  if (!parsed) {
    std::fprintf(stderr, "ravend: %s\n", parsed.error().describe().c_str());
    print_usage(stderr);
    return 2;
  }
  auto& arguments = *parsed;

  if (arguments.show_help) {
    print_usage(stdout);
    return 0;
  }
  if (arguments.show_version) {
    std::printf("ravend %s\n", std::string(sparv::project_version).c_str());
    return 0;
  }

  sparv::Logger logger(arguments.options.log_level);

  if (arguments.daemonize) {
    if (auto result = sparv::platform::daemonize(); !result) {
      std::fprintf(stderr, "ravend: %s\n", result.error().describe().c_str());
      return 1;
    }
  }

  sparv::ravend::Daemon daemon(std::move(arguments.options), logger);
  if (auto result = daemon.initialize(); !result) {
    std::fprintf(stderr, "ravend: %s\n", result.error().describe().c_str());
    return 1;
  }
  if (auto result = daemon.run(); !result) {
    std::fprintf(stderr, "ravend: %s\n", result.error().describe().c_str());
    return 1;
  }
  return 0;
}
