#pragma once

// Plain-assert unit test harness: no external test framework.
//
// Each unit/*.cpp file defines plain test functions and a main() that lists
// them for sparv_test::run(); CMake registers one CTest test per file.
// CHECK_* records a failure and continues the test; REQUIRE_* records a
// failure and aborts the current test (it may be used in helper functions).
// Either may be followed by `<< context`, which is only evaluated when the
// check fails, so streaming e.g. result.error() after checking has_value()
// is safe. An optional command-line argument filters tests by substring.

#include <cstdio>
#include <exception>
#include <initializer_list>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace sparv_test {

// Thrown by a failed REQUIRE_* to abort the current test; caught by run().
struct FatalCheck {};

inline int& check_count() {
  static int count = 0;
  return count;
}

inline int& failure_count() {
  static int count = 0;
  return count;
}

inline const char*& current_test() {
  static const char* name = "";
  return name;
}

// Returned by failed(); collects any streamed context, then reports the
// failure (and throws FatalCheck for REQUIRE_*) when the statement ends.
class CheckResult {
public:
  CheckResult(bool fatal, const char* file, int line, std::string expression)
      : fatal_(fatal), file_(file), line_(line), expression_(std::move(expression)) {
    ++failure_count();
  }
  CheckResult(const CheckResult&) = delete;
  CheckResult& operator=(const CheckResult&) = delete;

  ~CheckResult() noexcept(false) {
    std::fprintf(stderr, "FAIL %s (%s:%d): %s", current_test(), file_, line_,
                 expression_.c_str());
    const std::string context = context_.str();
    if (!context.empty()) {
      std::fprintf(stderr, ": %s", context.c_str());
    }
    std::fprintf(stderr, "\n");
    if (fatal_ && std::uncaught_exceptions() == 0) {
      throw FatalCheck{};
    }
  }

  template <typename T> CheckResult& operator<<(const T& value) {
    context_ << value;
    return *this;
  }

private:
  bool fatal_;
  const char* file_;
  int line_;
  std::string expression_;
  std::ostringstream context_;
};

inline CheckResult failed(bool fatal, const char* file, int line, std::string expression) {
  return CheckResult(fatal, file, line, std::move(expression));
}

inline bool counted(bool ok) {
  ++check_count();
  return ok;
}

// Comparisons go through std::cmp_* for standard-integer operands so that
// e.g. CHECK_EQ(size(), 2) does not warn or miscompare across signedness.
// (std::cmp_* rejects bool and the character types; those compare plainly.)
template <typename T>
inline constexpr bool cmp_integer_v =
    std::is_integral_v<T> && !std::is_same_v<T, bool> && !std::is_same_v<T, char> &&
    !std::is_same_v<T, wchar_t> && !std::is_same_v<T, char8_t> &&
    !std::is_same_v<T, char16_t> && !std::is_same_v<T, char32_t>;
template <typename L, typename R> bool equal(L&& lhs, R&& rhs) {
  ++check_count();
  if constexpr (cmp_integer_v<std::decay_t<L>> && cmp_integer_v<std::decay_t<R>>) {
    return std::cmp_equal(lhs, rhs);
  } else {
    return lhs == rhs;
  }
}

template <typename L, typename R> bool not_equal(L&& lhs, R&& rhs) {
  ++check_count();
  if constexpr (cmp_integer_v<std::decay_t<L>> && cmp_integer_v<std::decay_t<R>>) {
    return std::cmp_not_equal(lhs, rhs);
  } else {
    return lhs != rhs;
  }
}

template <typename L, typename R> bool less(L&& lhs, R&& rhs) {
  ++check_count();
  if constexpr (cmp_integer_v<std::decay_t<L>> && cmp_integer_v<std::decay_t<R>>) {
    return std::cmp_less(lhs, rhs);
  } else {
    return lhs < rhs;
  }
}

template <typename L, typename R> bool greater_equal(L&& lhs, R&& rhs) {
  ++check_count();
  if constexpr (cmp_integer_v<std::decay_t<L>> && cmp_integer_v<std::decay_t<R>>) {
    return std::cmp_greater_equal(lhs, rhs);
  } else {
    return lhs >= rhs;
  }
}

struct TestCase {
  const char* name;
  void (*run)();
};

inline int run(int argc, char** argv, std::initializer_list<TestCase> tests) {
  const std::string_view filter = argc > 1 ? argv[1] : "";
  int ran = 0;
  int failed_tests = 0;
  for (const TestCase& test : tests) {
    if (!filter.empty() && std::string_view(test.name).find(filter) == std::string_view::npos) {
      continue;
    }
    ++ran;
    current_test() = test.name;
    const int failures_before = failure_count();
    std::printf("[ RUN ] %s\n", test.name);
    std::fflush(stdout);
    try {
      test.run();
    } catch (const FatalCheck&) {
      // Already reported by the failed REQUIRE_*.
    } catch (const std::exception& error) {
      ++failure_count();
      std::fprintf(stderr, "FAIL %s: uncaught exception: %s\n", test.name, error.what());
    } catch (...) {
      ++failure_count();
      std::fprintf(stderr, "FAIL %s: uncaught unknown exception\n", test.name);
    }
    if (failure_count() != failures_before) {
      ++failed_tests;
      std::printf("[ FAIL ] %s\n", test.name);
    } else {
      std::printf("[ OK ] %s\n", test.name);
    }
  }
  std::printf("%d test(s) ran, %d failed; %d check(s), %d failed\n", ran, failed_tests,
              check_count(), failure_count());
  if (ran == 0) {
    std::fprintf(stderr, "no tests matched filter '%.*s'\n", static_cast<int>(filter.size()),
                 filter.data());
    return 1;
  }
  return failed_tests == 0 ? 0 : 1;
}

} // namespace sparv_test

#define CHECK_TRUE(cond)                                                                           \
  if (::sparv_test::counted(static_cast<bool>(cond))) {                                            \
  } else                                                                                           \
    ::sparv_test::failed(false, __FILE__, __LINE__, "CHECK_TRUE(" #cond ")")
#define CHECK_FALSE(cond)                                                                          \
  if (::sparv_test::counted(!static_cast<bool>(cond))) {                                           \
  } else                                                                                           \
    ::sparv_test::failed(false, __FILE__, __LINE__, "CHECK_FALSE(" #cond ")")
#define CHECK_EQ(lhs, rhs)                                                                         \
  if (::sparv_test::equal((lhs), (rhs))) {                                                         \
  } else                                                                                           \
    ::sparv_test::failed(false, __FILE__, __LINE__, "CHECK_EQ(" #lhs ", " #rhs ")")
#define CHECK_NE(lhs, rhs)                                                                         \
  if (::sparv_test::not_equal((lhs), (rhs))) {                                                     \
  } else                                                                                           \
    ::sparv_test::failed(false, __FILE__, __LINE__, "CHECK_NE(" #lhs ", " #rhs ")")
#define CHECK_LT(lhs, rhs)                                                                         \
  if (::sparv_test::less((lhs), (rhs))) {                                                          \
  } else                                                                                           \
    ::sparv_test::failed(false, __FILE__, __LINE__, "CHECK_LT(" #lhs ", " #rhs ")")
#define CHECK_GE(lhs, rhs)                                                                         \
  if (::sparv_test::greater_equal((lhs), (rhs))) {                                                 \
  } else                                                                                           \
    ::sparv_test::failed(false, __FILE__, __LINE__, "CHECK_GE(" #lhs ", " #rhs ")")

#define REQUIRE_TRUE(cond)                                                                         \
  if (::sparv_test::counted(static_cast<bool>(cond))) {                                            \
  } else                                                                                           \
    ::sparv_test::failed(true, __FILE__, __LINE__, "REQUIRE_TRUE(" #cond ")")
#define REQUIRE_FALSE(cond)                                                                        \
  if (::sparv_test::counted(!static_cast<bool>(cond))) {                                           \
  } else                                                                                           \
    ::sparv_test::failed(true, __FILE__, __LINE__, "REQUIRE_FALSE(" #cond ")")
#define REQUIRE_EQ(lhs, rhs)                                                                       \
  if (::sparv_test::equal((lhs), (rhs))) {                                                         \
  } else                                                                                           \
    ::sparv_test::failed(true, __FILE__, __LINE__, "REQUIRE_EQ(" #lhs ", " #rhs ")")
#define REQUIRE_NE(lhs, rhs)                                                                       \
  if (::sparv_test::not_equal((lhs), (rhs))) {                                                     \
  } else                                                                                           \
    ::sparv_test::failed(true, __FILE__, __LINE__, "REQUIRE_NE(" #lhs ", " #rhs ")")
#define REQUIRE_LT(lhs, rhs)                                                                       \
  if (::sparv_test::less((lhs), (rhs))) {                                                          \
  } else                                                                                           \
    ::sparv_test::failed(true, __FILE__, __LINE__, "REQUIRE_LT(" #lhs ", " #rhs ")")
#define REQUIRE_GE(lhs, rhs)                                                                       \
  if (::sparv_test::greater_equal((lhs), (rhs))) {                                                 \
  } else                                                                                           \
    ::sparv_test::failed(true, __FILE__, __LINE__, "REQUIRE_GE(" #lhs ", " #rhs ")")
