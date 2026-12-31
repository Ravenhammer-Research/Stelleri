#pragma once

#include <concepts>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

namespace sparv {

// Minimal dynamically typed value used by the control protocol and the C++ API.
// It is deliberately small: null, bool, signed/unsigned integer, string, array
// and object. No floating point: unit state does not need it.
class Value {
public:
  using Array = std::vector<Value>;
  using Object = std::map<std::string, Value, std::less<>>;
  using Storage =
      std::variant<std::monostate, bool, std::int64_t, std::uint64_t, std::string, Array, Object>;

  enum class Type {
    null,
    boolean,
    integer,
    unsigned_integer,
    string,
    array,
    object,
  };

  Value() = default;
  Value(std::nullptr_t) {}

  Value(bool value) : storage_(value) {}

  template <std::integral T>
    requires(!std::same_as<std::remove_cv_t<T>, bool>)
  Value(T value) {
    if constexpr (std::is_signed_v<T>) {
      storage_ = static_cast<std::int64_t>(value);
    } else {
      storage_ = static_cast<std::uint64_t>(value);
    }
  }

  Value(std::string value) : storage_(std::move(value)) {}
  Value(std::string_view value) : storage_(std::string(value)) {}
  Value(const char* value) : storage_(std::string(value)) {}
  Value(Array value) : storage_(std::move(value)) {}
  Value(Object value) : storage_(std::move(value)) {}

  [[nodiscard]] Type type() const noexcept;
  [[nodiscard]] bool is_null() const noexcept {
    return std::holds_alternative<std::monostate>(storage_);
  }
  [[nodiscard]] bool is_bool() const noexcept { return std::holds_alternative<bool>(storage_); }
  [[nodiscard]] bool is_integer() const noexcept {
    return std::holds_alternative<std::int64_t>(storage_);
  }
  [[nodiscard]] bool is_unsigned_integer() const noexcept {
    return std::holds_alternative<std::uint64_t>(storage_);
  }
  [[nodiscard]] bool is_number() const noexcept { return is_integer() || is_unsigned_integer(); }
  [[nodiscard]] bool is_string() const noexcept {
    return std::holds_alternative<std::string>(storage_);
  }
  [[nodiscard]] bool is_array() const noexcept { return std::holds_alternative<Array>(storage_); }
  [[nodiscard]] bool is_object() const noexcept { return std::holds_alternative<Object>(storage_); }

  template <typename T> [[nodiscard]] const T* get_if() const noexcept {
    return std::get_if<T>(&storage_);
  }

  template <typename T> [[nodiscard]] T* get_if() noexcept { return std::get_if<T>(&storage_); }

  [[nodiscard]] const std::string* get_string() const noexcept { return get_if<std::string>(); }
  [[nodiscard]] const Array* get_array() const noexcept { return get_if<Array>(); }
  [[nodiscard]] const Object* get_object() const noexcept { return get_if<Object>(); }

  // Object lookup. Returns nullptr when this is not an object or the key is absent.
  [[nodiscard]] const Value* find(std::string_view key) const noexcept;
  [[nodiscard]] Value* find(std::string_view key) noexcept;

  // Mutators. A null value becomes an object/array on first use.
  Value& set(std::string key, Value value);
  Value& push(Value value);

  [[nodiscard]] std::string to_string() const;

  friend bool operator==(const Value&, const Value&) = default;

private:
  Storage storage_{};
};

} // namespace sparv
