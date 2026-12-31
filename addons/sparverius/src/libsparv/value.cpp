#include "sparv/value.hpp"

#include <format>

namespace sparv {

Value::Type Value::type() const noexcept {
  switch (storage_.index()) {
  case 0:
    return Type::null;
  case 1:
    return Type::boolean;
  case 2:
    return Type::integer;
  case 3:
    return Type::unsigned_integer;
  case 4:
    return Type::string;
  case 5:
    return Type::array;
  case 6:
    return Type::object;
  default:
    return Type::null;
  }
}

const Value* Value::find(std::string_view key) const noexcept {
  const auto* object = get_object();
  if (object == nullptr) {
    return nullptr;
  }
  const auto it = object->find(key);
  return it == object->end() ? nullptr : &it->second;
}

Value* Value::find(std::string_view key) noexcept {
  auto* object = std::get_if<Object>(&storage_);
  if (object == nullptr) {
    return nullptr;
  }
  const auto it = object->find(key);
  return it == object->end() ? nullptr : &it->second;
}

Value& Value::set(std::string key, Value value) {
  if (!is_object()) {
    storage_ = Object{};
  }
  std::get<Object>(storage_).insert_or_assign(std::move(key), std::move(value));
  return *this;
}

Value& Value::push(Value value) {
  if (!is_array()) {
    storage_ = Array{};
  }
  std::get<Array>(storage_).push_back(std::move(value));
  return *this;
}

namespace {

void append_escaped(std::string& out, std::string_view text) {
  out.push_back('"');
  for (const char c : text) {
    switch (c) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\t':
      out += "\\t";
      break;
    default:
      out.push_back(c);
      break;
    }
  }
  out.push_back('"');
}

void append_value(std::string& out, const Value& value) {
  switch (value.type()) {
  case Value::Type::null:
    out += "null";
    break;
  case Value::Type::boolean:
    out += *value.get_if<bool>() ? "true" : "false";
    break;
  case Value::Type::integer:
    out += std::format("{}", *value.get_if<std::int64_t>());
    break;
  case Value::Type::unsigned_integer:
    out += std::format("{}", *value.get_if<std::uint64_t>());
    break;
  case Value::Type::string:
    append_escaped(out, *value.get_string());
    break;
  case Value::Type::array: {
    out.push_back('[');
    bool first = true;
    for (const auto& item : *value.get_array()) {
      if (!first) {
        out += ", ";
      }
      first = false;
      append_value(out, item);
    }
    out.push_back(']');
    break;
  }
  case Value::Type::object: {
    out.push_back('{');
    bool first = true;
    for (const auto& [key, item] : *value.get_object()) {
      if (!first) {
        out += ", ";
      }
      first = false;
      append_escaped(out, key);
      out += ": ";
      append_value(out, item);
    }
    out.push_back('}');
    break;
  }
  }
}

} // namespace

std::string Value::to_string() const {
  std::string out;
  append_value(out, *this);
  return out;
}

} // namespace sparv
