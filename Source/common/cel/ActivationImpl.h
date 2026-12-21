/// Copyright 2026 North Pole Security, Inc.
///
/// Licensed under the Apache License, Version 2.0 (the "License");
/// you may not use this file except in compliance with the License.
/// You may obtain a copy of the License at
///
///     http://www.apache.org/licenses/LICENSE-2.0
///
/// Unless required by applicable law or agreed to in writing, software
/// distributed under the License is distributed on an "AS IS" BASIS,
/// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
/// See the License for the specific language governing permissions and
/// limitations under the License.

// The bodies of Activation<F>. Include only where a family is instantiated.

#ifndef SANTA_COMMON_CEL_ACTIVATIONIMPL_H
#define SANTA_COMMON_CEL_ACTIVATIONIMPL_H

#include "Source/common/cel/Activation.h"

// CEL headers have warnings and our config turns them into errors.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include "common/type.h"
#include "eval/public/containers/container_backed_list_impl.h"
#include "eval/public/containers/container_backed_map_impl.h"
#include "eval/public/structs/cel_proto_wrapper.h"
#pragma clang diagnostic pop

namespace santa {
namespace cel {

namespace activation_internal {

namespace cel_runtime = ::google::api::expr::runtime;

inline cel_runtime::CelValue CreateCELValue(int64_t v,
                                            google::protobuf::Arena*) {
  return cel_runtime::CelValue::CreateInt64(v);
}

inline cel_runtime::CelValue CreateCELValue(uid_t v, google::protobuf::Arena*) {
  return cel_runtime::CelValue::CreateUint64(v);
}

inline cel_runtime::CelValue CreateCELValue(const std::string& v,
                                            google::protobuf::Arena* arena) {
  return cel_runtime::CelValue::CreateString(
      cel_runtime::CelValue::StringHolder(
          arena->Create<std::string>(arena, v)));
}

template <typename T>
cel_runtime::CelValue CreateCELValue(const std::vector<T>& v,
                                     google::protobuf::Arena* arena) {
  std::vector<cel_runtime::CelValue> values;
  for (const auto& value : v) {
    values.push_back(CreateCELValue(value, arena));
  }
  return cel_runtime::CelValue::CreateList(
      arena->Create<cel_runtime::ContainerBackedListImpl>(arena, values));
}

template <typename K, typename V>
cel_runtime::CelValue CreateCELValue(const std::map<K, V>& v,
                                     google::protobuf::Arena* arena) {
  cel_runtime::CelMapBuilder* builder =
      arena->Create<cel_runtime::CelMapBuilder>(arena);
  for (const auto& pair : v) {
    (void)builder->Add(CreateCELValue(pair.first, arena),
                       CreateCELValue(pair.second, arena));
  }
  return cel_runtime::CelValue::CreateMap(builder);
}

inline ::cel::Type CELType(google::protobuf::FieldDescriptor::CppType type,
                           const google::protobuf::Descriptor* messageType) {
  switch (type) {
    case ::google::protobuf::FieldDescriptor::CPPTYPE_STRING:
      return ::cel::StringType();
    case ::google::protobuf::FieldDescriptor::CPPTYPE_MESSAGE:
      return ::cel::Type::Message(messageType);
    case ::google::protobuf::FieldDescriptor::CPPTYPE_INT64:
      [[fallthrough]];
    case ::google::protobuf::FieldDescriptor::CPPTYPE_UINT64:
      [[fallthrough]];
    case ::google::protobuf::FieldDescriptor::CPPTYPE_INT32:
      [[fallthrough]];
    case ::google::protobuf::FieldDescriptor::CPPTYPE_UINT32:
      [[fallthrough]];
    case ::google::protobuf::FieldDescriptor::CPPTYPE_ENUM:
      return ::cel::IntType();
    case ::google::protobuf::FieldDescriptor::CPPTYPE_BOOL:
      return ::cel::BoolType();
    case ::google::protobuf::FieldDescriptor::CPPTYPE_DOUBLE:
      [[fallthrough]];
    case ::google::protobuf::FieldDescriptor::CPPTYPE_FLOAT:
      return ::cel::DoubleType();
  }
}

}  // namespace activation_internal

template <typename F>
std::optional<::google::api::expr::runtime::CelValue> Activation<F>::FindValue(
    absl::string_view name, google::protobuf::Arena* arena) const {
  using activation_internal::CreateCELValue;
  namespace cel_runtime = ::google::api::expr::runtime;

  if (auto value = F::FindValue(state_, name, arena)) {
    return value;
  }

  // Handle the fields from the CELContext message.
  if (name == "target" && file_ != nullptr) {
    return cel_runtime::CelProtoWrapper::CreateMessage(file_.get(), arena);
  } else if (name == "args") {
    if (!argsValue_) argsValue_ = CreateCELValue(args_(), &valueArena_);
    return argsValue_;
  } else if (name == "envs") {
    if (!envsValue_) envsValue_ = CreateCELValue(envs_(), &valueArena_);
    return envsValue_;
  } else if (name == "env_values") {
    if (!envValuesValue_) {
      envValuesValue_ = CreateCELValue(envValues_(), &valueArena_);
    }
    return envValuesValue_;
  } else if (name == "euid") {
    return CreateCELValue(euid_(), arena);
  } else if (name == "cwd") {
    return CreateCELValue(cwd_(), arena);
  } else if (name == "path") {
    return CreateCELValue(path_(), arena);
  }
  return {};
}

template <typename F>
std::vector<const ::google::api::expr::runtime::CelFunction*>
Activation<F>::FindFunctionOverloads(absl::string_view name) const {
  return F::FindFunctionOverloads(state_, name);
}

template <typename F>
std::vector<std::pair<absl::string_view, ::cel::Type>>
Activation<F>::GetVariables(google::protobuf::Arena* arena,
                            bool includeUnspecified) {
  std::vector<std::pair<absl::string_view, ::cel::Type>> v;

  // The return values, so that users can write ALLOWLIST rather than the
  // qualified enum name, and whatever else the family adds.
  F::AddVariables(v, arena, includeUnspecified);

  // Now add all the fields from the CELContext message.
  auto ctxDescriptor = F::ExecutionContext_descriptor();
  for (int i = 0; i < ctxDescriptor->field_count(); i++) {
    auto field = ctxDescriptor->field(i);

    // The proto's map<string, ListValue> would be map(string, list(dyn)).
    // Every element is a string, and declaring that lets the checker reject a
    // rule such as `env_values.X.exists(v, v == 1)` when it is compiled.
    if (field->name() == "env_values") {
      v.push_back(
          {field->name(),
           ::cel::MapType(arena, ::cel::StringType(),
                          ::cel::ListType(arena, ::cel::StringType()))});
      continue;
    }

    ::cel::Type type;
    if (field->is_map()) {
      auto msgType = field->message_type();
      auto key = msgType->field(0);
      auto value = msgType->field(1);
      type = ::cel::MapType(
          arena,
          activation_internal::CELType(key->cpp_type(), key->message_type()),
          activation_internal::CELType(value->cpp_type(),
                                       value->message_type()));
    } else if (field->is_repeated()) {
      type =
          ::cel::ListType(arena, activation_internal::CELType(
                                     field->cpp_type(), field->message_type()));
    } else {
      type = activation_internal::CELType(field->cpp_type(),
                                          field->message_type());
    }

    v.push_back({field->name(), type});
  }

  return v;
}

template <typename F>
bool Activation<F>::IsResultCacheable() const {
  if (args_.HasValue() || envs_.HasValue() || envValues_.HasValue() ||
      euid_.HasValue() || cwd_.HasValue() || path_.HasValue()) {
    return false;
  }
  return F::IsCacheable(state_);
}

}  // namespace cel
}  // namespace santa

#endif  // SANTA_COMMON_CEL_ACTIVATIONIMPL_H
