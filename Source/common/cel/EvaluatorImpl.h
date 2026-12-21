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

// The bodies of Evaluator<F>. Include only where a family is instantiated.

#ifndef SANTA_COMMON_CEL_EVALUATORIMPL_H
#define SANTA_COMMON_CEL_EVALUATORIMPL_H

#include "Source/common/cel/ActivationImpl.h"
#include "Source/common/cel/Evaluator.h"
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"

// CEL headers have warnings and our config turns them into errors.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wshorten-64-to-32"
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include "cel/expr/checked.pb.h"
#include "cel/expr/syntax.pb.h"
#include "common/ast_proto.h"
#include "compiler/compiler_factory.h"
#include "compiler/standard_library.h"
#include "eval/public/builtin_func_registrar.h"
#include "eval/public/cel_expr_builder_factory.h"
#include "extensions/strings.h"
#include "google/protobuf/message_lite.h"
#pragma clang diagnostic pop

namespace santa {
namespace cel {

// One evaluation fails when its loop steps, counted over every loop in the
// rule, reach this number. This is ARG_MAX, the bytes that a process's
// arguments and environment share, so one pass over all of them fits, and a
// runaway rule still stops.
inline constexpr int kMaxComprehensionIterations = 1048576;

template <typename F>
absl::StatusOr<std::unique_ptr<::cel::Compiler>> CreateCompiler(
    google::protobuf::Arena* arena, bool allowUnspecified) {
  // Create a compiler builder with the generated descriptor pool for protos.
  absl::StatusOr<std::unique_ptr<::cel::CompilerBuilder>> builderStatus =
      ::cel::NewCompilerBuilder(
          google::protobuf::DescriptorPool::generated_pool());
  if (!builderStatus.ok()) {
    return builderStatus.status();
  }
  auto builder = std::move(*builderStatus);

  // Add the standard library.
  if (auto result = builder->AddLibrary(::cel::StandardCompilerLibrary());
      !result.ok()) {
    return result;
  }

  // Add the extensions for string operations like list join
  if (auto result =
          builder->AddLibrary(::cel::extensions::StringsCompilerLibrary());
      !result.ok()) {
    return result;
  }

  if (auto result = F::AddCompilerLibraries(*builder, allowUnspecified);
      !result.ok()) {
    return result;
  }

  // Link the reflection for needed messages so that the CEL compiler can
  // recognize them.
  google::protobuf::LinkMessageReflection<typename F::ExecutionContextT>();

  // Add all the possible variables to the type checker.
  ::cel::TypeCheckerBuilder& checker_builder = builder->GetCheckerBuilder();
  for (const auto& variable :
       Activation<F>::GetVariables(arena, allowUnspecified)) {
    if (auto result = checker_builder.AddVariable(
            ::cel::MakeVariableDecl(variable.first, variable.second));
        !result.ok()) {
      return result;
    }
  }

  // Build and store the compiler.
  return builder->Build();
}

template <typename F>
absl::StatusOr<std::unique_ptr<Evaluator<F>>> Evaluator<F>::Create(
    bool allowUnspecified) {
  auto arena = std::make_unique<google::protobuf::Arena>();

  auto compiler = CreateCompiler<F>(arena.get(), allowUnspecified);
  if (!compiler.ok()) {
    return compiler.status();
  }
  return std::make_unique<Evaluator<F>>(std::move(*compiler), std::move(arena),
                                        allowUnspecified);
}

template <typename F>
absl::StatusOr<std::unique_ptr<::google::api::expr::runtime::CelExpression>>
Evaluator<F>::Compile(absl::string_view expr, google::protobuf::Arena* arena) {
  namespace cel_runtime = ::google::api::expr::runtime;
  if (!compiler_) {
    return absl::InvalidArgumentError("Evaluator not properly initialized");
  }

  // Compile the expression.
  absl::StatusOr<::cel::ValidationResult> result = compiler_->Compile(expr);
  if (!result.ok()) {
    return result.status();
  }
  if (!result->IsValid()) {
    return absl::InvalidArgumentError(result->FormatError());
  }

  // Check the AST for correctness.
  ::cel::expr::CheckedExpr cel_expr;
  if (absl::Status status =
          ::cel::AstToCheckedExpr(*result->GetAst(), &cel_expr);
      !status.ok()) {
    return status;
  }

  // Setup a default environment for building expressions.
  cel_runtime::InterpreterOptions options;
  options.constant_folding = true;
  options.constant_arena = arena;
  options.enable_regex_precompilation = true;
  options.comprehension_max_iterations = kMaxComprehensionIterations;

  std::unique_ptr<cel_runtime::CelExpressionBuilder> builder =
      CreateCelExpressionBuilder(
          google::protobuf::DescriptorPool::generated_pool(),
          google::protobuf::MessageFactory::generated_factory(), options);

  // Register the builtin functions.
  if (auto result = RegisterBuiltinFunctions(builder->GetRegistry(), options);
      !result.ok()) {
    return result;
  }

  // Register string extension functions for runtime
  if (auto result = ::cel::extensions::RegisterStringsFunctions(
          builder->GetRegistry(), options);
      !result.ok()) {
    return result;
  }

  // The same set of functions the compiler declared.
  if (auto result = F::RegisterFunctions(builder->GetRegistry(), options,
                                         allowUnspecified_);
      !result.ok()) {
    return result;
  }

  // Create an expression plan with the checked expression.
  return builder->CreateExpression(&cel_expr);
}

template <typename F>
absl::StatusOr<typename Evaluator<F>::EvaluationResultT> Evaluator<F>::Evaluate(
    const ::google::api::expr::runtime::CelExpression* expression_plan,
    const ActivationT& activation, google::protobuf::Arena* arena,
    PendingAnnotations pendingAnnotations) {
  absl::StatusOr<EvaluationResultT> result =
      EvaluateChecked(expression_plan, activation, arena);
  F::AfterEvaluate(activation.state_, result.ok());
  if (result.ok()) {
    result->pendingAnnotations =
        F::TakeAnnotations(activation.state_, std::move(pendingAnnotations));
  }
  return result;
}

template <typename F>
absl::StatusOr<typename Evaluator<F>::EvaluationResultT>
Evaluator<F>::EvaluateChecked(
    const ::google::api::expr::runtime::CelExpression* expression_plan,
    const ActivationT& activation, google::protobuf::Arena* arena) {
  namespace cel_runtime = ::google::api::expr::runtime;
  F::BeforeEvaluate(activation.state_);

  absl::StatusOr<cel_runtime::CelValue> result =
      expression_plan->Evaluate(activation, arena);
  if (!result.ok()) {
    return result.status();
  }

  // A bool value returns ALLOWLIST for true and BLOCKLIST for false. Anything
  // else is the family's to decode.
  if (bool value; result->GetValue(&value)) {
    return EvaluationResultT(value ? F::ALLOWLIST : F::BLOCKLIST,
                             activation.IsResultCacheable(), std::nullopt,
                             F::GetPendingKill(activation.state_));
  }
  if (auto decoded = F::DecodeResult(*result)) {
    return EvaluationResultT(decoded->value, activation.IsResultCacheable(),
                             decoded->authCooldownMinutes,
                             F::GetPendingKill(activation.state_));
  }

  // clang-format off
  if (const cel_runtime::CelError* value; result->GetValue(&value)) {
    return absl::InvalidArgumentError(value->message());
  }
  // clang-format on

  return absl::InvalidArgumentError(absl::StrCat(
      "expected 'ReturnValue' result got '", result->DebugString(), "'"));
}

template <typename F>
absl::StatusOr<typename Evaluator<F>::EvaluationResultT>
Evaluator<F>::CompileAndEvaluate(absl::string_view cel_expr,
                                 const ActivationT& activation) {
  google::protobuf::Arena arena;
  auto expr = Compile(cel_expr, &arena);
  if (!expr.ok()) {
    return expr.status();
  }
  return Evaluate(expr->get(), activation, &arena);
}

}  // namespace cel
}  // namespace santa

#endif  // SANTA_COMMON_CEL_EVALUATORIMPL_H
