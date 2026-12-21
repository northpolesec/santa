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

#ifndef SANTA_SANTAD_CELV2ENGINE_H
#define SANTA_SANTAD_CELV2ENGINE_H

#import <Foundation/Foundation.h>

#include <functional>
#include <memory>
#include <optional>

#import "Source/common/SNTCachedDecision.h"
#import "Source/common/SNTCommonEnums.h"
#include "Source/common/cel/Annotation.h"
#include "Source/common/cel/TimeWindow.h"
#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "absl/time/time.h"

@class SNTCELFallbackRule;

namespace google::api::expr::runtime {
class BaseActivation;
}  // namespace google::api::expr::runtime

namespace santa {

class EndpointSecurityAPI;
class Message;

namespace santad::process_tree {
class ProcessTree;
}  // namespace santad::process_tree

struct CELEvaluationResult {
  bool succeeded;            // Whether CEL evaluation succeeded
  bool decisionMade;         // If !succeeded, whether a decision was made (fail-closed)
  SNTRuleState resultState;  // If succeeded, the resulting state
  // The kill the expression asked for, carried back rather than written to the
  // decision: only a rule that goes on to decide may record one.
  std::optional<cel::PendingKill> pendingKill;
  // Retained across successful fallbacks and applied only when execution proceeds.
  cel::PendingAnnotations pendingAnnotations;
};

// Sets the GUI/TTY notification suppression flags on the cached decision based
// on which silent-block variant the rule resolved to.
inline void ApplySilentBlock(SNTCachedDecision* cd, SNTRuleState state) {
  switch (state) {
    case SNTRuleStateSilentBlock:
      cd.silentBlockGUI = YES;
      cd.silentBlockTTY = YES;
      break;
    case SNTRuleStateSilentBlockGUI: cd.silentBlockGUI = YES; break;
    case SNTRuleStateSilentBlockTTY: cd.silentBlockTTY = YES; break;
    default: break;
  }
}

// CEL v2 rules and fallback expressions. The implementation is chosen at
// build time. In a build without CEL v2, Create() and CreateActivation()
// return nullptr and CheckRule() returns an error.
class CELv2Engine {
 public:
  static std::unique_ptr<CELv2Engine> Create();
  ~CELv2Engine();

  CELv2Engine(const CELv2Engine&) = delete;
  CELv2Engine& operator=(const CELv2Engine&) = delete;

  // Whether `expr` compiles as a CEL v2 rule.
  static absl::Status CheckRule(absl::string_view expr);

  // The v2 activation for an execution. The arguments are as for
  // CreateCELActivationBlock.
  static std::unique_ptr<::google::api::expr::runtime::BaseActivation> CreateActivation(
      const Message& esMsg, std::shared_ptr<EndpointSecurityAPI> esApi,
      NSString* formattedSigningID, NSString* teamID, BOOL isPlatformBinary, NSDate* signingTime,
      NSDate* secureSigningTime, NSDictionary* entitlements,
      std::shared_ptr<santad::process_tree::ProcessTree> processTree,
      std::function<absl::Time()> now);

  // Evaluates a CEL v2 rule. `activation` must come from CreateActivation().
  CELEvaluationResult EvaluateRule(absl::string_view expr, SNTCachedDecision* cd,
                                   const ::google::api::expr::runtime::BaseActivation& activation,
                                   bool failClosed);

  // Replaces the fallback expressions. Keeps the current ones if there are more
  // than 10 or any fails to compile.
  void SetFallbackRules(NSArray<SNTCELFallbackRule*>* rules);

  bool HasFallbackRules() const;

  // Evaluates the fallback expressions in order. Returns true if one decided.
  // `activation` is called at most once, with useV2 true, and only if there
  // are fallback expressions. Returns false if it returns nullptr.
  bool EvaluateFallbacks(
      SNTCachedDecision* cd, bool failClosed,
      std::unique_ptr<::google::api::expr::runtime::BaseActivation> (^activation)(bool useV2));

 private:
  struct Impl;
  explicit CELv2Engine(std::unique_ptr<Impl> impl);
  std::unique_ptr<Impl> impl_;
};

}  // namespace santa

#endif  // SANTA_SANTAD_CELV2ENGINE_H
