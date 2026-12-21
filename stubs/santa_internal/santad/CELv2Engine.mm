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

#include "Source/santad/CELv2Engine.h"

namespace santa {

struct CELv2Engine::Impl {};

CELv2Engine::CELv2Engine(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
CELv2Engine::~CELv2Engine() = default;

std::unique_ptr<CELv2Engine> CELv2Engine::Create() {
  return nullptr;
}

absl::Status CELv2Engine::CheckRule(absl::string_view expr) {
  return absl::UnimplementedError("This build does not support CEL v2");
}

std::unique_ptr<::google::api::expr::runtime::BaseActivation> CELv2Engine::CreateActivation(
    const Message& esMsg, std::shared_ptr<EndpointSecurityAPI> esApi, NSString* formattedSigningID,
    NSString* teamID, BOOL isPlatformBinary, NSDate* signingTime, NSDate* secureSigningTime,
    NSDictionary* entitlements, std::shared_ptr<santad::process_tree::ProcessTree> processTree,
    std::function<absl::Time()> now) {
  return nullptr;
}

// Unreachable: Create() never returns an instance.
CELEvaluationResult CELv2Engine::EvaluateRule(
    absl::string_view expr, SNTCachedDecision* cd,
    const ::google::api::expr::runtime::BaseActivation& activation, bool failClosed) {
  return {};
}

void CELv2Engine::SetFallbackRules(NSArray<SNTCELFallbackRule*>* rules) {}

bool CELv2Engine::HasFallbackRules() const {
  return false;
}

bool CELv2Engine::EvaluateFallbacks(
    SNTCachedDecision* cd, bool failClosed,
    std::unique_ptr<::google::api::expr::runtime::BaseActivation> (^activation)(bool useV2)) {
  return false;
}

}  // namespace santa
