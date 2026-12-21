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

#import "Source/santad/CELActivation.h"

#include <functional>
#include <memory>

#import "Source/common/SigningIDHelpers.h"
#include "Source/common/cel/Activation.h"
#include "Source/common/cel/CELV1.h"
#include "Source/common/es/EndpointSecurityAPI.h"
#include "Source/santad/CELActivationImpl.h"
#include "Source/santad/CELv2Engine.h"

namespace santa {

ActivationCallbackBlock CreateCELActivationBlock(
    const Message& esMsg, NSString* signingID, NSString* teamID, BOOL isPlatformBinary,
    NSDate* signingTime, NSDate* secureSigningTime, NSDictionary* entitlementsDict,
    std::shared_ptr<santad::process_tree::ProcessTree> processTree,
    std::function<absl::Time()> now) {
  std::shared_ptr<EndpointSecurityAPI> esApi = esMsg.ESAPI();
  NSString* formattedSigningID = FormatSigningID(signingID, teamID, isPlatformBinary);

  return ^std::unique_ptr<::google::api::expr::runtime::BaseActivation>(bool useV2) {
    if (useV2) {
      return CELv2Engine::CreateActivation(esMsg, esApi, formattedSigningID, teamID,
                                           isPlatformBinary, signingTime, secureSigningTime,
                                           entitlementsDict, processTree, now);
    }
    return MakeCELActivation<cel::CELV1>(
        esMsg, esApi,
        MakeExecutableFile<cel::CELV1>(formattedSigningID, teamID, isPlatformBinary, signingTime,
                                       secureSigningTime));
  };
}

}  // namespace santa
