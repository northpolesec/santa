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

// Builds an Activation<F> for an execution: the fields every family shares.

#ifndef SANTA_SANTAD_CELACTIVATIONIMPL_H
#define SANTA_SANTAD_CELACTIVATIONIMPL_H

#import <Foundation/Foundation.h>
#include <bsm/libbsm.h>

#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "Source/common/String.h"
#include "Source/common/cel/Activation.h"
#include "Source/common/es/EndpointSecurityAPI.h"
#include "Source/common/es/Message.h"

namespace santa {

// The target fields every family shares. The family may add more before the
// file goes into the activation.
template <typename F>
std::unique_ptr<typename F::ExecutableFileT> MakeExecutableFile(NSString* formattedSigningID,
                                                                NSString* teamID,
                                                                BOOL isPlatformBinary,
                                                                NSDate* signingTime,
                                                                NSDate* secureSigningTime) {
  auto f = std::make_unique<typename F::ExecutableFileT>();
  if (formattedSigningID) {
    f->set_signing_id(NSStringToUTF8String(formattedSigningID));
  }
  if (signingTime) {
    f->mutable_signing_time()->set_seconds(signingTime.timeIntervalSince1970);
  }
  if (secureSigningTime) {
    f->mutable_secure_signing_time()->set_seconds(secureSigningTime.timeIntervalSince1970);
  }
  f->set_is_platform_binary(isPlatformBinary);
  if (teamID) {
    f->set_team_id(NSStringToUTF8String(teamID));
  }
  return f;
}

// The activation with the lazy lookups every family shares. `state` constructs
// the family's State.
//
// `api` is taken by value so the lookups own it: a caller may release the
// block that built the activation as soon as it has the activation.
//
// Note: the lookups capture a reference to the Message object, so the
// activation must not be used after the Message object is destroyed.
template <typename F, typename... StateArgs>
std::unique_ptr<cel::Activation<F>> MakeCELActivation(
    const Message& esMsg, std::shared_ptr<EndpointSecurityAPI> api,
    std::unique_ptr<typename F::ExecutableFileT> file, StateArgs&&... state) {
  return std::make_unique<cel::Activation<F>>(
      std::move(file),
      ^std::vector<std::string>() {
        return api->ExecArgs(&esMsg->event.exec);
      },
      ^std::map<std::string, std::string>() {
        return api->ExecEnvs(&esMsg->event.exec);
      },
      ^std::map<std::string, std::vector<std::string>>() {
        return api->ExecEnvValues(&esMsg->event.exec);
      },
      ^uid_t() {
        return audit_token_to_euid(esMsg->event.exec.target->audit_token);
      },
      ^std::string() {
        es_file_t* f = esMsg->event.exec.cwd;
        if (!f) return std::string();
        return std::string(f->path.data, f->path.length);
      },
      ^std::string() {
        es_file_t* f = esMsg->event.exec.target->executable;
        if (!f) return std::string();
        return std::string(f->path.data, f->path.length);
      },
      std::forward<StateArgs>(state)...);
}

}  // namespace santa

#endif  // SANTA_SANTAD_CELACTIVATIONIMPL_H
