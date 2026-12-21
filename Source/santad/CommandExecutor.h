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

#ifndef SANTA_SANTAD_COMMANDEXECUTOR_H
#define SANTA_SANTAD_COMMANDEXECUTOR_H

#import <Foundation/Foundation.h>

#include <chrono>
#include <memory>

namespace santa {

// The time Sleigh has for a file delete, from when santad receives the request.
inline constexpr std::chrono::minutes kFileDeleteDeadline{14};

// Runs the commands santad receives through the SNTDaemonControlXPC methods
// of the same names. Each method takes the serialized request, returns when
// the command has finished, and returns the serialized response, or nil when
// it has none. The methods can run at the same time on different threads.
// The implementation is chosen at build time.
class CommandExecutor {
 public:
  static std::shared_ptr<CommandExecutor> Create();

  virtual ~CommandExecutor() = default;

  virtual NSData* UploadBinary(NSData* request) = 0;
  virtual NSData* RunPackageInventory(NSData* request) = 0;
  virtual NSData* RunAIAccountInventory(NSData* request) = 0;
  virtual NSData* RunAISessionScan(NSData* request) = 0;
  // deadline is when santad received the request plus kFileDeleteDeadline.
  virtual NSData* DeleteFiles(NSData* request, std::chrono::steady_clock::time_point deadline) = 0;
};

}  // namespace santa

#endif  // SANTA_SANTAD_COMMANDEXECUTOR_H
