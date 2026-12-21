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

#ifndef SANTA_SANTAD_SIGNALSCANNER_H
#define SANTA_SANTAD_SIGNALSCANNER_H

#import <Foundation/Foundation.h>

#include <cstdint>
#include <memory>
#include <string>

#import "Source/common/SNTSignal.h"
#import "Source/common/SNTStoredSignalReport.h"
#include "Source/common/ScopedFile.h"

namespace santa {

// Scans closed telemetry spool files for the synced detection signals and
// passes any reports to the handler given to Create(). The implementation is
// chosen at build time.
class SignalScanner {
 public:
  using ReportHandlerBlock = void (^)(NSArray<SNTStoredSignalReport*>*);

  static std::shared_ptr<SignalScanner> Create(uint32_t timeout_secs,
                                               ReportHandlerBlock report_handler);

  virtual ~SignalScanner() = default;

  // Replaces the signal set. Thread-safe.
  virtual void SetSignals(NSArray<SNTSignal*>* signals) = 0;

  // Scans the closed spool file at `path` through `file`, a read-only fd open
  // on it, and returns without waiting for the scan. Holding `file` open lets
  // the scan read the data even if the path is unlinked first.
  virtual void ScanFile(std::string path, std::shared_ptr<ScopedFile> file) = 0;
};

}  // namespace santa

#endif  // SANTA_SANTAD_SIGNALSCANNER_H
