/// Copyright 2023 Google LLC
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

#ifndef SANTA_COMMON_PROCESSTREE_SNTENDPOINTSECURITYADAPTER_H
#define SANTA_COMMON_PROCESSTREE_SNTENDPOINTSECURITYADAPTER_H

#include <EndpointSecurity/EndpointSecurity.h>
#import <Foundation/Foundation.h>

#include "Source/common/es/Message.h"
#include "Source/common/processtree/process_tree.h"

@class SNTConfigurator;
@class SNTProcessAnnotator;

namespace santa::santad::process_tree {

// Inform the tree of the ES event in msg.
// This is idempotent on the tree, so can be called from multiple places with
// the same msg.
void InformFromESEvent(ProcessTree& tree, const santa::Message& msg);

// Publishes the rules of annotators to InformFromESEvent and ScanProcessAnnotations, so an exec
// never reads the configurator. Call at startup, before execs are handled.
void PublishProcessAnnotators(NSArray<SNTProcessAnnotator*>* annotators);

// Applies the published process annotators to processes that are already running.
void ScanProcessAnnotations(ProcessTree& tree);

// Call once after backfill and on configuration notifications. When the stored data hash
// changes, the serial queue publishes the stored list and then runs scan.
dispatch_block_t MakeProcessAnnotationScanCallback(SNTConfigurator* configurator,
                                                   dispatch_queue_t queue, dispatch_block_t scan);

}  // namespace santa::santad::process_tree

#endif  // SANTA_COMMON_PROCESSTREE_SNTENDPOINTSECURITYADAPTER_H
