/// Copyright 2015 Google Inc. All rights reserved.
/// Copyright 2025 North Pole Security, Inc.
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

#ifndef SANTA_SANTASYNCSERVICE_SNTSYNCPOSTFLIGHTIMPL_H
#define SANTA_SANTASYNCSERVICE_SNTSYNCPOSTFLIGHTIMPL_H

#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTSyncConstants.h"
#import "Source/common/SNTXPCControlInterface.h"
#import "Source/common/String.h"
#import "Source/santasyncservice/SNTSyncConfigBundle.h"
#import "Source/santasyncservice/SNTSyncPostflight.h"
#import "Source/santasyncservice/SNTSyncState.h"
#include "Source/santasyncservice/SyncV1.h"
#include "google/protobuf/arena.h"

namespace santa {

template <typename P>
BOOL Postflight(SNTSyncPostflight* self) {
  google::protobuf::Arena arena;
  auto req = google::protobuf::Arena::Create<typename P::PostflightRequestT>(&arena);
  req->set_machine_id(santa::NSStringToUTF8String(self.syncState.machineID));
  req->set_rules_received(static_cast<uint32_t>(self.syncState.rulesReceived));
  req->set_rules_processed(static_cast<uint32_t>(self.syncState.rulesProcessed));

  switch (self.syncState.syncType) {
    case SNTSyncTypeNormal: req->set_sync_type(P::NORMAL); break;
    case SNTSyncTypeClean: req->set_sync_type(P::CLEAN); break;
    case SNTSyncTypeCleanAll: req->set_sync_type(P::CLEAN_ALL); break;
  }

  id<SNTDaemonControlXPC> rop = [self.daemonConn synchronousRemoteObjectProxy];
  __block RuleHashes hashes;
  [rop databaseRulesHash:^(NSString* execRulesHash, NSString* faaRulesHash, NSString* nfRulesHash,
                           NSString* signalRulesHash) {
    hashes = {execRulesHash, faaRulesHash, nfRulesHash, signalRulesHash};
    req->set_rules_hash(santa::NSStringToUTF8String(execRulesHash));
  }];
  P::ExtendPostflightRequest(req, self.syncState, hashes);

  typename P::PostflightResponseT response;
  [self performRequest:[self requestWithMessage:req] intoMessage:&response timeout:30];
  [rop updateSyncSettings:PostflightConfigBundle(self.syncState)
                    reply:^{
                    }];

  return YES;
}

}  // namespace santa

#endif  // SANTA_SANTASYNCSERVICE_SNTSYNCPOSTFLIGHTIMPL_H
