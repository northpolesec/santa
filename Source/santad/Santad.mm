/// Copyright 2022 Google Inc. All rights reserved.
/// Copyright 2024 North Pole Security, Inc.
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

#include "Source/santad/Santad.h"
#include "Source/santad/SandboxExpectations.h"

#include <cstdlib>
#include <memory>

#include "Source/common/PowerMonitor.h"
#include "Source/common/PrefixTree.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTKVOManager.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTStoredFileAccessEvent.h"
#import "Source/common/SNTStoredNetworkMountEvent.h"
#import "Source/common/SNTStoredUSBMountEvent.h"
#import "Source/common/SNTXPCNotifierInterface.h"
#import "Source/common/SNTXPCSyncServiceInterface.h"
#include "Source/common/TelemetryEventMap.h"
#include "Source/common/es/ESCacheFlusher.h"
#include "Source/common/es/EndpointSecurityAPI.h"
#include "Source/common/es/Enricher.h"
#include "Source/common/faa/WatchItemPolicy.h"
#include "Source/common/faa/WatchItems.h"
#include "Source/common/processtree/SNTEndpointSecurityAdapter.h"
#include "Source/santad/AdminUserState.h"
#include "Source/santad/CommandExecutor.h"
#include "Source/santad/DaemonConfigBundle.h"
#import "Source/santad/DataLayer/SNTEventTable.h"
#import "Source/santad/DataLayer/SNTRuleTable.h"
#include "Source/santad/EventProviders/AuthResultCache.h"
#include "Source/santad/EventProviders/FAAPolicyProcessor.h"
#import "Source/santad/EventProviders/SNTEndpointSecurityAuthorizer.h"
#import "Source/santad/EventProviders/SNTEndpointSecurityDataFileAccessAuthorizer.h"
#import "Source/santad/EventProviders/SNTEndpointSecurityDeviceManager.h"
#import "Source/santad/EventProviders/SNTEndpointSecurityProcessFileAccessAuthorizer.h"
#import "Source/santad/EventProviders/SNTEndpointSecurityRecorder.h"
#import "Source/santad/EventProviders/SNTEndpointSecurityTamperResistance.h"
#include "Source/santad/Logs/EndpointSecurity/Logger.h"
#import "Source/santad/SNTDaemonControlController.h"
#import "Source/santad/SNTDatabaseController.h"
#import "Source/santad/SNTDecisionCache.h"
#import "Source/santad/SNTLoginWindowSessionHandler.h"
#include "Source/santad/TTYWriter.h"

using santa::AuthResultCache;
using santa::EndpointSecurityAPI;
using santa::Enricher;
using santa::FlushCacheMode;
using santa::FlushCacheReason;
using santa::Logger;
using santa::Metrics;
using santa::PrefixTree;
using santa::TTYWriter;
using santa::Unit;
using santa::WatchItems;

static NSString* ClientModeName(SNTClientMode mode) {
  switch (mode) {
    case SNTClientModeMonitor: return @"Monitor";
    case SNTClientModeLockdown: return @"Lockdown";
    case SNTClientModeStandalone: return @"Standalone";
    default: return @"Unknown";
  }
}

void SantadMain(std::shared_ptr<EndpointSecurityAPI> esapi,
                std::shared_ptr<santa::ESCacheFlusher> es_cache_flusher,
                std::shared_ptr<Logger> logger, std::shared_ptr<Metrics> metrics,
                std::shared_ptr<santa::WatchItems> watch_items, std::shared_ptr<Enricher> enricher,
                std::shared_ptr<AuthResultCache> auth_result_cache,
                MOLXPCConnection* control_connection, SNTCompilerController* compiler_controller,
                SNTNotificationQueue* notifier_queue, SNTSyncdQueue* syncd_queue,
                SNTNetworkExtensionQueue* netext_queue, SNTExecutionController* exec_controller,
                std::shared_ptr<santa::PrefixTree<santa::Unit>> prefix_tree,
                std::shared_ptr<TTYWriter> tty_writer,
                std::shared_ptr<santa::santad::process_tree::ProcessTree> process_tree,
                std::shared_ptr<santa::EntitlementsFilter> entitlements_filter,
                std::shared_ptr<santa::SandboxExpectations> sandbox_expectations) {
  SNTConfigurator* configurator = [SNTConfigurator configurator];

  std::weak_ptr<Metrics> weak_metrics(metrics);

  SNTDaemonControlController* dc =
      [[SNTDaemonControlController alloc] initWithNotificationQueue:notifier_queue
          syncdQueue:syncd_queue
          netExtensionQueue:netext_queue
          logger:logger
          watchItems:watch_items
          sandboxExpectations:sandbox_expectations
          flushCacheBlock:^(FlushCacheMode mode, FlushCacheReason reason) {
            auth_result_cache->FlushCache(mode, reason);
            if (mode != FlushCacheMode::kCompilerDecisionsOnly) {
              [exec_controller flushAuthApprovalCache];
            }
          }
          cacheCountBlock:^NSArray<NSNumber*>*() {
            return auth_result_cache->CacheCounts();
          }
          checkCacheBlock:^SNTAction(SantaVnode vnode) {
            return auth_result_cache->CheckCacheForVnode(vnode).action;
          }
          metricsExportBlock:^(void (^reply)(BOOL)) {
            if (auto m = weak_metrics.lock()) {
              m->Export(reply);
            } else {
              if (reply) reply(NO);
            }
          }
          commandExecutor:santa::CommandExecutor::Create()];

  // Watch for the sync server being removed or replaced, and restore any
  // recorded natural admins if that already happened while the daemon was not
  // running. After the controller init, whose TemporaryAdminMode::Create has
  // already settled any TAM teardown owed from before the restart.
  [dc adminUserState]->SetupFromState();

  control_connection.exportedObject = dc;
  [control_connection resume];

  if ([configurator exportMetrics]) {
    metrics->StartPoll();
  }

  SNTEndpointSecurityDeviceManager* device_client = [[SNTEndpointSecurityDeviceManager alloc]
                            initWithESAPI:esapi
                                  metrics:metrics
                                   logger:logger
                                 enricher:enricher
                          authResultCache:auth_result_cache
                     removableMediaAction:[configurator removableMediaAction]
               removableMediaRemountFlags:[configurator removableMediaRemountFlags]
            encryptedRemovableMediaAction:[configurator encryptedRemovableMediaAction]
      encryptedRemovableMediaRemountFlags:[configurator encryptedRemovableMediaRemountFlags]
                       startupPreferences:[configurator onStartUSBOptions]];

  device_client.deviceBlockCallback = ^(SNTDeviceEvent* event, SNTStoredUSBMountEvent* usbEvent) {
    [syncd_queue addStoredEvent:usbEvent];
    [[notifier_queue.notifierConnection remoteObjectProxy]
        postUSBBlockNotification:event
                    configBundle:santa::USBMountConfigBundle([SNTConfigurator configurator])];
  };

  device_client.networkMountCallback = ^(SNTStoredNetworkMountEvent* event) {
    [syncd_queue addStoredEvent:event];
    [[notifier_queue.notifierConnection remoteObjectProxy]
        postNetworkMountNotification:event
                        configBundle:santa::NetworkMountConfigBundle(
                                         [SNTConfigurator configurator])];
  };

  SNTLoginWindowSessionHandler* lw_session_handler =
      [[SNTLoginWindowSessionHandler alloc] initWithTemporaryAdminMode:[dc temporaryAdminMode]];

  SNTEndpointSecurityRecorder* monitor_client =
      [[SNTEndpointSecurityRecorder alloc] initWithESAPI:esapi
                                                 metrics:metrics
                                                  logger:logger
                                                enricher:enricher
                                      compilerController:compiler_controller
                               loginWindowSessionHandler:lw_session_handler
                                              prefixTree:prefix_tree
                                             processTree:process_tree];

  SNTEndpointSecurityAuthorizer* authorizer_client =
      [[SNTEndpointSecurityAuthorizer alloc] initWithESAPI:esapi
                                                   metrics:metrics
                                            execController:exec_controller
                                        compilerController:compiler_controller
                                           authResultCache:auth_result_cache
                                                 ttyWriter:tty_writer
                                               processTree:process_tree];

  SNTEndpointSecurityTamperResistance* tamper_client = [[SNTEndpointSecurityTamperResistance alloc]
              initWithESAPI:esapi
                    metrics:metrics
                     logger:logger
      antiSuspendSigningIDs:[configurator antiSuspendSigningIDs]
      allowDelegatedSignals:[configurator allowDelegatedSignals]];

  auto faaPolicyProcessor = std::make_shared<santa::FAAPolicyProcessor>(
      [SNTDecisionCache sharedCache], enricher, logger, tty_writer, metrics,
      configurator.fileAccessGlobalLogsPerSec, configurator.fileAccessGlobalWindowSizeSec,
      ^santa::FAAPolicyProcessor::URLTextPair(std::optional<NSString*> event_detail_url,
                                              std::optional<NSString*> event_detail_text) {
        return watch_items->EventDetailLinkInfo(event_detail_url, event_detail_text);
      },
      ^(SNTStoredFileAccessEvent* event, bool sendImmediately) {
        // Only store FAA events if a sync server is configured.
        if (configurator.syncBaseURL) {
          [[SNTDatabaseController eventTable] addStoredEvent:event];

          if (sendImmediately) {
            [syncd_queue addStoredEvent:event];
          }
        }
      });

  SNTEndpointSecurityDataFileAccessAuthorizer* data_faa_client =
      [[SNTEndpointSecurityDataFileAccessAuthorizer alloc]
                        initWithESAPI:esapi
                              metrics:metrics
                               logger:logger
                             enricher:enricher
                   faaPolicyProcessor:std::make_shared<santa::DataFAAPolicyProcessorProxy>(
                                          faaPolicyProcessor)
                            ttyWriter:tty_writer
          findPoliciesForTargetsBlock:^(santa::IterateTargetsBlock iterateBlock) {
            watch_items->FindPoliciesForTargets(iterateBlock);
          }
                       esCacheFlusher:es_cache_flusher];

  data_faa_client.fileAccessDeniedBlock = ^(SNTStoredFileAccessEvent* event, NSString* customMsg,
                                            NSString* customURL, NSString* customText) {
    // TODO: The config state should be an argument to the block.
    SNTConfigState* cs = [[SNTConfigState alloc] initWithConfig:[SNTConfigurator configurator]];
    [[notifier_queue.notifierConnection remoteObjectProxy]
        postFileAccessBlockNotification:event
                          customMessage:customMsg
                              customURL:customURL
                             customText:customText
                            configState:cs];
  };

  SNTEndpointSecurityProcessFileAccessAuthorizer* proc_faa_client =
      [[SNTEndpointSecurityProcessFileAccessAuthorizer alloc]
                        initWithESAPI:esapi
                              metrics:metrics
                   faaPolicyProcessor:std::make_shared<santa::ProcessFAAPolicyProcessorProxy>(
                                          faaPolicyProcessor)
          iterateProcessPoliciesBlock:^(santa::CheckPolicyBlock checkPolicyBlock) {
            watch_items->IterateProcessPolicies(checkPolicyBlock);
          }
                       esCacheFlusher:es_cache_flusher];

  proc_faa_client.fileAccessDeniedBlock = ^(SNTStoredFileAccessEvent* event, NSString* customMsg,
                                            NSString* customURL, NSString* customText) {
    // TODO: The config state should be an argument to the block.
    SNTConfigState* cs = [[SNTConfigState alloc] initWithConfig:[SNTConfigurator configurator]];
    [[notifier_queue.notifierConnection remoteObjectProxy]
        postFileAccessBlockNotification:event
                          customMessage:customMsg
                              customURL:customURL
                             customText:customText
                            configState:cs];
  };

  // Every authorization client is registered before the first subscription.
  // The authorizer is registered first so that it is cleared when a flush has
  // no requester. Only clients with AUTH subscriptions have cached results, so
  // the recorder is not registered. A client that adds an AUTH subscription
  // must be registered here.
  es_cache_flusher->AddClient(authorizer_client);
  es_cache_flusher->AddClient(proc_faa_client);
  es_cache_flusher->AddClient(data_faa_client);
  es_cache_flusher->AddClient(tamper_client);
  es_cache_flusher->AddClient(device_client);

  [authorizer_client registerAuthExecProbe:proc_faa_client];
  [authorizer_client registerAuthExecProbe:data_faa_client];

  [syncd_queue reassessSyncServiceConnectionImmediately];

  dispatch_queue_t annotation_scan_queue = dispatch_queue_create(
      "com.northpolesec.santa.daemon.process_annotation_scan", DISPATCH_QUEUE_SERIAL);
  dispatch_block_t scanProcessAnnotations =
      santa::santad::process_tree::MakeProcessAnnotationScanCallback(
          configurator, annotation_scan_queue, ^{
            if (process_tree) {
              santa::santad::process_tree::ScanProcessAnnotations(*process_tree);
            }
          });

  NSMutableArray<SNTKVOManager*>* kvoObservers = [[NSMutableArray alloc] init];
  [kvoObservers addObjectsFromArray:@[
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(clientMode)
                  type:[NSNumber class]
              callback:^(NSNumber* oldValue, NSNumber* newValue) {
                if ([oldValue longLongValue] == [newValue longLongValue]) {
                  // Note: This case apparently can happen and if not checked
                  // will result in excessive notification messages sent to the
                  // user when calling `postClientModeNotification` below
                  return;
                }

                SNTClientMode clientMode = (SNTClientMode)[newValue longLongValue];

                switch (clientMode) {
                  case SNTClientModeLockdown: [[fallthrough]];
                  case SNTClientModeStandalone:
                    LOGI(@"ClientMode changed: %@ -> %@. Flushing caches.",
                         ClientModeName((SNTClientMode)[oldValue integerValue]),
                         ClientModeName((SNTClientMode)[newValue integerValue]));
                    auth_result_cache->FlushCache(FlushCacheMode::kAllCaches,
                                                  FlushCacheReason::kClientModeChanged);
                    break;
                  case SNTClientModeMonitor: [[fallthrough]];
                  default:
                    LOGI(@"ClientMode changed: %@ -> %@",
                         ClientModeName((SNTClientMode)[oldValue integerValue]),
                         ClientModeName((SNTClientMode)[newValue integerValue]));
                    break;
                }

                [[notifier_queue.notifierConnection remoteObjectProxy]
                    postClientModeNotification:clientMode];
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(syncBaseURL)
                  type:[NSURL class]
              callback:^(NSURL* oldValue, NSURL* newValue) {
                if ((!newValue && !oldValue) ||
                    ([newValue.absoluteString isEqualToString:oldValue.absoluteString])) {
                  return;
                }

                LOGI(@"SyncBaseURL changed: %@ -> %@", oldValue, newValue);

                [syncd_queue reassessSyncServiceConnection];
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(exportMetrics)
                  type:[NSNumber class]
              callback:^(NSNumber* oldValue, NSNumber* newValue) {
                BOOL oldBool = [oldValue boolValue];
                BOOL newBool = [newValue boolValue];
                if (oldBool == NO && newBool == YES) {
                  LOGI(@"ExportMetrics changed: %d -> %d. Starting to export metrics.", oldBool,
                       newBool);
                  metrics->StartPoll();
                } else if (oldBool == YES && newBool == NO) {
                  LOGI(@"ExportMetrics changed: %d -> %d. Stopping export of metrics", oldBool,
                       newBool);
                  metrics->StopPoll();
                }
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(metricExportInterval)
                  type:[NSNumber class]
              callback:^(NSNumber* oldValue, NSNumber* newValue) {
                uint64_t oldInterval = [oldValue unsignedIntValue];
                uint64_t newInterval = [newValue unsignedIntValue];
                if (oldInterval == newInterval) {
                  return;
                }
                LOGI(@"MetricExportInterval changed: %llu -> %llu. Restarting export.", oldInterval,
                     newInterval);
                metrics->SetInterval(newInterval);
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(allowedPathRegex)
                  type:[NSRegularExpression class]
              callback:^(NSRegularExpression* oldValue, NSRegularExpression* newValue) {
                if ((!newValue && !oldValue) ||
                    ([newValue.pattern isEqualToString:oldValue.pattern])) {
                  return;
                }

                LOGI(@"AllowedPathRegex changed. Flushing caches.");
                auth_result_cache->FlushCache(FlushCacheMode::kAllCaches,
                                              FlushCacheReason::kPathRegexChanged);
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(blockedPathRegex)
                  type:[NSRegularExpression class]
              callback:^(NSRegularExpression* oldValue, NSRegularExpression* newValue) {
                if ((!newValue && !oldValue) ||
                    ([newValue.pattern isEqualToString:oldValue.pattern])) {
                  return;
                }

                LOGI(@"BlockedPathRegex changed. Flushing caches.");
                auth_result_cache->FlushCache(FlushCacheMode::kAllCaches,
                                              FlushCacheReason::kPathRegexChanged);
              }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(removableMediaAction)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   SNTRemovableMediaAction oldAction =
                                       (SNTRemovableMediaAction)[oldValue integerValue];
                                   SNTRemovableMediaAction newAction =
                                       (SNTRemovableMediaAction)[newValue integerValue];
                                   if (oldAction == newAction) {
                                     return;
                                   }

                                   LOGI(@"RemovableMediaAction changed: %ld -> %ld",
                                        (long)oldAction, (long)newAction);
                                   device_client.removableMediaAction = newAction;
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(removableMediaRemountFlags)
                                     type:[NSArray class]
                                 callback:^(NSArray* oldValue, NSArray* newValue) {
                                   if (!oldValue && !newValue) {
                                     return;
                                   }

                                   for (id element in newValue) {
                                     if (![element isKindOfClass:[NSString class]]) {
                                       return;
                                     }
                                   }

                                   if ([oldValue isEqualToArray:newValue]) {
                                     return;
                                   }

                                   LOGI(@"RemovableMediaRemountFlags changed: %@ -> %@",
                                        [oldValue componentsJoinedByString:@","],
                                        [newValue componentsJoinedByString:@","]);
                                   device_client.removableMediaRemountFlags = newValue;
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(encryptedRemovableMediaAction)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   SNTRemovableMediaAction oldAction =
                                       (SNTRemovableMediaAction)[oldValue integerValue];
                                   SNTRemovableMediaAction newAction =
                                       (SNTRemovableMediaAction)[newValue integerValue];
                                   if (oldAction == newAction) {
                                     return;
                                   }

                                   LOGI(@"EncryptedRemovableMediaAction changed: %ld -> %ld",
                                        (long)oldAction, (long)newAction);
                                   device_client.encryptedRemovableMediaAction = newAction;
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(encryptedRemovableMediaRemountFlags)
                                     type:[NSArray class]
                                 callback:^(NSArray* oldValue, NSArray* newValue) {
                                   if (!oldValue && !newValue) {
                                     return;
                                   }

                                   for (id element in newValue) {
                                     if (![element isKindOfClass:[NSString class]]) {
                                       return;
                                     }
                                   }

                                   if ([oldValue isEqualToArray:newValue]) {
                                     return;
                                   }

                                   LOGI(@"EncryptedRemovableMediaRemountFlags changed: %@ -> %@",
                                        [oldValue componentsJoinedByString:@","],
                                        [newValue componentsJoinedByString:@","]);
                                   device_client.encryptedRemovableMediaRemountFlags = newValue;
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(antiSuspendSigningIDs)
                                     type:[NSArray class]
                                 callback:^(NSArray* oldValue, NSArray* newValue) {
                                   if ((!oldValue && !newValue) ||
                                       [oldValue isEqualToArray:newValue]) {
                                     return;
                                   }

                                   LOGI(@"AntiSuspendSigningIDs changed");
                                   [tamper_client setAntiSuspendSigningIDs:newValue];
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(allowDelegatedSignals)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   if ([oldValue isEqual:newValue]) return;

                                   LOGI(@"AllowDelegatedSignals changed: %@", newValue);
                                   [tamper_client setAllowDelegatedSignals:[newValue boolValue]];
                                 }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(enableTransitiveRules)
                  type:[NSNumber class]
              callback:^(NSNumber* oldValue, NSNumber* newValue) {
                if ([oldValue isEqual:newValue]) return;

                // Compiler authorizations are cached, so without a flush an
                // already-authorized compiler keeps being marked as one.
                LOGI(@"EnableTransitiveRules changed: %@. Flushing caches.", newValue);
                auth_result_cache->FlushCache(FlushCacheMode::kAllCaches,
                                              FlushCacheReason::kTransitiveRulesChanged);
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(staticRules)
                  type:[NSArray class]
              callback:^(NSArray* oldValue, NSArray* newValue) {
                if ((!oldValue && !newValue) || [oldValue isEqualToArray:newValue]) {
                  return;
                }

                [exec_controller.ruleTable updateStaticRules:newValue];

                LOGI(@"StaticRules changed. Flushing caches.");
                auth_result_cache->FlushCache(FlushCacheMode::kAllCaches,
                                              FlushCacheReason::kStaticRulesChanged);
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(eventLogType)
                  type:[NSNumber class]
              callback:^(NSNumber* oldValue, NSNumber* newValue) {
                NSInteger oldLogType = [oldValue integerValue];
                NSInteger newLogType = [newValue integerValue];

                if (oldLogType == newLogType) {
                  return;
                }

                LOGW(@"EventLogType config changed: %ld -> %ld. Restarting...", oldLogType,
                     newLogType);

                dispatch_semaphore_t sema = dispatch_semaphore_create(0);

                dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
                  logger->Flush();
                  metrics->Export();

                  dispatch_semaphore_signal(sema);
                });

                // Wait for a short amount of time for outstanding data to flush
                dispatch_semaphore_wait(sema, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

                // Forcefully exit. The daemon will be restarted immediately.
                exit(EXIT_SUCCESS);
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(entitlementsTeamIDFilter)
                  type:[NSArray class]
              callback:^(NSArray<NSString*>* oldValue, NSArray<NSString*>* newValue) {
                if ((!oldValue && !newValue) || [oldValue isEqualToArray:newValue]) {
                  return;
                }

                LOGI(@"EntitlementsTeamIDFilter changed: '%@' -> '%@'. Flushing caches.", oldValue,
                     newValue);

                // Get the value from the configurator since it ensures proper types
                entitlements_filter->UpdateTeamIDFilter([configurator entitlementsTeamIDFilter]);

                // Clear the AuthResultCache and ES caches to ensure future
                // execs get SNTCachedDecision entitlement values filtered with
                // the new settings.
                auth_result_cache->FlushCache(FlushCacheMode::kAllCaches,
                                              FlushCacheReason::kEntitlementsTeamIDFilterChanged);
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(entitlementsPrefixFilter)
                  type:[NSArray class]
              callback:^(NSArray<NSString*>* oldValue, NSArray<NSString*>* newValue) {
                if ((!oldValue && !newValue) || [oldValue isEqualToArray:newValue]) {
                  return;
                }

                LOGI(@"EntitlementsPrefixFilter changed: '%@' -> '%@'. Flushing caches.", oldValue,
                     newValue);

                // Get the value from the configurator since it ensures proper types
                entitlements_filter->UpdatePrefixFilter([configurator entitlementsPrefixFilter]);

                // Clear the AuthResultCache and ES caches to ensure future
                // execs get SNTCachedDecision entitlement values filtered with
                // the new settings.
                auth_result_cache->FlushCache(FlushCacheMode::kAllCaches,
                                              FlushCacheReason::kEntitlementsPrefixFilterChanged);
              }],
    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(telemetry)
                  type:[NSArray class]
              callback:^(NSArray* oldValue, NSArray* newValue) {
                if (!oldValue && !newValue) {
                  return;
                }

                // Ensure the new array is composed of strings
                for (id element in newValue) {
                  if (![element isKindOfClass:[NSString class]]) {
                    LOGW(@"Expected type in Telemetry config. Want String. Got: %@: value: %@",
                         [element class], element);
                    return;
                  }
                }

                if ([oldValue isEqualToArray:newValue]) {
                  return;
                }

                LOGI(@"Telemetry changed: %@ -> %@", [oldValue componentsJoinedByString:@","],
                     [newValue componentsJoinedByString:@","]);
                logger->SetTelemetryMask(santa::TelemetryConfigToBitmask(newValue));
                // Push the new bits to santanetd.
                [netext_queue reconcileNetworkExtensionConfig];
              }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(enableSilentTTYMode)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   BOOL oldBool = [oldValue boolValue];
                                   BOOL newBool = [newValue boolValue];

                                   if (oldBool == newBool) {
                                     return;
                                   }

                                   LOGI(@"EnableSilentTTYMode changed: %d -> %d", oldBool, newBool);

                                   tty_writer->EnableSilentTTYMode(newBool);
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(enableMachineIDDecoration)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   BOOL oldBool = [oldValue boolValue];
                                   BOOL newBool = [newValue boolValue];

                                   if (oldBool == newBool) {
                                     return;
                                   }

                                   LOGI(@"EnableMachineIDDecoration changed: %d -> %d", oldBool,
                                        newBool);

                                   logger->UpdateMachineIDLogging();
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(machineID)
                                     type:[NSString class]
                                 callback:^(NSString* oldValue, NSString* newValue) {
                                   if ((!newValue && !oldValue) ||
                                       ([newValue isEqualToString:oldValue])) {
                                     return;
                                   }

                                   LOGI(@"MachineID changed: %@ -> %@", oldValue, newValue);

                                   logger->UpdateMachineIDLogging();
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(enableTelemetryExport)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   BOOL oldBool = [oldValue boolValue];
                                   BOOL newBool = [newValue boolValue];

                                   if (oldBool == newBool) {
                                     return;
                                   }

                                   LOGI(@"EnableTelemetryExport changed: %d -> %d", oldBool,
                                        newBool);

                                   if (newBool) {
                                     LOGW(@"WARNING - Telemetry export is currently in beta. "
                                          @"Configuration and format are subject to change.");
                                     logger->StartTimer();
                                   } else {
                                     logger->StopTimer();
                                   }
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(telemetryExportIntervalSec)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   uint32_t oldInterval = [oldValue unsignedIntValue];
                                   uint32_t newInterval = [newValue unsignedIntValue];

                                   if (oldInterval == newInterval) {
                                     return;
                                   }

                                   LOGI(@"TelemetryExportIntervalSec changed: %u -> %u",
                                        oldInterval, newInterval);

                                   logger->SetTimerInterval(newInterval);
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(telemetryExportTimeoutSec)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   uint32_t oldInterval = [oldValue unsignedIntValue];
                                   uint32_t newInterval = [newValue unsignedIntValue];

                                   if (oldInterval == newInterval) {
                                     return;
                                   }

                                   LOGI(@"TelemetryExportTimeoutSec changed: %u -> %u", oldInterval,
                                        newInterval);

                                   logger->SetTelmetryExportTimeoutSecs(newInterval);
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(telemetryExportBatchThresholdSizeMB)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   uint32_t oldInterval = [oldValue unsignedIntValue];
                                   uint32_t newInterval = [newValue unsignedIntValue];

                                   if (oldInterval == newInterval) {
                                     return;
                                   }

                                   LOGI(@"TelemetryExportBatchThresholdSizeMB changed: %u -> %u",
                                        oldInterval, newInterval);

                                   logger->SetBatchThresholdSizeMB(newInterval);
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(telemetryExportMaxFilesPerBatch)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   uint32_t oldInterval = [oldValue unsignedIntValue];
                                   uint32_t newInterval = [newValue unsignedIntValue];

                                   if (oldInterval == newInterval) {
                                     return;
                                   }

                                   LOGI(@"TelemetryExportMaxFilesPerBatch changed: %u -> %u",
                                        oldInterval, newInterval);

                                   logger->SetMaxFilesPerBatch(newInterval);
                                 }],

    [[SNTKVOManager alloc]
        initWithObject:configurator
              selector:@selector(fileAccessPolicyPlist)
                  type:[NSString class]
              callback:^(NSString* oldValue, NSString* newValue) {
                if ((oldValue && !newValue) || (newValue && ![oldValue isEqualToString:newValue])) {
                  if ([configurator fileAccessPolicy]) {
                    LOGI(@"Ignoring change to FileAccessPolicyPlist "
                         @"because FileAccessPolicy is set");
                    return;
                  }

                  if ([[SNTDatabaseController ruleTable] fileAccessRuleCount] > 0) {
                    LOGI(@"Ignoring change to FileAccessPolicyPlist because file "
                         @"access rules exist from the sync server");
                    return;
                  }

                  LOGI(@"FileAccessPolicyPlist changed: %@ -> %@", oldValue, newValue);
                  watch_items->SetConfigPath(newValue);
                }
              }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(fileAccessPolicy)
                                     type:[NSDictionary class]
                                 callback:^(NSDictionary* oldValue, NSDictionary* newValue) {
                                   if ((oldValue && !newValue) ||
                                       (newValue && ![oldValue isEqualToDictionary:newValue])) {
                                     if ([[SNTDatabaseController ruleTable] fileAccessRuleCount] >
                                         0) {
                                       LOGI(@"Ignoring change to FileAccessPolicy because file "
                                            @"access rules exist from the sync server");
                                       return;
                                     }

                                     LOGI(@"FileAccessPolicy changed");
                                     watch_items->SetConfig(newValue);
                                   }
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(fileAccessPolicyUpdateIntervalSec)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   uint32_t oldInterval = [oldValue unsignedIntValue];
                                   uint32_t newInterval = [newValue unsignedIntValue];

                                   if (oldInterval == newInterval) {
                                     return;
                                   }

                                   LOGI(@"FileAccessPolicyUpdateIntervalSec changed: %u -> %u",
                                        oldInterval, newInterval);

                                   watch_items->SetTimerInterval(newInterval);
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(fileAccessGlobalLogsPerSec)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   uint32_t oldLogPerSec = [oldValue unsignedIntValue];
                                   uint32_t newLogPerSec = [newValue unsignedIntValue];

                                   if ((!oldValue && !newValue) || (oldLogPerSec == newLogPerSec)) {
                                     return;
                                   }

                                   LOGI(@"FileAccessGlobalLogsPerSec changed: %u -> %u",
                                        oldLogPerSec, newLogPerSec);
                                   faaPolicyProcessor->ModifyRateLimiterSettings(
                                       newLogPerSec, configurator.fileAccessGlobalWindowSizeSec);
                                 }],
    [[SNTKVOManager alloc] initWithObject:configurator
                                 selector:@selector(fileAccessGlobalWindowSizeSec)
                                     type:[NSNumber class]
                                 callback:^(NSNumber* oldValue, NSNumber* newValue) {
                                   uint32_t oldWindowSizeSec = [oldValue unsignedIntValue];
                                   uint32_t newWindowSizeSec = [newValue unsignedIntValue];

                                   if ((!oldValue && !newValue) ||
                                       (oldWindowSizeSec == newWindowSizeSec)) {
                                     return;
                                   }

                                   LOGI(@"FileAccessGlobalWindowSizeSec changed: %u -> %u",
                                        oldWindowSizeSec, newWindowSizeSec);
                                   faaPolicyProcessor->ModifyRateLimiterSettings(
                                       configurator.fileAccessGlobalLogsPerSec, newWindowSizeSec);
                                 }],

  ]];

  // Make the compiler happy. The variable is only used to ensure proper lifetime
  // of the SNTKVOManager objects it contains.
  (void)kvoObservers;

  if (process_tree) {
    if (absl::Status status = process_tree->Backfill(); !status.ok()) {
      std::string err = status.ToString();
      LOGE(@"Failed to backfill process tree: %@", @(err.c_str()));
    }
  }
  // Published before the authorizer is enabled, so the first exec sees the stored list, and
  // before the observer is registered, so a newer list that it publishes cannot be replaced.
  santa::santad::process_tree::PublishProcessAnnotators(configurator.processAnnotators);
  // Registered after backfill so that a scan of a partial tree cannot record the list hash.
  [kvoObservers
      addObject:[[SNTKVOManager alloc] initWithObject:configurator
                                             selector:@selector(processAnnotators)
                                                 type:[NSArray class]
                                             callback:^(NSArray* oldValue, NSArray* newValue) {
                                               scanProcessAnnotations();
                                             }]];
  scanProcessAnnotations();

  // IMPORTANT: ES will hold up third party execs until early boot clients make
  // their first subscription. Ensuring the `Authorizer` client is enabled first
  // means that the AUTH EXEC event is subscribed first and Santa can apply
  // execution policy appropriately.
  [authorizer_client enable];

  // FAA clients are enabled by their WatchItems callbacks, which are sent the
  // current state on registration. Registering only after the authorizer's
  // first subscription keeps FAA from subscribing before it.
  watch_items->RegisterDataWatchItemsUpdatedCallback(
      ^(size_t count, const santa::SetPairPathAndType& new_paths,
        const santa::SetPairPathAndType& removed_paths,
        const santa::SetPairPathAndType& new_ancestor_paths,
        const santa::SetPairPathAndType& removed_ancestor_paths) {
        [data_faa_client watchItemsCount:count
                                newPaths:new_paths
                            removedPaths:removed_paths
                        newAncestorPaths:new_ancestor_paths
                    removedAncestorPaths:removed_ancestor_paths];
      });

  watch_items->RegisterProcWatchItemsUpdatedCallback(^(size_t count) {
    [proc_faa_client processWatchItemsCount:count];
  });

  // Tamper protection is not enabled on debug builds.
#ifndef DEBUG
  [tamper_client enable];
#else
  (void)tamper_client;  // Prevent unused variable issues in debug builds
#endif  // DEBUG

  // Kickoff pre-populating the decision cache. This is done after the Authorizer ES client
  // is enabled to ensure that there is no gap between getting the list of processes to
  // backill and the authorizer handling new execs.
  [[SNTDecisionCache sharedCache] backfillDecisionCacheAsync];

  // Start monitoring any watched items
  watch_items->StartTimer();

  [monitor_client enable];
  [device_client enable];

  if ([configurator enableTelemetryExport]) {
    // Delay initial start to allow Santa to stabilize
    LOGW(@"WARNING - Telemetry export is currently in beta. Configuration and format are subject "
         @"to change.");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC),
                   dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                     logger->StartTimer();
                   });
  }

  void (^installNetworkExtension)(NSString* reason) = ^(NSString* reason) {
    LOGD(@"%@, triggering network extension install/upgrade if authorized", reason);
    [dc installNetworkExtensionForce:NO
                               reply:^(BOOL success) {
                                 if (!success) {
                                   LOGD(@"Network extension install skipped "
                                        @"(not enabled, not authorized, or version matches)");
                                 } else {
                                   LOGD(@"Success: triggered network extension install/upgrade");
                                 }
                               }];
  };

  // Trigger network extension install/upgrade if this is the first launch after boot.
  if ([configurator isFirstLaunchAfterBoot]) {
    installNetworkExtension(@"First launch after boot");
  }

  // Trigger network extension install/upgrade when the system wakes up.
  auto power_monitor = santa::PowerMonitor::Create(^(santa::PowerEvent event) {
    if (event == santa::PowerEvent::kHasPoweredOn) {
      installNetworkExtension(@"System woke up");
    }
  });

  [[NSRunLoop mainRunLoop] run];
}
