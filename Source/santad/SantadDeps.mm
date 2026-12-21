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

#include "Source/santad/SantadDeps.h"

#include <cstdlib>
#include <memory>

#include "Source/common/RingBuffer.h"
#import "Source/common/SNTExportConfiguration.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTMetricSet.h"
#import "Source/common/SNTStoredSignalReport.h"
#import "Source/common/SNTStrengthify.h"
#import "Source/common/SNTXPCControlInterface.h"
#include "Source/common/TelemetryEventMap.h"
#include "Source/common/es/EndpointSecurityAPI.h"
#include "Source/common/es/EnrichedTypes.h"
#include "Source/common/es/Message.h"
#include "Source/common/faa/WatchItems.h"
#include "Source/common/processtree/annotations/configured.h"
#include "Source/common/processtree/annotations/originator.h"
#include "Source/common/processtree/process_tree.h"
#import "Source/santad/DataLayer/SNTEventTable.h"
#import "Source/santad/DataLayer/SNTRuleTable.h"
#include "Source/santad/EntitlementsFilter.h"
#include "Source/santad/PendingExecCoordinator.h"
#import "Source/santad/SNTBelievableClock.h"
#import "Source/santad/SNTDatabaseController.h"
#import "Source/santad/SNTDecisionCache.h"
#import "Source/santad/SNTNetworkExtensionQueue.h"
#import "Source/santad/SNTPolicyProcessor.h"
#import "Source/santad/SNTTimedRuleKills.h"
#include "Source/santad/SignalScanner.h"
#include "Source/santad/TTYWriter.h"
#include "Source/santad/TelemetryExporter.h"

using santa::AuthResultCache;
using santa::Enricher;
using santa::Logger;
using santa::Metrics;
using santa::PrefixTree;
using santa::SignalScanner;
using santa::TelemetryExporter;
using santa::TTYWriter;
using santa::WatchItems;

namespace santa {

std::unique_ptr<SantadDeps> SantadDeps::Create(SNTConfigurator* configurator,
                                               SNTMetricSet* metric_set,
                                               santa::ProcessControlBlock processControlBlock) {
  // TODO(mlw): The XPC interfaces should be injectable. Could either make a new
  // protocol defining appropriate methods or accept values as params.
  MOLXPCConnection* control_connection =
      [[MOLXPCConnection alloc] initServerWithName:[SNTXPCControlInterface serviceID]];
  if (!control_connection) {
    LOGE(@"Failed to initialize control connection.");
    exit(EXIT_FAILURE);
  }

  control_connection.privilegedInterface = [SNTXPCControlInterface controlInterface];
  control_connection.unprivilegedInterface = [SNTXPCUnprivilegedControlInterface controlInterface];

  SNTRuleTable* rule_table = [SNTDatabaseController ruleTable];
  if (!rule_table) {
    LOGE(@"Failed to initialize rule table.");
    exit(EXIT_FAILURE);
  }
  // Prime the lazily-computed critical system binaries now, at startup, so the
  // expensive hashing/codesigning doesn't block the first AUTH decision.
  [[SNTDecisionCache sharedCache]
      setCriticalSystemDecisions:rule_table.criticalSystemBinaries.allValues];

  SNTEventTable* event_table = [SNTDatabaseController eventTable];
  if (!event_table) {
    LOGE(@"Failed to initialize event table.");
    exit(EXIT_FAILURE);
  }

  // Shared by the compiler controller, which creates transitive rules, and the
  // exec controller, which holds executions waiting for them.
  auto pending_exec_coordinator = std::make_shared<santa::PendingExecCoordinator>();
  SNTCompilerController* compiler_controller =
      [[SNTCompilerController alloc] initWithPendingExecCoordinator:pending_exec_coordinator];
  if (!compiler_controller) {
    LOGE(@"Failed to initialize compiler controller.");
    exit(EXIT_FAILURE);
  }

  auto ringbuf = std::make_unique<RingBuffer<NSMutableDictionary*>>(10);
  SNTNotificationQueue* notifier_queue =
      [[SNTNotificationQueue alloc] initWithRingBuffer:std::move(ringbuf)];
  if (!notifier_queue) {
    LOGE(@"Failed to initialize notification queue.");
    exit(EXIT_FAILURE);
  }

  // The clock every time window and every deadline is judged against: the
  // minimum believable time, which no change to the system clock can move
  // backwards. Created before the components that read it, since constructing
  // it is what records this daemon start's reading.
  SNTBelievableClock* believable_clock =
      [[SNTBelievableClock alloc] initWithConfigurator:configurator];
  if (!believable_clock) {
    LOGE(@"Failed to initialize the believable clock.");
    exit(EXIT_FAILURE);
  }

  // Owns the kills asked for by CEL rules using policy_for_range(...,
  // kill_on_expiry(policy)): the exec controller records an entry when an
  // in-window execution is allowed, and this settles the entries a previous
  // daemon left behind. A default-constructed KillEnv is the real syscalls.
  SNTTimedRuleKills* timed_rule_kills =
      [[SNTTimedRuleKills alloc] initWithNotifierQueue:notifier_queue
                                             ruleTable:rule_table
                                          configurator:configurator
                                                 clock:believable_clock
                                               killEnv:santa::KillEnv()];
  if (!timed_rule_kills) {
    LOGE(@"Failed to initialize timed rule kills.");
    exit(EXIT_FAILURE);
  }
  [timed_rule_kills resumeFromSavedState];

  SNTSyncdQueue* syncd_queue = [[SNTSyncdQueue alloc] initWithCacheSize:1024];
  if (!syncd_queue) {
    LOGE(@"Failed to initialize syncd queue.");
    exit(EXIT_FAILURE);
  }

  std::shared_ptr<::TTYWriter> tty_writer = TTYWriter::Create(configurator.enableSilentTTYMode);
  if (!tty_writer) {
    LOGE(@"Failed to initialize TTY writer");
    exit(EXIT_FAILURE);
  }

  std::shared_ptr<santa::EntitlementsFilter> entitlements_filter = EntitlementsFilter::Create(
      configurator.entitlementsTeamIDFilter, configurator.entitlementsPrefixFilter);
  [[SNTDecisionCache sharedCache] setEntitlementsFilter:entitlements_filter];

  // Create ProcessTree early so it can be passed to policy processor and exec controller
  std::shared_ptr<santa::santad::process_tree::ProcessTree> process_tree;
  std::vector<std::unique_ptr<santa::santad::process_tree::Annotator>> annotators;

  annotators.emplace_back(std::make_unique<santa::santad::process_tree::ConfiguredAnnotator>());

  // CELAnnotator is deliberately absent: it inherits via Annotator::Propagate,
  // which the tree drives from the annotation already on the ancestor, so it
  // needs no entry here.
  for (NSString* annotation in [configurator enabledProcessAnnotations]) {
    if ([[annotation lowercaseString] isEqualToString:@"originator"]) {
      annotators.emplace_back(std::make_unique<santa::santad::process_tree::OriginatorAnnotator>());
    } else {
      LOGW(@"Unrecognized process annotation %@", annotation);
    }
  }

  SNTMetricCounter* late_inserts =
      [metric_set counterWithName:@"/santa/process_tree/late_insert_count"
                       fieldNames:@[ @"event" ]
                         helpText:@"Fork and exec events older than the removal grace. "
                                  @"annotation_exists() never counts their processes."];
  auto tree_status = santa::santad::process_tree::CreateTree(
      std::move(annotators), [late_inserts](santa::santad::process_tree::EventKind kind) {
        [late_inserts incrementForFieldValues:@[
          kind == santa::santad::process_tree::EventKind::kFork ? @"fork" : @"exec"
        ]];
      });
  if (!tree_status.ok()) {
    LOGE(@"Failed to create process tree: %@", @(tree_status.status().ToString().c_str()));
    exit(EXIT_FAILURE);
  }
  process_tree = *tree_status;

  SNTPolicyProcessor* policy_processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:rule_table
                                 entitlementsFilter:entitlements_filter];

  std::shared_ptr<::PrefixTree<Unit>> prefix_tree = std::make_shared<::PrefixTree<Unit>>();

  // TODO(bur): Add KVO handling for fileChangesPrefixFilters.
  NSArray<NSString*>* prefix_filters =
      [@[ @"/.", @"/dev/" ] arrayByAddingObjectsFromArray:[configurator fileChangesPrefixFilters]];
  for (NSString* filter in prefix_filters) {
    prefix_tree->InsertPrefix([filter fileSystemRepresentation], Unit {});
  }

  std::shared_ptr<EndpointSecurityAPI> esapi = std::make_shared<EndpointSecurityAPI>();
  if (!esapi) {
    LOGE(@"Failed to create ES API wrapper.");
    exit(EXIT_FAILURE);
  }

  size_t spool_file_threshold_bytes = [configurator spoolDirectoryFileSizeThresholdKB] * 1024;
  size_t spool_dir_threshold_bytes = [configurator spoolDirectorySizeThresholdMB] * 1024 * 1024;
  uint64_t spool_flush_timeout_ms = [configurator spoolDirectoryEventMaxFlushTimeSec] * 1000;
  uint32_t telemetry_export_frequency_secs = [configurator telemetryExportIntervalSec];

  std::shared_ptr<SignalScanner> signal_scanner = SignalScanner::Create(
      [configurator telemetryExportTimeoutSec], ^(NSArray<SNTStoredSignalReport*>* reports) {
        // Persist first so the reports survive an upload failure (and a later sync re-tries).
        // Storage deduplicates repeated firings of the same signal; only the stored subset is
        // uploaded so a misconfigured signal can't flood the server with identical reports.
        reports = [[SNTDatabaseController eventTable] addStoredSignalReports:reports];
        if (reports.count == 0) return;
        // Attempt an immediate out-of-band upload over the persistent sync service connection. The
        // sync service deletes the reports on success and otherwise leaves them for the next sync.
        [syncd_queue uploadSignalReports:reports];
      });
  // Set initial signal set, to be updated on each sync (see signalRulesChangedCallback below).
  signal_scanner->SetSignals([rule_table retrieveAllSignals]);

  std::shared_ptr<::Logger> logger = Logger::Create(
      esapi, TelemetryExporter::Create(),
      ^SNTExportConfiguration*() {
        return [configurator exportConfig];
      },
      ^(std::string path, std::shared_ptr<santa::ScopedFile> file) {
        signal_scanner->ScanFile(std::move(path), std::move(file));
      },
      TelemetryConfigToBitmask([configurator telemetry]), [configurator eventLogType],
      [SNTDecisionCache sharedCache], [configurator eventLogPath], [configurator spoolDirectory],
      spool_dir_threshold_bytes, spool_file_threshold_bytes, spool_flush_timeout_ms,
      telemetry_export_frequency_secs, [configurator telemetryExportTimeoutSec],
      [configurator telemetryExportBatchThresholdSizeMB],
      [configurator telemetryExportMaxFilesPerBatch]);
  if (!logger) {
    LOGE(@"Failed to create logger.");
    exit(EXIT_FAILURE);
  }

  SNTNetworkExtensionQueue* netext_queue =
      [[SNTNetworkExtensionQueue alloc] initWithNotifierQueue:notifier_queue
                                                   syncdQueue:syncd_queue
                                                    ruleTable:rule_table
                                                decisionCache:[SNTDecisionCache sharedCache]
                                                    ttyWriter:tty_writer
                                                       logger:logger];
  if (!netext_queue) {
    LOGE(@"Failed to initialize network extension queue.");
    exit(EXIT_FAILURE);
  }

  std::shared_ptr<::Enricher> enricher = std::make_shared<::Enricher>(process_tree);
  LogExecutionBlock logBlock = ^(santa::Message esMsg) {
    std::unique_ptr<santa::EnrichedMessage> enrichedMsg = enricher->Enrich(std::move(esMsg));
    logger->Log(std::move(enrichedMsg));
  };

  auto sandbox_expectations = std::make_shared<santa::SandboxExpectations>();

  SNTExecutionController* exec_controller =
      [[SNTExecutionController alloc] initWithRuleTable:rule_table
                                             eventTable:event_table
                                          notifierQueue:notifier_queue
                                             syncdQueue:syncd_queue
                                                 logger:logBlock
                                              ttyWriter:tty_writer
                                        policyProcessor:policy_processor
                                    processControlBlock:processControlBlock
                                            processTree:process_tree
                                    sandboxExpectations:sandbox_expectations
                                         timedRuleKills:timed_rule_kills
                                        believableClock:believable_clock
                                 pendingExecCoordinator:pending_exec_coordinator];
  if (!exec_controller) {
    LOGE(@"Failed to initialize exec controller.");
    exit(EXIT_FAILURE);
  }

  // Attempt to create WatchItems from the following data sources with
  // decending order of precedence:
  // 1. Rules stored in the rules database
  // 2. Rules embedded in the Santa configuration
  // 3. Rules obtained by reading the plist at the configured path
  std::shared_ptr<::WatchItems> watch_items = ^{
    uint32_t interval = [configurator fileAccessPolicyUpdateIntervalSec];
    if ([rule_table fileAccessRuleCount] > 0) {
      return WatchItems::CreateFromRules([rule_table retrieveAllFileAccessRules], interval);
    } else if ([configurator fileAccessPolicy]) {
      return WatchItems::CreateFromEmbeddedConfig([configurator fileAccessPolicy], interval);
    } else {
      return WatchItems::CreateFromPath([configurator fileAccessPolicyPlist], interval);
    }
  }();

  if (!watch_items) {
    LOGE(@"Failed to create watch items");
    exit(EXIT_FAILURE);
  }

  WEAKIFY(rule_table);
  rule_table.fileAccessRulesChangedCallback = ^(int64_t faaRuleCount) {
    if (faaRuleCount > 0) {
      STRONGIFY(rule_table);
      watch_items->SetDBRules([rule_table retrieveAllFileAccessRules]);
    } else if ([configurator fileAccessPolicy]) {
      watch_items->SetConfig([configurator fileAccessPolicy]);
    } else {
      watch_items->SetConfigPath([configurator fileAccessPolicyPlist]);
    }
  };

  // Refresh the scanner's in-memory signal set whenever the synced signal config changes.
  rule_table.signalRulesChangedCallback = ^(int64_t signalRuleCount) {
    STRONGIFY(rule_table);
    signal_scanner->SetSignals([rule_table retrieveAllSignals]);
  };

  std::shared_ptr<::Metrics> metrics =
      Metrics::Create(metric_set, [configurator metricExportInterval]);
  if (!metrics) {
    LOGE(@"Failed to create metrics");
    exit(EXIT_FAILURE);
  }

  std::shared_ptr<santa::ESCacheFlusher> es_cache_flusher = santa::ESCacheFlusher::Create();
  std::shared_ptr<::AuthResultCache> auth_result_cache =
      AuthResultCache::Create(es_cache_flusher, metric_set);
  if (!auth_result_cache) {
    LOGE(@"Failed to create auth result cache");
    exit(EXIT_FAILURE);
  }

  return std::make_unique<SantadDeps>(
      esapi, std::move(es_cache_flusher), logger, std::move(metrics), std::move(watch_items),
      std::move(auth_result_cache), control_connection, compiler_controller, notifier_queue,
      syncd_queue, netext_queue, exec_controller, timed_rule_kills, prefix_tree,
      std::move(tty_writer), std::move(process_tree), std::move(entitlements_filter),
      std::move(sandbox_expectations));
}

SantadDeps::SantadDeps(
    std::shared_ptr<EndpointSecurityAPI> esapi,
    std::shared_ptr<santa::ESCacheFlusher> es_cache_flusher, std::shared_ptr<::Logger> logger,
    std::shared_ptr<::Metrics> metrics, std::shared_ptr<::WatchItems> watch_items,
    std::shared_ptr<santa::AuthResultCache> auth_result_cache, MOLXPCConnection* control_connection,
    SNTCompilerController* compiler_controller, SNTNotificationQueue* notifier_queue,
    SNTSyncdQueue* syncd_queue, SNTNetworkExtensionQueue* netext_queue,
    SNTExecutionController* exec_controller, SNTTimedRuleKills* timed_rule_kills,
    std::shared_ptr<::PrefixTree<Unit>> prefix_tree, std::shared_ptr<::TTYWriter> tty_writer,
    std::shared_ptr<santa::santad::process_tree::ProcessTree> process_tree,
    std::shared_ptr<santa::EntitlementsFilter> entitlements_filter,
    std::shared_ptr<santa::SandboxExpectations> sandbox_expectations)
    : esapi_(std::move(esapi)),
      es_cache_flusher_(std::move(es_cache_flusher)),
      logger_(std::move(logger)),
      metrics_(std::move(metrics)),
      watch_items_(std::move(watch_items)),
      enricher_(std::make_shared<::Enricher>(process_tree)),
      auth_result_cache_(std::move(auth_result_cache)),
      control_connection_(control_connection),
      compiler_controller_(compiler_controller),
      notifier_queue_(notifier_queue),
      syncd_queue_(syncd_queue),
      netext_queue_(netext_queue),
      exec_controller_(exec_controller),
      timed_rule_kills_(timed_rule_kills),
      prefix_tree_(prefix_tree),
      tty_writer_(std::move(tty_writer)),
      process_tree_(std::move(process_tree)),
      entitlements_filter_(std::move(entitlements_filter)),
      sandbox_expectations_(std::move(sandbox_expectations)) {}

std::shared_ptr<::AuthResultCache> SantadDeps::AuthResultCache() {
  return auth_result_cache_;
}

std::shared_ptr<Enricher> SantadDeps::Enricher() {
  return enricher_;
}
std::shared_ptr<EndpointSecurityAPI> SantadDeps::ESAPI() {
  return esapi_;
}

std::shared_ptr<santa::ESCacheFlusher> SantadDeps::ESCacheFlusher() {
  return es_cache_flusher_;
}

std::shared_ptr<Logger> SantadDeps::Logger() {
  return logger_;
}

std::shared_ptr<::Metrics> SantadDeps::Metrics() {
  return metrics_;
}

std::shared_ptr<::WatchItems> SantadDeps::WatchItems() {
  return watch_items_;
}

MOLXPCConnection* SantadDeps::ControlConnection() {
  return control_connection_;
}

SNTCompilerController* SantadDeps::CompilerController() {
  return compiler_controller_;
}

SNTNotificationQueue* SantadDeps::NotifierQueue() {
  return notifier_queue_;
}

SNTSyncdQueue* SantadDeps::SyncdQueue() {
  return syncd_queue_;
}

SNTNetworkExtensionQueue* SantadDeps::NetworkExtensionQueue() {
  return netext_queue_;
}

SNTExecutionController* SantadDeps::ExecController() {
  return exec_controller_;
}

SNTTimedRuleKills* SantadDeps::TimedRuleKills() {
  return timed_rule_kills_;
}

std::shared_ptr<PrefixTree<Unit>> SantadDeps::PrefixTree() {
  return prefix_tree_;
}

std::shared_ptr<::TTYWriter> SantadDeps::TTYWriter() {
  return tty_writer_;
}

std::shared_ptr<santa::santad::process_tree::ProcessTree> SantadDeps::ProcessTree() {
  return process_tree_;
}

std::shared_ptr<santa::EntitlementsFilter> SantadDeps::EntitlementsFilter() {
  return entitlements_filter_;
}

std::shared_ptr<santa::SandboxExpectations> SantadDeps::SandboxExpectations() {
  return sandbox_expectations_;
}

}  // namespace santa
