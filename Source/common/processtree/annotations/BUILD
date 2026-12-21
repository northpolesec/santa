load("@rules_cc//cc:defs.bzl", "cc_library")
load("//:helper.bzl", "santa_unit_test")

package(
    default_visibility = ["//visibility:public"],
)

cc_library(
    name = "annotator",
    hdrs = ["annotator.h"],
    deps = [
        "@abseil-cpp//absl/functional:function_ref",
        "@northpolesec_protos//telemetry:v1_cc_proto",
    ],
)

cc_library(
    name = "originator",
    srcs = ["originator.cc"],
    hdrs = ["originator.h"],
    deps = [
        ":annotator",
        "//Source/common/processtree:process",
        "//Source/common/processtree:process_tree",
        "@abseil-cpp//absl/container:flat_hash_map",
        "@northpolesec_protos//telemetry:v1_cc_proto",
    ],
)

cc_library(
    name = "cel",
    srcs = ["cel.cc"],
    hdrs = ["cel.h"],
    deps = [
        ":annotator",
        "//Source/common/cel:Annotation",
        "//Source/common/processtree:process",
        "//Source/common/processtree:process_tree",
        "@abseil-cpp//absl/container:flat_hash_map",
        "@abseil-cpp//absl/functional:function_ref",
        "@cel-cpp//internal:utf8",
        "@northpolesec_protos//telemetry:v1_cc_proto",
    ],
)

santa_unit_test(
    name = "cel_test",
    srcs = ["cel_test.mm"],
    deps = [
        ":cel",
        "//Source/common/processtree:process",
        "//Source/common/processtree:process_tree_test_helpers",
        "@northpolesec_protos//telemetry:v1_cc_proto",
    ],
)

santa_unit_test(
    name = "originator_test",
    srcs = ["originator_test.mm"],
    deps = [
        ":originator",
        "//Source/common/processtree:process",
        "//Source/common/processtree:process_tree_test_helpers",
        "@northpolesec_protos//telemetry:v1_cc_proto",
    ],
)

cc_library(
    name = "configured",
    srcs = ["configured.cc"],
    hdrs = ["configured.h"],
    deps = [
        ":annotator",
        ":cel",
        "//Source/common:ProcessAnnotatorConfig",
        "//Source/common/processtree:process",
        "//Source/common/processtree:process_tree",
        "@abseil-cpp//absl/container:flat_hash_map",
        "@abseil-cpp//absl/container:flat_hash_set",
        "@abseil-cpp//absl/functional:function_ref",
        "@abseil-cpp//absl/strings",
        "@cel-cpp//internal:utf8",
        "@northpolesec_protos//telemetry:v1_cc_proto",
    ],
)

santa_unit_test(
    name = "configured_test",
    srcs = ["configured_test.mm"],
    deps = [
        ":cel",
        ":configured",
        "//Source/common/processtree:process",
        "//Source/common/processtree:process_tree_test_helpers",
        "@abseil-cpp//absl/container:flat_hash_map",
    ],
)

# Report-only cost of the configured annotator. Deliberately NOT in
# :unit_tests, because numbers are only meaningful optimized. Run manually:
#   bazel test -c opt --test_output=all //Source/common/processtree/annotations:ConfiguredAnnotatorPerfTest
# continuous.yml runs it weekly.
santa_unit_test(
    name = "ConfiguredAnnotatorPerfTest",
    srcs = ["ConfiguredAnnotatorPerfTest.mm"],
    deps = [
        ":configured",
        "//Source/common/processtree:process",
        "//Source/common/processtree:process_tree_test_helpers",
        "@abseil-cpp//absl/container:flat_hash_map",
    ],
)
