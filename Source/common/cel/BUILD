load("@rules_cc//cc:defs.bzl", "cc_library", "objc_library")
load("//:helper.bzl", "santa_unit_test")

package(
    default_visibility = ["//:santa_package_group"],
)

licenses(["notice"])

cc_library(
    name = "Annotation",
    hdrs = ["Annotation.h"],
)

objc_library(
    name = "TimeWindow",
    srcs = ["TimeWindow.mm"],
    hdrs = ["TimeWindow.h"],
    deps = [
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/time",
        "@abseil-cpp//absl/types:span",
    ],
)

# The CEL v1 family, and the Activation and Evaluator templates every family
# shares.
objc_library(
    name = "CEL",
    srcs = [
        "Activation.mm",
        "Evaluator.mm",
    ],
    hdrs = [
        "Activation.h",
        "ActivationImpl.h",
        "CELPlanCache.h",
        "CELV1.h",
        "Evaluator.h",
        "EvaluatorImpl.h",
    ],
    deps = [
        ":Annotation",
        ":TimeWindow",
        "//Source/common:Memoizer",
        "//Source/common:SantaCache",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@cel-cpp//checker:validation_result",
        "@cel-cpp//common:ast",
        "@cel-cpp//common:ast_proto",
        "@cel-cpp//common:decl",
        "@cel-cpp//common:type",
        "@cel-cpp//compiler",
        "@cel-cpp//compiler:compiler_factory",
        "@cel-cpp//compiler:standard_library",
        "@cel-cpp//eval/public:activation",
        "@cel-cpp//eval/public:builtin_func_registrar",
        "@cel-cpp//eval/public:cel_expr_builder_factory",
        "@cel-cpp//eval/public:cel_expression",
        "@cel-cpp//eval/public:cel_function",
        "@cel-cpp//eval/public:cel_function_registry",
        "@cel-cpp//eval/public:cel_options",
        "@cel-cpp//eval/public:cel_value",
        "@cel-cpp//eval/public/containers:container_backed_list_impl",
        "@cel-cpp//eval/public/containers:container_backed_map_impl",
        "@cel-cpp//eval/public/structs:cel_proto_wrapper",
        "@cel-cpp//extensions:strings",
        "@northpolesec_protos//cel:v1_cc_proto",
        "@protobuf//:protobuf_lite",
    ],
)

santa_unit_test(
    name = "CELTest",
    srcs = ["Test.mm"],
    deps = [
        ":CEL",
        ":TimeWindow",
        "@abseil-cpp//absl/status",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/time",
    ],
)

santa_unit_test(
    name = "ArenaGrowthTest",
    srcs = ["ArenaGrowthTest.mm"],
    deps = [
        ":CEL",
        "@abseil-cpp//absl/status:statusor",
    ],
)

santa_unit_test(
    name = "CELPlanCacheTest",
    srcs = ["CELPlanCacheTest.mm"],
    deps = [
        ":CEL",
        "//Source/common:SantaCache",
        "@abseil-cpp//absl/status:statusor",
        "@abseil-cpp//absl/strings",
    ],
)
