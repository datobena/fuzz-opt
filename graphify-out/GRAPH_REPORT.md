# Graph Report - fuzz-opt  (2026-11-25)

## Corpus Check
- 2668 files · ~30,327,934 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 68344 file(s) not represented in the graph (top: .asm 65261, .diff 2101, .csv 423)
- WARNING: 68344 of 71310 files seen (96%) have no supported extractor and are missing from this graph entirely. It may look complete while representing only part of the codebase.

## Summary
- 8715 nodes · 18784 edges · 512 communities (358 shown, 154 thin omitted)
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 740 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `10b7dd37`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Benchmark Entry / Orchestration
- Source-Scope Guard
- Phase3 Online Tests
- run_round
- broker.py
- test_cpu_ledger.py
- test_prework_build_integration.py
- K8s Phase3 Manifests
- hotspot_table.py
- Coverage Growth Plots
- phase2_setup.py
- test_phase2_setup.py
- Preflight Upstream Tests
- Hotspot Table Tests
- Fuzz Host Configuration
- prework_build.py
- _prebuild_phase2_corpus_and_profile
- test_sandbox_session.py
- Sandbox Broker Tests
- FuzzBench ccache Tests
- PC-Table Fold-Overlap Analysis
- Upstream Triage Tests
- json
- Phase3 Trial Runner
- Phase4 CVE Analysis
- index.md
- Sandbox Egress / Credentials
- os
- Phase3 K8s Runner
- Line-Exec / Introspector
- lib: crash_classify.py
- lib: sys
- tests: test_profile_target_libs.py
- tests: test_phase3_runner.py
- prework/fuzzbench_upstream: utils.py
- prework: re
- Bloaty coverage campaign: exclusive IDs and same-input checks
- docs/superpowers: AFL++ Migration + Sandboxed 
- tests: test_upstream_build.py
- analysis: covtime_on_baseline.py
- tests: test_ubsan_triage.py
- lib/__init__.py
- skills/profile-once-fuzz-folds: replay_fuzzer_profile.py
- tests: test_upstream_online.py
- tests: pytest
- fb_ccache.py
- tools: upstream_ccache_equivalence.
- tests: verify_crash_signatures.py
- f
- tests: test_tracked_git.py
- tools: onboard_upstream.py
- analysis: cross_check_bugs.py
- tests: test_fuzzbench_run.py
- threading
- tools: run_covtime.py
- skills/profile-once-fuzz-folds: build_corpus.py
- argparse
- tools: .run()
- launch.py
- tests: test_onboard_upstream.py
- _extract_project_fuzz_support_tree
- lib: provenance.py
- prework: upstream_ccache.py
- tests: test_sandbox_launch.py
- re
- analysis: os
- tests: test_afl.py
- tests: test_online_mutation_capture
- skills/profile-once-fuzz-folds: target_libs.py
- tests: test_setup_cve_arvo_records_
- config.py
- collections
- tests: test_auth_retry.py
- analysis: paper_benchmark_results.py
- data/paper/validation/exclusive_edges_audit.py
- tests: measure_binary()
- inspect
- build_image.py
- tools: fb_ccache_equivalence.py
- phase3_online.py
- tests: test_pc_table_fold_overlap.p
- tools: run_hotspotdiff.py
- cgroup_cpu.py
- prework: logging
- tests: test_crash_identity_baseline
- Examples and interpretation
- prework: upstream_image.py
- data/paper/validation/validation_summary.md
- tests: test_replay_fuzzer_profile.p
- LLMs and AI Agents Applied to Fuzzing and Automated Vulnerability Discovery Pipelines
- analysis: compare_opt_levels.py
- subprocess
- analysis: plot_bug_campaign_summary.py
- 20261109-before-c1-harfbuzz/paper/validation/validation_summary.md
- tests: scrub()
- tools: log()
- tests: retriage_experiment.py
- bootstrap_server.py
- test_run_benchmark.py
- LLMs and AI Agents That Optimize Code for Performance (Speed), Outside Security Contexts
- lib: SwapSignal
- fuzz_verify_cert.c
- tests: test_coverage_growth_replay.
- Increasing Fuzzing Throughput via Systems, Instrumentation, and Runtime Techniques
- Worked code examples
- test_sandbox_egress.py
- Transformation examples and limits
- Representative transformations and limits
- tests: test_phase3_k8s_runner.py
- tools: preflight_upstream_batch.py
- decoder_fuzzer.cpp
- mutation_dump_mutator.c
- run
- tests: test_phase3_online_afl.py
- skills/profile-once-fuzz-folds: real_fuzzer_profile.py
- tests: csv
- analysis: attribute_ledger()
- Representative transformations and qualifications
- afl-showmap.c
- tests: test_phase4_bug_survival.py
- statistics
- tools: parity()
- tools: collect()
- docs: Upstream fix policy (A1-A7 /
- tests: test_prework_extract.py
- Bases for BEHAVIOR classifications
- tests: test_mutation_capture.py
- tests: test_run_hotspotdiff.py
- prework: fb_build.sh
- analysis/generate_fuzzbench_coverage_table.py
- test_fuzzbench_build.py
- afl-forkserver.c
- tests: resolve_agent_cpus()
- lib: live_binary()
- mutation_capture.py
- Representative transformations and limits
- _optimize_and_build
- Representative transformations and assumptions
- tools: screen_arvo_images.py
- smoke-pods.yaml
- corpus.py
- tools/drivers: run_mutresv_driver.sh
- triage_upstream_crashes.py
- shutil
- tests: _save_agent_session_output()
- Representative transformations and assumptions
- prework/fuzzbench_upstream: checkout_commit.py
- tools: run_one()
- run_replay_speedup
- prework/upstream: fuzz_header.h
- k8s/phase3: entrypoint.sh
- tests: test_build_corpus.py
- tests: test_upstream_ccache_phase3.
- tests: test_upstream_sanitizer_env.
- numpy
- tests: map_function()
- phase4_analysis.py
- docs: One identity, three refreshe
- tests: test_optimizer_timeout.py
- k8s/phase3: env
- k8s/phase3: volumes
- tests: test_paper_edge_set_replay.p
- tests: test_upstream_ccache_equival
- tools: configure_fuzz_host.sh scrip
- analysis: verify_crashes.py
- tests: test_replay_timing.py
- k8s/phase3: env
- mruby historical optimization report
- tools: grep_files()
- tools/drivers: run_gpt55_driver.sh
- tools/drivers: run_nk2_driver.sh
- analysis: cpu_cost_report.py
- Transformation examples and caveats
- _augment_corpus_with_mutations
- optimization_reports/sqlite3.md
- tests: test_real_fuzzer_profile.py
- Agents Optimize Code, But Never Fuzz Targets
- tools/drivers: run_fable_selinux.sh
- tools/drivers: run_gpt56sol_driver.sh
- run_sandboxed_optimizer
- Representative transformations and limits
- docs: apply-fuzz-source-folds opti
- mutation_dump_afl.c
- Coverage and measurement-method audit
- Explanations and code examples
- Pod phase3-selinux-optimized
- Representative transformations and limits
- prework/upstream: project.yaml
- tests: test_check_fuzzbench_pocs.py
- analysis_scripts/analyze_pc_table_fold_overlap.py
- build_capture_command
- tools/drivers: run_aggr8h_driver.sh
- tools/drivers: run_codex_nk2.sh
- tools/drivers: run_codex_selinux.sh
- Representative transformations and assumptions
- session.py
- docs: ARVO target revalidation
- docs/research_notes: Crash-reflection property cr
- volumes
- test_the_sessions_labels_reach_its_broker_containers
- Repository separation plan
- prework/upstream: build.sh
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- tools: tally()
- Worked transformation families
- analysis_scripts/coverage_growth.py
- 20261109-before-c1-harfbuzz/analysis/paper_benchmark_results.py
- docs: Aggressive input-dependent f
- docs: profile-once-fuzz-folds Skil
- docs/superpowers: Phase 3 Kubernetes Runner De
- Representative transformations and limits
- Pod phase3-selinux-optimized-smoke
- run_prework.py
- lib: PeakRSS
- Representative transformations and limits
- Transformation examples and assumptions
- prework/fuzzbench: benchmark.yaml
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- Transformation examples and limits
- tools/drivers: run_aggr8h_covtime.sh
- Repository Separation — Migration Manifest (Phase 0)
- test_online_final_validation_uses_current_scope_and_gate_only
- .superpowers: FuzzBench ccache Verified Ta
- docs: Replay speedup decoupled fro
- docs: Crash dedup by sanitizer sig
- k8s/phase3: resources
- k8s/phase3: resources
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- sys
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- prework/upstream: build.sh
- prework/upstream: project.yaml
- prework/upstream: project.yaml
- tools/drivers: run_nk1_rerun_retry.sh
- tools/drivers: run_radare2_sizing_driver.sh
- tools/drivers: run_radare2_sizing_v2_driver
- tools/drivers: run_round2_driver.sh
- tools/drivers: run_round2_rerun_driver.sh
- test_pc_inline_fold_overlap.py
- csv
- docs: AddressSanitizer heap-buffer
- docs: Fuzzer trajectory variance d
- docs/research_notes: Behavior-preservation / cras
- docs: Deterministic replay keep-ga
- k8s/phase3: build-images.sh script
- test_corrected_broker_violation_passes_authoritative_rebuild
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/fuzzbench: benchmark.yaml
- prework/upstream: build.sh
- tests: test_pc_table_build_referenc
- run_optimizer_loop
- cpu_ledger.py
- tools/drivers: run_gpac_rerun.sh
- tools/drivers: run_kube1_driver.sh
- tools/drivers: run_kube2_driver.sh
- tools/drivers: run_kube3_driver.sh
- tools/drivers: run_nk1_rerun_v2.sh
- definition_hash
- test_ledger_round_tags.py
- tools: WorkersDied
- tools: _Recording
- k8s/phase3: Pod phase3-selinux-baseline
- pods.yaml
- k8s/phase3: Pod phase3-librawspeed-basel
- labels
- k8s/phase3: Pod phase3-unrar-optimized
- k8s/phase3: Pod phase3-librawspeed-basel
- afl_fsrv_run_target
- k8s/phase3: Pod phase3-unrar-baseline-sm
- _preflight_profile
- posixpath
- tools: kill_group()
- tests: test_paper_edge_set_copyback
- test_overlap_analysis_independent.py
- tools/drivers: run_aggr8h_phase3.sh
- tools/drivers: run_nk1_rerun_phase34.sh
- set_ledger_path
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/upstream: build.sh
- run_online_pertrial.sh
- tests: conftest.py
- tools: onboard_upstream_batch.sh
- analysis_scripts/analyze_pc_inline_fold_overlap.py
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/upstream: build.sh
- prework/upstream: run_tests.sh
- prework/upstream: build.sh
- prework/upstream: build.sh
- prework/upstream: run_tests.sh
- test_removed_overlap_independent.py
- run_online_24h_4proj.sh
- tests/fixtures: UBSan Signed-Overflow Fixtur
- optimization_reports/verify.py
- WOFF2 historical optimization report
- tests: test_phase2_uses_the_sandbox
- tools/drivers: run_codex_replay.sh
- tools/drivers: run_fable_replay.sh
- tools/drivers: run_kube2_collect.sh
- tools/drivers: run_nk1_rerun_driver.sh
- tools/drivers: run_selinux_bundled_p3.sh
- docs/research_notes: Böhme & Falk exponential cos
- docs/research_notes: AIJon LLM-generated fuzzing 
- docs/research_notes: AntiFuzz impeding fuzzing
- docs/research_notes: T-Fuzz fuzzing by program tr
- docs/research_notes: Alive2 bounded translation v
- docs/research_notes: Magma reached vs triggered d
- docs: Running Online Optimization 
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/fuzzbench: build.sh
- prework/targets: build.sh
- prework/targets: build.sh
- prework/upstream: build.sh
- prework/upstream: run_tests.sh
- prework/upstream: build.sh
- prework/upstream: build.sh
- prework/upstream: build.sh
- prework/upstream: build.sh
- prework/upstream: OpenVPN crypto.c OSS-Fuzz Pa
- prework/upstream: build.sh
- prework/upstream: build.sh
- prework/upstream: build.sh
- prework/upstream: run_tests.sh
- prework/upstream: build.sh
- sqlite3: what the optimizer changed and what it did to fuzzing
- tools/drivers: recompute_selinux_replay.sh
- tools/drivers: run_pending_heatmaps.sh
- tools/drivers: run_selinux_heartbeat.sh
- .claude: graphify Project Instruction
- graphify knowledge-graph pro
- docs/research_notes: Profile-guided System Optimi
- docs/research_notes: DiffKemp
- sqlite3: what the optimizer changed and what it did to fuzzing
- _invoke_claude_capture
- zlib historical source optimization report
- yaml
- bug_discovery_curve.py
- harfbuzz_hb-shape-fuzzer_17863b
- mruby_mruby_fuzzer_8c8bbd
- drive
- bloaty_fuzz_target_52948c
- mbedtls_fuzz_dtlsclient_7c6b0e
- php_php-fuzz-parser_0dbedb
- audit_inline_supplement.py
- run_phase_setup
- libxml2_xml_e85b9b
- Baseline-only edges and deployed source folds
- curl historical optimization report
- _build_online_trials
- T01 OA1: functions reached by only one arm (27 campaigns: OA1 21, OA1b 6)
- T01 OA1: functions reached by only one arm (27 campaigns: OA1 21, OA1b 6)
- data/paper/validation/test_exclusive_edges_audit.py
- test_inline_mapping_independent.py
- Independent source and provenance audit
- Independent design review: baseline-only map IDs versus deployed folds
- test_replay_command.py
- build_sandbox_validation_env
- 20261109-before-c1-harfbuzz/paper/validation/test_exact_oci_import_audit.py
- data/paper/validation/test_exact_oci_import_audit.py
- PC-table reference rebuild and corpus replay
- Pod phase3-selinux-baseline-smoke
- Pod phase3-unrar-optimized-smoke
- scan
- test_paper_coverage_refresh.py
- build_paper_strict_source_owners.py
- Baseline-only edges and deployed changes
- FuzzBench per-benchmark results (uncharged)
- libpcap: deployed optimization history
- FuzzBench per-benchmark results (uncharged)
- test_partial_process_start_failure_reaps_started_children_and_retains_failure
- test_partial_process_start_failure_reaps_started_children_and_retains_failure
- _inspect_says
- core_lock.py
- 20261109-before-c1-harfbuzz/paper/validation/bloaty_bug_crosshost/local_repeat/references/4fe4f214f63f199589b8d63f690f9bb0a1bc8835ebd93ced89d9eea4a88d11bb/manifest.json
- 20261109-before-c1-harfbuzz/paper/validation/bloaty_bug_crosshost/remote_gold/references/4fe4f214f63f199589b8d63f690f9bb0a1bc8835ebd93ced89d9eea4a88d11bb/manifest.json
- 20261109-before-c1-harfbuzz/paper/validation/sqlite3_local_repeat/repeat/references/c5d0f3ea8e98e11303de6d7beb4af7bf520ff9b4aaf8134300cb7249fffa4a16/manifest.json
- data/paper/validation/bloaty_bug_crosshost/local_repeat/references/4fe4f214f63f199589b8d63f690f9bb0a1bc8835ebd93ced89d9eea4a88d11bb/manifest.json
- data/paper/validation/bloaty_bug_crosshost/remote_gold/references/4fe4f214f63f199589b8d63f690f9bb0a1bc8835ebd93ced89d9eea4a88d11bb/manifest.json
- data/paper/validation/sqlite3_local_repeat/repeat/references/c5d0f3ea8e98e11303de6d7beb4af7bf520ff9b4aaf8134300cb7249fffa4a16/manifest.json
- Coverage and measurement-method audit
- Independent source and provenance audit
- neg_control.php
- poc_gh9138_segv.php
- independent_replay_audit/exclusive_edges_audit.md
- independent_selection_audit.md
- source_correction_review.md
- Independent edited-owner overlap audit
- fold_edge_overlap/independent_validation_certificate.md
- mapping_feasibility.md
- partial_edited_owner_overlap.md
- bundle_audit.md
- ledger_audit.md
- build_method.md
- inline_frame_overlap.md
- INTERPRETATION.md
- fold_overlap/source_edited_owner_overlap.md
- pilot_fold_overlap/source_edited_owner_overlap.md
- counter_wrap_assessment.md
- independent_inline_supplement_certificate.md
- independent_plan_review.md
- validation/independent_validation_certificate.md
- 20261109-before-c1-harfbuzz/paper/validation/bloaty_bug_crosshost_audit.md
- 20261109-before-c1-harfbuzz/paper/validation/edge_set_local_staging.md
- 20261109-before-c1-harfbuzz/paper/validation/edge_set_staging.md
- 20261109-before-c1-harfbuzz/paper/validation/exclusive_edges_pilot_audit.md
- 20261109-before-c1-harfbuzz/paper/validation/harfbuzz_campaign_selection_audit.md
- Local-only native edge-ID evidence inventory
- 20261109-before-c1-harfbuzz/paper/validation/manager_line_exclusives.md
- 20261109-before-c1-harfbuzz/paper/validation/native_local_source_aliases.md
- 20261109-before-c1-harfbuzz/paper/validation/re2_local_deployment_audit/deployment_summary.md
- 20261109-before-c1-harfbuzz/paper/validation/re2_local_deployment_audit/exclusive_edges_audit.md
- 20261109-before-c1-harfbuzz/paper/validation/sqlite3_local_repeat_audit.md
- 20261109-before-c1-harfbuzz/paper/validation/superseded_before_c1_harfbuzz/exclusive_edges_audit.md
- 20261109-before-c1-harfbuzz/paper/validation/superseded_before_c1_harfbuzz/harfbuzz_campaign_selection_audit.md
- data/paper/validation/bloaty_bug_crosshost_audit.md
- data/paper/validation/edge_set_local_staging.md
- data/paper/validation/edge_set_staging.md
- data/paper/validation/exclusive_edges_pilot_audit.md
- data/paper/validation/harfbuzz_campaign_selection_audit.md
- Local-only native edge-ID evidence inventory
- data/paper/validation/manager_line_exclusives.md
- data/paper/validation/native_local_source_aliases.md
- data/paper/validation/re2_local_deployment_audit/deployment_summary.md
- data/paper/validation/re2_local_deployment_audit/exclusive_edges_audit.md
- data/paper/validation/sqlite3_local_repeat_audit.md
- data/paper/validation/superseded_before_c1_harfbuzz/exclusive_edges_audit.md
- data/paper/validation/superseded_before_c1_harfbuzz/harfbuzz_campaign_selection_audit.md
- _online_target_strategy
- test_run_online_aborts_before_setup_on_a_bad_agent_cpuset
- scaffold_new_targets.py
- Three-agent validation of the uncharged paper table
- select_snapshot_trial
- launcher_signal
- Independent statistics audit
- clear_thread_round
- HashReader
- 20261109-before-c1-harfbuzz/paper/validation/new_columns_audit.md
- Validation of the uncharged table with genuine exclusive edges
- Startup contamination
- run_online_24h_2batch.sh
- test_signal_and_exit_delete_live_session_secrets
- Optimizations deployed in the paper's FuzzBench campaigns
- 20261109-before-c1-harfbuzz/paper/README.md
- 20261109-before-c1-harfbuzz/paper/validation/final_source_interpretation_review.md

## God Nodes (most connected - your core abstractions)
1. `f()` - 85 edges
2. `BrokerContext` - 60 edges
3. `run_round()` - 52 edges
4. `run_online()` - 50 edges
5. `prework_image_for()` - 41 edges
6. `Examples and interpretation` - 41 edges
7. `_ctx()` - 39 edges
8. `Trial` - 36 edges
9. `setup_cve_arvo()` - 34 edges
10. `SourceScopeGuard` - 34 edges

## Surprising Connections (you probably didn't know these)
- `Round-by-round changes` --references--> `drive()`  [INFERRED]
  data/paper/optimization_reports/harfbuzz.md → tests/test_ledger_round_tags.py
- `Round-by-round changes` --references--> `process()`  [INFERRED]
  data/paper/optimization_reports/harfbuzz.md → analysis/build_paper_strict_source_owners.py
- `E11. AAT header hoisting and local memoization` --references--> `drive()`  [INFERRED]
  data/paper/optimization_reports/harfbuzz.md → tests/test_ledger_round_tags.py
- `Round-by-round changes` --references--> `drive()`  [INFERRED]
  data/paper/optimization_reports/harfbuzz.md → tests/test_ledger_round_tags.py
- `Trial 2` --references--> `find()`  [INFERRED]
  data/paper/optimization_reports/re2.md → tests/test_phase3_online.py

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Measurement-integrity sandbox design** — docs_superpowers_specs_2026_07_30_aflpp_migration_sandboxed_optimizer_design_sandbox_broker, docs_superpowers_specs_2026_07_30_aflpp_migration_sandboxed_optimizer_design_leak_inventory, docs_superpowers_specs_2026_07_30_aflpp_migration_sandboxed_optimizer_design_no_bug_preservation_gate, docs_superpowers_specs_2026_07_30_aflpp_migration_sandboxed_optimizer_design_scrubber [EXTRACTED 0.85]
- **Upstream ccache safety model** — docs_superpowers_specs_2026_11_07_upstream_ccache_design_ccache_wrapper, docs_superpowers_specs_2026_11_07_upstream_ccache_design_ccache_disable, docs_superpowers_specs_2026_11_07_upstream_ccache_design_equivalence_test, docs_superpowers_specs_2026_11_07_upstream_ccache_design_verified_list [EXTRACTED 0.85]
- **Fold decision framework (contract + three categories + cost model)** — skills_profile_once_fuzz_folds_references_fuzz_fold_heuristics_behavior_preservation_contract, skills_profile_once_fuzz_folds_references_fuzz_fold_heuristics_category1, skills_profile_once_fuzz_folds_references_fuzz_fold_heuristics_category2, skills_profile_once_fuzz_folds_references_fuzz_fold_heuristics_category3, skills_profile_once_fuzz_folds_references_fuzz_fold_heuristics_fuzzing_cost_model [EXTRACTED 1.00]
- **Phase3 experiment: run, corpus replay, crash results** — k8s_phase3_readme, docs_report_corpus_replay, docs_local_pinned_crashes [INFERRED 0.65]
- **ccache build-equivalence verification (fuzzbench + upstream)** — prework_fuzzbench_ccache_verified, prework_upstream_ccache_verified, _superpowers_sdd_2026_11_07_upstream_ccache_task_4_report_equivalence_tool [INFERRED 0.75]
- **Sanitizer-output fixtures for crash classification** — tests_fixtures_sanitizer_asan_heap_overflow_classify, tests_fixtures_sanitizer_asan_heap_overflow_fuzzopts, tests_fixtures_sanitizer_ubsan_signed_overflow_stacktrace, tests_fixtures_sanitizer_ubsan_signed_overflow_fuzzopts [INFERRED 0.75]
- **Crash/behavior-preservation contract and its gates** — docs_research_notes_agent_driven_fuzzing_throughput_related_work_program_transformation_fuzzability_behavior_preservation_contract, docs_research_notes_agent_driven_fuzzing_throughput_related_work_semantics_preservation_verification_crash_reflection_property, docs_round2_8_optimization_failure_analysis_category_folds, docs_local_pinned_results_per_input_determinism, docs_aggr8h_results_fuzzing_mode_gate [INFERRED 0.80]
- **Replay speedup does not translate to live bug-finding** — docs_aggr8h_results_replay_decoupled, docs_mut8h_results_ttb_not_coverage, docs_results_online24h_r2_php_restart_confound, docs_local_pinned_results_trajectory_variance, docs_round2_8_optimization_failure_analysis_ttb_variance [INFERRED 0.85]
- **Shared-identity credential rotation failure chain** — docs_sandbox_credentials_refresh_token_rotation, docs_sandbox_credentials_three_copies, docs_credential_problem_one_identity_three_refreshers, docs_credential_problem_host_logout, docs_sandbox_credentials_strip_refresh_token [INFERRED 0.90]

## Communities (512 total, 154 thin omitted)

### Community 0 - "Benchmark Entry / Orchestration"
Cohesion: 0.09
Nodes (25): _entry_local_id(), _filter_denylisted_arvo_entries(), _get_arvo_baseline_denylist_path(), get_state_path(), _is_denylisted_arvo_entry(), _load_arvo_baseline_denylist(), load_state(), main() (+17 more)

### Community 1 - "Source-Scope Guard"
Cohesion: 0.08
Nodes (43): _copy_and_inventory(), walk(), recover_pending(), recovery_marker(), _remove_tree(), require_recovered(), scope_session(), SourceScopeGuard (+35 more)

### Community 2 - "Phase3 Online Tests"
Cohesion: 0.04
Nodes (62): exited(), build_round_env(), classify_exit(), functions_from_diff(), _round_produced_evidence(), _agent_report(), _fake_find(), _fb_build() (+54 more)

### Community 3 - "run_round"
Cohesion: 0.06
Nodes (33): Trial 2, write_json(), optimizer_provenance(), apply_round_outcome(), _carry_forward_agent_memory(), _commit_and_tag(), _end_agent_not_removed_round(), _end_prebuild_failed_round() (+25 more)

### Community 4 - "broker.py"
Cohesion: 0.06
Nodes (40): crash_report(), find_crashers(), measure_pair_interleaved(), _ctx(), _one(), ownership_command(), _audit(), BrokerContext (+32 more)

### Community 5 - "test_cpu_ledger.py"
Cohesion: 0.17
Nodes (12): summarize(), _clean_env(), _row(), test_summarize_as_run_amortises_over_the_arm(), test_summarize_charges_each_replicate_the_full_optimizer_cost(), test_summarize_does_not_report_shared_setup_as_agent_wait(), test_summarize_handles_an_empty_ledger(), test_summarize_keeps_agent_wait_out_of_the_cost() (+4 more)

### Community 6 - "test_prework_build_integration.py"
Cohesion: 0.10
Nodes (19): _broker(), _drop_ulimit(), _env(), fake_docker(), run(), _harness(), _R, test_every_harness_build_path_carries_the_override() (+11 more)

### Community 7 - "K8s Phase3 Manifests"
Cohesion: 0.06
Nodes (67): env, image, imagePullPolicy, name, resources, securityContext, volumeMounts, Job phase3-selinux-baseline-1 (+59 more)

### Community 8 - "hotspot_table.py"
Cohesion: 0.05
Nodes (29): E14: Sorted slot maps replace tree nodes and change iterator stability, attribute(), build_hotspot_table(), elf_for(), host_path(), _chain(), Classifier, ElfInfo (+21 more)

### Community 9 - "Coverage Growth Plots"
Cohesion: 0.07
Nodes (32): axis_windows(), _charge_caption(), cpu_charge_windows(), _end_offset(), load_coverage(), load_execs(), _mean_offset(), per_trial_charge_windows() (+24 more)

### Community 10 - "phase2_setup.py"
Cohesion: 0.04
Nodes (53): build_baseline_ossfuzz(), build_optimized_ossfuzz(), _cap_corpus_dir(), checkout_oss_fuzz_at_commit(), copy_arvo_output(), _copy_build_output(), _dir_has_real_corpus(), download_seed_corpus() (+45 more)

### Community 11 - "test_phase2_setup.py"
Cohesion: 0.04
Nodes (42): _codex_output_is_low_confidence(), _emits_blocked_low_confidence(), _make_apply_fuzz_source_folds_prompt(), _make_phase2_profile_env(), _make_retry_prompt(), _reject_if_no_replay_speedup(), _reject_if_optimization_removed_bug(), _bins() (+34 more)

### Community 12 - "Preflight Upstream Tests"
Cohesion: 0.06
Nodes (37): _A, _e(), _exp(), _run(), _Runner, test_build_cpus_round_robin_per_worker(), test_builder_failed_dependents_written_without_running(), test_builder_timeout_named_in_dependents() (+29 more)

### Community 13 - "Hotspot Table Tests"
Cohesion: 0.08
Nodes (39): build(), fake_binary(), _fake_resolve(), FakeElf, fr(), ip_line(), kern(), lib() (+31 more)

### Community 14 - "Fuzz Host Configuration"
Cohesion: 0.04
Nodes (16): cron_files(), dockerd_exec_get(), dockerd_flags_live_get(), dropin_files(), existing(), grub_files(), iommu_count_get(), iommu_groups() (+8 more)

### Community 15 - "prework_build.py"
Cohesion: 0.08
Nodes (25): fuzzbench_opt_level(), is_fuzzbench(), has_poc(), is_upstream(), is_upstream_image(), kind_of(), language_of(), sanitizer_of() (+17 more)

### Community 16 - "_prebuild_phase2_corpus_and_profile"
Cohesion: 0.06
Nodes (39): _check_profile_target_samples(), _prebuild_phase2_corpus_and_profile(), _profile(), run_baseline_profile(), _fake_scripts_dir(), _optimize_and_build_harness(), _prebuild_env(), _proc() (+31 more)

### Community 17 - "test_sandbox_session.py"
Cohesion: 0.07
Nodes (38): account_token(), _account_map(), _given_token(), _host_credential(), _ledger_rows(), _no_staging(), _run_session(), _stub_session() (+30 more)

### Community 18 - "Sandbox Broker Tests"
Cohesion: 0.05
Nodes (45): handle_request(), _tail(), _chown_harness(), _ctx(), _sample(), test_a_build_chowns_its_output_through_a_named_labelled_timed_container(), test_a_build_cut_short_by_the_session_end_records_no_result(), test_a_huge_log_is_cut_to_its_tail() (+37 more)

### Community 19 - "FuzzBench ccache Tests"
Cohesion: 0.06
Nodes (42): _bin(), _elf(), _eq(), _fb_build(), _hazards(), _keys(), _mounts(), _out() (+34 more)

### Community 20 - "PC-Table Fold-Overlap Analysis"
Cohesion: 0.17
Nodes (23): analyze(), combine(), frame_index(), inspect_inline_frames(), match_frame(), signature(), source_key(), analyze() (+15 more)

### Community 21 - "Upstream Triage Tests"
Cohesion: 0.07
Nodes (39): _artifact(), asan(), by_path(), by_sig(), crash(), fake_control(), fake_replay(), _no_control() (+31 more)

### Community 22 - "json"
Cohesion: 0.03
Nodes (97): analyze(), digest(), ids(), owner_matches(), analyze(), edge_ids(), load(), sha() (+89 more)

### Community 23 - "Phase3 Trial Runner"
Cohesion: 0.06
Nodes (37): container_is_running(), inspect_container_state(), remove_container(), _finalize_online_trial(), _monitor_online_trial(), _classify_trial_crashes(), collect_all_trial_results(), _dir_has_real_seeds() (+29 more)

### Community 24 - "Phase4 CVE Analysis"
Cohesion: 0.14
Nodes (20): analyze_cve(), _assign_times_to_bug(), check_duration_override(), describe_duration_sources(), find_time_to_target_bug(), load_trial_data(), resolve_trial_duration(), results_dir() (+12 more)

### Community 25 - "index.md"
Cohesion: 0.05
Nodes (28): Historical optimization report requirements, Independent Bloaty report validation, Independent curl report validation, Independent FreeType2 report review, Independent HarfBuzz report validation, Independent review of the paper optimization reports, Independent JsonCpp report review, Independent LCMS report validation (+20 more)

### Community 26 - "Sandbox Egress / Credentials"
Cohesion: 0.06
Nodes (26): _access_token(), access_token_remaining_secs(), active_account(), build_proxy_run_command(), clear_session_marker(), _container_running(), _credential_expiry(), credential_outlives() (+18 more)

### Community 27 - "os"
Cohesion: 0.07
Nodes (36): baseline_manifest(), build_command(), input_manifest(), inspect_image(), load_coverage_script(), main(), lane(), read_edge_ids() (+28 more)

### Community 28 - "Phase3 K8s Runner"
Cohesion: 0.13
Nodes (26): apply_and_wait(), build_and_push_images(), collect_artifacts(), collector_pod_spec(), collector_tar_cmd(), compute_replay_metrics(), cve_key(), extract_initial_corpus() (+18 more)

### Community 29 - "Line-Exec / Introspector"
Cohesion: 0.11
Nodes (18): main(), reachable_from(), aggregate(), coverage_build(), discover(), export_line_counts(), _image_present(), load_sources() (+10 more)

### Community 30 - "lib: crash_classify.py"
Cohesion: 0.08
Nodes (22): is_abort_report(), classify_run(), compile_command(), matches_reference(), report_identity(), signature_matches(), verify_poc(), VerifyResult (+14 more)

### Community 31 - "lib: sys"
Cohesion: 0.14
Nodes (12): build_arvo_vulnerable(), build_arvo_with_source_intercept(), _build_with_source_intercept_inner(), _cleanup(), download_arvo_poc(), fetch_arvo_issue(), _force_remove(), get_arvo_build_output() (+4 more)

### Community 32 - "tests: test_profile_target_libs.py"
Cohesion: 0.08
Nodes (38): _sec(), test_strategy_classic_arvo_wires_gcr_rebuild(), runner(), _cmd(), FakeDocker, _glibc_in_out(), _listing(), _load() (+30 more)

### Community 33 - "tests: test_phase3_runner.py"
Cohesion: 0.08
Nodes (29): trial_container_name(), _afl_trial(), _capture_launch(), _Clock, _mirror(), _monitor(), _stale_trial(), test_a_long_lived_relaunch_resets_the_crash_loop_count() (+21 more)

### Community 34 - "prework/fuzzbench_upstream: utils.py"
Cohesion: 0.06
Nodes (23): build(), check_skip_det_compatible(), fuzz(), get_stats(), prepare_build_environment(), prepare_fuzz_environment(), run_afl_fuzz(), build() (+15 more)

### Community 35 - "prework: re"
Cohesion: 0.06
Nodes (29): add_c_fold(), add_h_call(), add_header_fold(), defined_function_names(), function_body_lines(), function_defs(), _function_name(), guard_insert_line() (+21 more)

### Community 36 - "Bloaty coverage campaign: exclusive IDs and same-input checks"
Cohesion: 0.05
Nodes (20): Bloaty coverage campaign: exclusive IDs and same-input checks, Common-reference coverage, Interpretation and scope, Original-runtime and deployment confirmation, Saved evidence, Three real baseline inputs, What the matched operation does, exited() (+12 more)

### Community 37 - "docs/superpowers: AFL++ Migration + Sandboxed "
Cohesion: 0.07
Nodes (40): Online 24h Coverage Results, Replay-on-baseline coverage instrument, Optimizer CPU + hot-swap cost charging, AFL++ Prework Images Plan, AFL++ v5.02c pinned engine, bench-aflpp pinned per-target image, ARVO source extraction (extract_arvo / strip_identity), Four-state PoC bug-survival verification (+32 more)

### Community 38 - "tests: test_upstream_build.py"
Cohesion: 0.06
Nodes (37): build_prework_rebuild_command(), _staged_compile_command(), upstream_compile_args(), vcs_dir_for(), _vcs_git_dirs(), _vcs_mount_args(), test_arvo_command_refuses_a_cache(), test_arvo_harness_command_is_byte_identical() (+29 more)

### Community 39 - "analysis: covtime_on_baseline.py"
Cohesion: 0.07
Nodes (10): series(), ttb(), cumulative_on_grid(), main(), trial_curve(), compute_speedup(), plot_coverage_over_time(), plot_execs_per_sec() (+2 more)

### Community 40 - "tests: test_ubsan_triage.py"
Cohesion: 0.08
Nodes (37): _Ctx, _replay(), _verdict(), sanitizer_identity(), ubsan_identity(), ubsan_signature_matches(), verify_crash_reproduces(), classify_replay_output() (+29 more)

### Community 41 - "lib/__init__.py"
Cohesion: 0.11
Nodes (10): _setup_build(), _ledger(), test_fuzzbench_extract_builds_baseline_from_stripped_tree(), test_setup_build_charges_measured_cgroup_cpu_not_cores_times_wall(), test_setup_build_falls_back_to_cores_times_wall_without_a_marker(), test_setup_build_multicore_then_one_core_retry(), fake(), test_setup_build_no_retry_on_success_timeout_or_same_core() (+2 more)

### Community 42 - "skills/profile-once-fuzz-folds: replay_fuzzer_profile.py"
Cohesion: 0.08
Nodes (17): afl-showmap -C replay form, build_hotspots(), build_replay_profile_docker_command(), flat_target_share(), _load_hotspot_table(), _load_real_fuzzer_profile(), _load_target_libs(), main() (+9 more)

### Community 43 - "tests: test_upstream_online.py"
Cohesion: 0.06
Nodes (35): cmd(), _trial_env_record(), test_fuzzbench_rebuild_never_touches_host_tree(), test_arvo_preflight_smoke_is_byte_identical(), test_preflight_poc_stage_is_skipped_for_fuzzbench(), test_preflight_tool_runs_the_setup_profile_check(), test_bootstrap_requires_every_script_the_profiler_loads(), test_an_agent_that_will_not_die_is_reported_loudly() (+27 more)

### Community 44 - "tests: pytest"
Cohesion: 0.07
Nodes (22): test_comparison_requires_complete_trial_groups(), test_coverage_regression_is_reported_as_negative(), test_holm_preserves_original_order_and_monotonic_adjustment(), test_same_benchmark_cannot_silently_use_a_different_campaign(), test_table_refuses_charged_results(), test_explicit_selection_cannot_hide_duplicate_benchmark_ids(), test_explicit_selection_checks_identities_not_just_count(), test_publication_aggregate_refuses_partial_benchmark_set() (+14 more)

### Community 45 - "fb_ccache.py"
Cohesion: 0.04
Nodes (46): _prepare_fb_ccache_template(), ccache_globally_enabled(), cmplog_hook_sites(), compare_outs(), compare_outs_masked(), compare_with_noise(), _context(), _ctx_match() (+38 more)

### Community 46 - "tools: upstream_ccache_equivalence."
Cohesion: 0.12
Nodes (14): restore_ownership(), compare_outs(), cpus_str(), decide_verdict(), EqError, harness_files(), learn_noise(), main() (+6 more)

### Community 47 - "tests: verify_crash_signatures.py"
Cohesion: 0.11
Nodes (22): main(), is_target_bug_find(), normalize_signature(), summarize_trials(), trial_found_bug(), trial_time_to_bug(), ubsan_check(), _crash() (+14 more)

### Community 48 - "f"
Cohesion: 0.03
Nodes (42): atomic(), evidence(), load_ids(), main(), lane(), run(), sha(), build_fuzzers() (+34 more)

### Community 49 - "tests: test_tracked_git.py"
Cohesion: 0.11
Nodes (18): git_cmd(), git_dir_for(), strip_vcs_metadata(), _under_preserved(), _git_init_baseline(), _reassert_edit_mtimes(), _write_cumulative_diff(), test_commit_tag_diff_and_revert_all_work_out_of_tree() (+10 more)

### Community 50 - "tools: onboard_upstream.py"
Cohesion: 0.12
Nodes (30): upstream_image_tag(), build(), build_image(), compile_sanitizer(), discover_harnesses(), _docker(), image_checkouts_output(), image_has_dir() (+22 more)

### Community 51 - "analysis: cross_check_bugs.py"
Cohesion: 0.10
Nodes (16): confirm_gap(), crashes(), deployed_binaries(), line_moved_only(), main(), normalize(), one(), one_gap() (+8 more)

### Community 52 - "tests: test_fuzzbench_run.py"
Cohesion: 0.09
Nodes (29): _overwrite_binary(), _fb_bin(), _fb_trial(), _launch(), fake_run(), _old_runner_cmd(), _set(), _sha1() (+21 more)

### Community 53 - "threading"
Cohesion: 0.04
Nodes (45): main(), work(), replay(), cpu_list(), load_helper(), main(), prime_references(), run_lane() (+37 more)

### Community 54 - "tools: run_covtime.py"
Cohesion: 0.06
Nodes (27): crashed_ttb(), _int_env(), _cov(), manifest(), _cov(), manifest(), pull(), replay() (+19 more)

### Community 55 - "skills/profile-once-fuzz-folds: build_corpus.py"
Cohesion: 0.06
Nodes (31): geometric_ladder(), instability_at(), _is_runtime(), main(), _materialize(), parse_flat(), profile_corpus(), profile_subset() (+23 more)

### Community 56 - "argparse"
Cohesion: 0.07
Nodes (28): aggregate(), main(), read_ids(), read_trial(), save_ids(), set_parts(), sha256(), main() (+20 more)

### Community 57 - "tools: .run()"
Cohesion: 0.12
Nodes (11): compiled_sources(), helper_in_binary(), link_line_sources(), load_audit(), test_link_line_sources(), test_load_audit_skips_bad_lines(), chown_back(), EqError (+3 more)

### Community 58 - "launch.py"
Cohesion: 0.11
Nodes (15): boot_id(), label_args(), launcher_token(), process_start_time(), _relative_to(), set_launcher_experiment(), _token_for(), test_chown_back_outside_a_session_is_named_labelled_and_timed() (+7 more)

### Community 59 - "tests: test_onboard_upstream.py"
Cohesion: 0.11
Nodes (30): _bases_file(), _elf(), _fake_docker(), run_logged(), _fake_oss_fuzz(), _git(), _meta(), _no_docker() (+22 more)

### Community 60 - "_extract_project_fuzz_support_tree"
Cohesion: 0.15
Nodes (8): build_image(), _extract_project_fuzz_support_tree(), _merge_missing_support_tree(), _project_build_requires_fuzz_support(), _project_workdir_from_dockerfile(), _stage_project_fuzz_support(), test_merge_missing_support_tree_copies_non_source_files_only(), test_project_workdir_from_dockerfile_handles_relative_workdir()

### Community 61 - "lib: provenance.py"
Cohesion: 0.06
Nodes (36): _base_builder_record(), _benchmark_type(), binary_fingerprint(), classify_artifact(), diff_attribution(), experiment_image(), _fb_const(), fuzzbench_build_flags() (+28 more)

### Community 62 - "prework: upstream_ccache.py"
Cohesion: 0.08
Nodes (25): ccache_docker_args(), parse_stats(), prepare_upstream_ccache_template(), read_trial_stats(), read_verified_modes(), seed_cache(), slim_stats(), template_dir() (+17 more)

### Community 63 - "tests: test_sandbox_launch.py"
Cohesion: 0.07
Nodes (28): build_agent_docker_command(), build_agent_env(), test_ccache_dir_reaches_the_broker_but_not_the_agent(), slow(), test_a_host_path_smuggled_into_an_allowlisted_key_is_dropped(), test_agent_container_is_named_labelled_and_runs_under_init(), test_agent_tools_speak_the_broker_protocol(), test_docker_command_drops_privileges_and_capabilities() (+20 more)

### Community 64 - "re"
Cohesion: 0.04
Nodes (50): bloaty_map(), main(), sha(), symbolize(), canonical(), dest(), main(), map_binary() (+42 more)

### Community 65 - "analysis: os"
Cohesion: 0.16
Nodes (10): discovery_ms(), growth_from_maps(), main(), one_trial(), parse_replay_log(), replay_key(), replay_order(), _replay_trial() (+2 more)

### Community 66 - "tests: test_afl.py"
Cohesion: 0.06
Nodes (32): _coerce(), collect_crashes(), crash_time_secs(), parse_fuzzer_stats(), parse_plot_data(), scan_crashes(), test_collect_crashes_is_sorted_by_time(), test_collect_crashes_on_missing_dir_is_empty() (+24 more)

### Community 67 - "tests: test_online_mutation_capture"
Cohesion: 0.07
Nodes (19): collect_round_mutations(), request_mutation_dump(), _launch(), test_a_silent_trial_is_skipped_not_waited_on(), test_capture_trials_load_the_shim(), test_collect_ignores_an_incomplete_batch(), test_collect_is_deterministic_for_a_seed(), test_collect_samples_across_all_capture_trials() (+11 more)

### Community 68 - "skills/profile-once-fuzz-folds: target_libs.py"
Cohesion: 0.11
Nodes (17): cache_key(), _cached(), _image_id(), is_libc_family(), ld_library_path(), _ldd_script(), libc_in_out(), _missing() (+9 more)

### Community 69 - "tests: test_setup_cve_arvo_records_"
Cohesion: 0.06
Nodes (9): _rebuild(), test_setup_cve_arvo_downloads_seed_corpus_before_optimize(), fake_copy_arvo_output(), fake_download_seed_corpus(), fake_optimize(), test_setup_cve_arvo_fails_when_optimization_is_not_applied(), test_setup_cve_arvo_records_bug_removal_and_keeps_the_fold(), build_arvo_with_source_intercept() (+1 more)

### Community 70 - "config.py"
Cohesion: 0.07
Nodes (20): AflLaunch, _arvo_afl_env(), build_afl_launch(), _fuzzbench_afl_env(), fuzzbench_options_dict(), fuzzbench_out_set(), fuzzbench_runtime_libs(), parse_options_section() (+12 more)

### Community 71 - "collections"
Cohesion: 0.07
Nodes (23): files(), main(), atomic_json(), extract(), main(), sha(), text(), aggregate_functions() (+15 more)

### Community 72 - "tests: test_auth_retry.py"
Cohesion: 0.06
Nodes (26): _is_auth_failure(), _reseed_credentials_after_auth_failure(), _store_credential_is_usable(), seed_store(), test_a_credential_about_to_expire_is_not_usable(), test_a_missing_store_is_not_usable(), test_a_valid_store_is_usable(), test_an_expired_store_is_not_usable() (+18 more)

### Community 73 - "analysis: paper_benchmark_results.py"
Cohesion: 0.11
Nodes (24): collect(), comparison(), curve_evidence(), digest(), fetch(), format_pvalue(), holm(), latex() (+16 more)

### Community 74 - "data/paper/validation/exclusive_edges_audit.py"
Cohesion: 0.06
Nodes (61): audit(), bind_source_copies(), compare_aggregate(), compare_fresh_dataset(), compare_table(), exact_median(), fresh_coverage_sources(), inspect_trial() (+53 more)

### Community 75 - "tests: measure_binary()"
Cohesion: 0.13
Nodes (13): measure_binary(), corpus(), _Result, test_a_binary_that_cannot_run_raises_instead_of_returning_a_time(), test_a_nonzero_exit_with_a_real_report_is_still_timed(), test_a_report_without_the_timing_marker_raises(), test_libfuzzer_only_kwargs_are_accepted_and_ignored(), test_measure_pair_interleaved_alternates_order_and_reports_ratios() (+5 more)

### Community 76 - "inspect"
Cohesion: 0.25
Nodes (5): plot_time_to_bug_boxplot(), test_optimization_diff_is_written_regardless_of_attempt(), test_per_attempt_copy_is_still_kept_for_forensics(), test_retry_resets_the_tree_to_the_profiled_state(), test_the_round_reads_optimization_diff()

### Community 77 - "build_image.py"
Cohesion: 0.14
Nodes (11): build_docker_command(), build_image(), read_pin(), stage_source(), test_build_docker_command_carries_labels(), test_build_docker_command_pins_base_and_aflpp(), test_build_docker_command_rejects_unpinned_base(), test_build_image_stamps_the_definition_hash() (+3 more)

### Community 78 - "tools: fb_ccache_equivalence.py"
Cohesion: 0.14
Nodes (18): fuzzbench_build_command(), fuzzbench_image_tag(), test_build_command_unchanged_without_cache(), _cleanup_containers(), cpus_str(), _fuzz_target(), main(), _on_signal() (+10 more)

### Community 79 - "phase3_online.py"
Cohesion: 0.09
Nodes (23): _amend_swap_row(), _copy_units(), _fuzzer_state(), hot_swap(), hot_swap_one(), OnlineState, _overwrite(), _record_resume() (+15 more)

### Community 80 - "tests: test_pc_table_fold_overlap.p"
Cohesion: 0.15
Nodes (27): bound(), capture(), checksum(), classify(), fn(), row(), test_alias_array_cannot_be_overridden_by_false_ambiguity_flag(), test_ambiguous_old_catalog_source_owner_unknown() (+19 more)

### Community 81 - "tools: run_hotspotdiff.py"
Cohesion: 0.11
Nodes (20): analyze_one(), _corpus_source_dir(), diff_profiles(), _dir_has_files(), _extract_bundled_seed_corpus(), is_noise_frame(), load_manifest(), _load_skill_module() (+12 more)

### Community 82 - "cgroup_cpu.py"
Cohesion: 0.09
Nodes (16): CgroupCpuSampler, container_cpu_usage_s(), _container_id(), cpu_stat_build_wrapper(), parse_build_cpu_s(), _read_usage_s(), _scope_cpu_stat_path(), test_build_wrapper_runs_the_build_then_reads_cpu_stat_keeping_exit_code() (+8 more)

### Community 83 - "prework: logging"
Cohesion: 0.13
Nodes (15): build_fuzzbench_image(), check_benchmark_dockerfile(), _docker_build(), _image_workdir(), main(), manifest_fuzzbench_dirs(), patched_benchmark_builder_dockerfile(), patched_builder_dockerfile() (+7 more)

### Community 84 - "tests: test_crash_identity_baseline"
Cohesion: 0.11
Nodes (16): assert_crash_site(), assert_site(), _assert_out(), _fake_replay(), replay(), _seq_replay(), test_assert_site(), test_assert_site_expression_with_quotes() (+8 more)

### Community 85 - "Examples and interpretation"
Cohesion: 0.04
Nodes (46): Bug campaign: `libxml2_xml_e85b9b`, Coverage campaign: `libxml2_xml`, E10: Precompute a division descriptor per table size, E11: Cache a power-of-two bucket mask, E12: Avoid work on an empty hash table, E13: Reduce the initial dictionary allocation, E14: Reuse stored error strings, E15: Search delimiters using word scans and memchr (+38 more)

### Community 86 - "prework: upstream_image.py"
Cohesion: 0.11
Nodes (15): build_command(), build_upstream_image(), definition_hash(), load_meta(), load_pins(), pinned_dockerfile(), build_image(), _expected_hash() (+7 more)

### Community 87 - "data/paper/validation/validation_summary.md"
Cohesion: 0.05
Nodes (32): HarfBuzz C1 correction (2026-11-09), Uncharged paper results and true exclusive-edge columns, Independent exact OCI import audit, Independent exclusive-edge set validation, Existing claude-manager evidence: independent audit, Independent existing source-line set audit, Final table source and interpretation review, Corrected harfbuzz bug source (+24 more)

### Community 88 - "tests: test_replay_fuzzer_profile.p"
Cohesion: 0.16
Nodes (16): _fake_hotspots(), _load_module(), _no_target_libs(), test_a_failed_or_unsupported_perf_script_is_refused(), test_good_status_parses(), test_hotspot_table_failure_fails_the_profile_loudly(), test_profile_has_no_target_dso_share_gate(), test_replay_profile_command_perf_records_a_readonly_replay_loop() (+8 more)

### Community 89 - "LLMs and AI Agents Applied to Fuzzing and Automated Vulnerability Discovery Pipelines"
Cohesion: 0.05
Nodes (42): Cited Findings, Cited Findings, Cited Findings, Cited Findings, Cited Findings, Cited Findings, Cited Findings — nearest neighbours (and why each is NOT the same thing), Cited Findings — negative evidence (+34 more)

### Community 90 - "analysis: compare_opt_levels.py"
Cohesion: 0.16
Nodes (9): _compare(), load_run(), main(), _med(), _one_draw(), _ratio(), a12_effect_label(), mann_whitney_u() (+1 more)

### Community 91 - "subprocess"
Cohesion: 0.05
Nodes (50): atomic(), build(), main(), lane(), publish(), sha(), atomic(), build() (+42 more)

### Community 92 - "analysis: plot_bug_campaign_summary.py"
Cohesion: 0.19
Nodes (9): a12(), cov_series(), exec_series(), main(), mwu(), optimizer_core_s(), round_counts(), rounds() (+1 more)

### Community 93 - "20261109-before-c1-harfbuzz/paper/validation/validation_summary.md"
Cohesion: 0.14
Nodes (6): Independent exact OCI import audit, Independent exclusive-edge set validation, Existing claude-manager evidence: independent audit, Independent existing source-line set audit, Independent parallel replay launcher audit, Replay variability audit

### Community 94 - "tests: scrub()"
Cohesion: 0.12
Nodes (13): scrub(), test_a_normal_ossfuzz_build_log_is_not_withheld(), test_drops_sanitizer_frames_naming_the_bug(), test_drops_stack_frames_even_without_a_summary_line(), test_drops_the_crashing_input_path(), test_empty_log_is_empty(), test_fails_closed_when_a_trace_rides_along_with_compiler_output(), test_generic_error_matching_never_defeats_fail_closed() (+5 more)

### Community 95 - "tools: log()"
Cohesion: 0.18
Nodes (25): apport_active_fix(), apport_default_fix(), apport_unit_fix(), backup(), comment_out(), conflicts_fix(), daemon_json_fix(), dropin_fix() (+17 more)

### Community 96 - "tests: retriage_experiment.py"
Cohesion: 0.20
Nodes (12): main(), summarize_triage(), target_bug_ttb(), triage_trial(), _mk(), test_did_not_run_is_never_silently_treated_as_no_crash(), test_missing_crash_dir_is_empty(), test_only_the_matching_signature_counts_as_the_target_bug() (+4 more)

### Community 97 - "bootstrap_server.py"
Cohesion: 0.17
Nodes (13): build_support_images(), build_target_images(), check_images(), check_prereqs(), _check_upstream_images(), image_definition_label(), _image_exists(), image_state() (+5 more)

### Community 98 - "test_run_benchmark.py"
Cohesion: 0.08
Nodes (30): _online_phase3(), _run_main(), test_explicit_duration_reaches_both_phases(), test_main_installs_launcher_cleanup_before_online_phase_3(), test_main_installs_launcher_cleanup_before_phase_2(), test_main_installs_launcher_cleanup_before_phase_3(), test_non_positive_duration_is_rejected(), test_online_pertrial_invocation_passes_duration_to_phase3() (+22 more)

### Community 99 - "LLMs and AI Agents That Optimize Code for Performance (Speed), Outside Security Contexts"
Cohesion: 0.05
Nodes (37): Cited Findings, Cited Findings, Cited Findings, Cited Findings, Cited Findings, Cited Findings (all RECENT, 2025–2026), Cited Findings (RECENT 2026 first), Cross-cutting summary table (for the writer) (+29 more)

### Community 100 - "lib: SwapSignal"
Cohesion: 0.20
Nodes (9): SwapSignal, test_hot_swap_one_signals_only_its_paired_baseline(), test_per_trial_swap_reaches_only_its_paired_baseline(), test_reset_clears_per_trial_counts(), test_shared_and_per_trial_counts_add_up_for_the_pair(), test_shared_swap_reaches_every_baseline_as_before(), test_swap_that_reached_no_trial_is_not_recorded(), test_swaps_log_names_the_trial() (+1 more)

### Community 101 - "fuzz_verify_cert.c"
Cohesion: 0.06
Nodes (32): LLVMFuzzerTestOneInput(), init_frame(), key_ctx_update_implicit_iv(), LLVMFuzzerTestOneInput(), LLVMFuzzerTestOneInput(), fuzz_process_outgoing_link(), init_c2_incoming_tun(), init_c2_outgoing_link() (+24 more)

### Community 102 - "tests: test_coverage_growth_replay."
Cohesion: 0.11
Nodes (9): _image(), test_failed_replay_removes_the_stale_csv(), test_interrupted_replay_keeps_the_previous_csv(), test_main_prints_the_traceback_of_a_crashed_trial_and_carries_on(), test_real_replay_runs_discovery_order_through_a_crash_and_a_hang(), test_replay_that_raises_removes_the_stale_csv(), test_successful_replay_replaces_the_csv_atomically(), test_unreadable_map_is_counted_with_no_edges_not_fatal() (+1 more)

### Community 103 - "Increasing Fuzzing Throughput via Systems, Instrumentation, and Runtime Techniques"
Cohesion: 0.05
Nodes (36): Cited Findings, Cited Findings, Cited Findings, Cited Findings, Cited Findings, Gaps, Gaps, Gaps (+28 more)

### Community 104 - "Worked code examples"
Cohesion: 0.06
Nodes (36): Bloaty: deployed optimization history for the paper, Bug benchmark, Completeness and limits, Coverage benchmark, E10: Unroll fixed-size operand initialization, E11: Expose tiny MCInst/operand helpers for inlining, E12: Specialized Capstone stream formatter, E13: Devirtualize the decoder byte reader (+28 more)

### Community 105 - "test_sandbox_egress.py"
Cohesion: 0.07
Nodes (23): Handler, host_allowed(), _isolate_credential_store(), _oauth(), _oauth_refreshed(), _redirect_store(), _store(), test_allows_the_backends_the_optimizer_actually_uses() (+15 more)

### Community 106 - "Transformation examples and limits"
Cohesion: 0.06
Nodes (36): Complete deployed-round inventory, E1, E10, E11, E12, E13, E14, E15 (+28 more)

### Community 107 - "Representative transformations and limits"
Cohesion: 0.06
Nodes (34): Bug campaign — 46 deployed rounds, Coverage campaign — 42 deployed rounds, E10 — 32-bit hash-only ciphersuite key and weakened initial-transcript key., E11 — 64-bit fingerprint cache later repaired to compare exact list bytes., E12 — Memoized transcript hash transitions and first-flight assumptions., E13 — Deferred transcript hashing with flush, drop and per-digest bookkeeping., E14 — Recycled heap blocks, static stores and altered allocation lifetime., E15 — Oversized static record slabs with delayed guard traps. (+26 more)

### Community 108 - "tests: test_phase3_k8s_runner.py"
Cohesion: 0.12
Nodes (16): build_job_spec(), pick_biggest_corpus(), stage_build_context(), _manifest(), test_apply_and_wait_raises_on_deadline(), test_archive_baseline_only_opt_out(), test_build_job_spec_matches_indexed_contract(), test_collector_exec_tar_cmd_excludes_corpora() (+8 more)

### Community 109 - "tools: preflight_upstream_batch.py"
Cohesion: 0.15
Nodes (12): builders(), _csv(), first_pass(), main(), order_entries(), pending(), result_path_for(), select() (+4 more)

### Community 110 - "decoder_fuzzer.cpp"
Cohesion: 0.06
Nodes (3): add_lengths(), heap_read(), main()

### Community 111 - "mutation_dump_mutator.c"
Cohesion: 0.33
Nodes (5): LLVMFuzzerCustomMutator(), mdump_below(), mdump_next(), mdump_queue_pass(), mdump_write_slot()

### Community 112 - "run"
Cohesion: 0.07
Nodes (14): _agent_raises(), _assert_removed_before_cleanup(), _FakeSampler, _Gone, _ordered_teardown(), run(), test_a_timed_out_agent_is_removed_before_cleanup(), test_an_agent_stuck_dead_after_a_good_run_keeps_its_round() (+6 more)

### Community 113 - "tests: test_phase3_online_afl.py"
Cohesion: 0.13
Nodes (12): _corpus_file_count(), snapshot_live_corpus(), get_live_corpus_dir(), test_corpus_count_reads_the_queue(), test_live_corpus_dir_is_not_the_seed_input_dir(), test_live_corpus_dir_points_at_the_afl_queue(), test_online_finalize_reads_afl_stats_not_console_text(), test_online_rebuilds_go_through_the_prework_image() (+4 more)

### Community 114 - "skills/profile-once-fuzz-folds: real_fuzzer_profile.py"
Cohesion: 0.22
Nodes (13): build_perf_record_command(), build_profile_docker_command(), _count_files(), _inspect_pid(), main(), parse_args(), _probe_seed(), _run() (+5 more)

### Community 115 - "tests: csv"
Cohesion: 0.25
Nodes (6): parse_control(), test_band_keeps_missing_times_unknown_without_warnings(), test_control_must_match_original_corpus(), test_crash_skipped_input_is_not_silently_treated_as_complete(), test_merge_edges_accumulate_in_discovery_order(), test_plot_time_to_bug_boxplot_emits_no_ticklabel_warning()

### Community 116 - "analysis: attribute_ledger()"
Cohesion: 0.16
Nodes (7): attribute_ledger(), first_round(), is_setup(), key_of(), round_at(), _AuditMatcher, _span()

### Community 117 - "Representative transformations and qualifications"
Cohesion: 0.06
Nodes (31): Deployment histories, E1, E10, E11, E12, E13, E14, E15 (+23 more)

### Community 118 - "afl-showmap.c"
Cohesion: 0.22
Nodes (16): analyze_results(), classify_counts(), deinit_shmem(), execute_testcases(), execute_testcases_filelist(), fuzz_run_target(), main(), pre_afl_fsrv_write_to_testcase() (+8 more)

### Community 119 - "tests: test_phase4_bug_survival.py"
Cohesion: 0.15
Nodes (10): classify_trial_outcome(), summarize_bug_survival(), test_a_find_despite_a_no_crash_verdict_is_flagged(), test_finding_the_bug_is_found_regardless_of_verdict(), test_no_finding_with_a_live_bug_is_not_found(), test_no_finding_with_a_removed_bug_is_bug_absent(), test_survival_rate_is_none_when_nothing_is_verified(), test_survival_summary_counts_and_rates() (+2 more)

### Community 120 - "statistics"
Cohesion: 0.06
Nodes (34): col(), compare(), round_provenances(), baseline_bin(), main(), measure_trial(), replay(), trial_prefixes() (+26 more)

### Community 121 - "tools: parity()"
Cohesion: 0.13
Nodes (19): clocksource_fix(), epb_fix(), freq_range_fix(), fw_boot_fix(), governor_fix(), idle_fix(), idle_gov_fix(), idle_want_for() (+11 more)

### Community 122 - "tools: collect()"
Cohesion: 0.15
Nodes (12): build_cpusets(), build_ok(), collect(), guarded(), pick(), promote(), resolve(), work() (+4 more)

### Community 123 - "docs: Upstream fix policy (A1-A7 /"
Cohesion: 0.11
Nodes (12): FuzzBench projects under AFL++, manifest_fuzzbench.json, FuzzBench, libtpms smoke campaign, OSS-Fuzz parity build (FUZZING_ENGINE=afl), openvpn upstream target, rnp upstream target, samba upstream target (+4 more)

### Community 125 - "tests: test_prework_extract.py"
Cohesion: 0.11
Nodes (11): build_cp_command(), build_poc_command(), strip_identity(), test_build_cp_command_targets_the_container_not_the_image(), test_build_poc_command_writes_poc_and_log_to_the_mounted_dir(), test_extract_source_only_copies_poc_and_strips_git(), test_extract_source_only_requires_a_poc(), test_strip_identity_is_idempotent() (+3 more)

### Community 126 - "Bases for BEHAVIOR classifications"
Cohesion: 0.06
Nodes (32): Bases for BEHAVIOR classifications, Deployed rounds, E10 — Zero/DC-only JPEG blocks, E11 — Input-derived JPEG block and IDCT memoization, E12 — JPEG entropy buffering and error exits, E13 — In-place format expansion and allocation errors, E14 — Progressive JPEG refinement zero-band shortcut, E15 — Repeated JPEG row reuse (+24 more)

### Community 127 - "tests: test_mutation_capture.py"
Cohesion: 0.21
Nodes (16): _load(), _mount_map(), test_freeze_flat_corpus(), test_generation_command_can_disable_queue_pass(), test_generation_command_dumps_all_mutations(), test_generation_command_reservoir_toggle_and_sample_seed(), test_generation_command_resolves_relative_paths_to_absolute(), test_parse_final_stats_reads_libfuzzer_and_cap_marker() (+8 more)

### Community 128 - "tests: test_run_hotspotdiff.py"
Cohesion: 0.22
Nodes (15): _analyze_args(), _load(), test_analyze_one_captures_and_reports_with_fakes(), test_analyze_one_skips_when_baseline_binary_missing(), test_analyze_one_skips_when_no_builder_image(), test_diff_profiles_categorizes_and_overlaps(), test_diff_summary_not_representative_when_new_hotspot_dominates(), test_diff_summary_verdict_representative_when_overlap_high() (+7 more)

### Community 129 - "prework: fb_build.sh"
Cohesion: 0.14
Nodes (9): cmplog build, pass_noise_masked verdict, Hot-swap AFL restart effect, ccache_fold_hazards(), ccache_verified(), FB_FOLD_DENYLIST, FB_FOLD_IGNORELIST, fb_build.sh script (+1 more)

### Community 130 - "analysis/generate_fuzzbench_coverage_table.py"
Cohesion: 0.31
Nodes (7): count(), fixed_corpus_benchmarks(), generate(), latex_id(), main(), mutation_protocol_note(), significant()

### Community 131 - "test_fuzzbench_build.py"
Cohesion: 0.08
Nodes (21): is_fuzzbench_image(), arvo_compile_args(), _build_command(), _ctx(), test_build_command_upstream_uncached_without_env(), test_build_command_upstream_uses_cache_when_env_set(), test_run_build_snapshot_upstream_branch(), _assert_fb_command() (+13 more)

### Community 132 - "afl-forkserver.c"
Cohesion: 0.10
Nodes (13): afl_fauxsrv_execv(), afl_fsrv_deinit(), afl_fsrv_init(), afl_fsrv_init_dup(), afl_fsrv_kill(), afl_fsrv_killall(), afl_nyx_runner_kill(), fsrv_exec_child() (+5 more)

### Community 133 - "tests: resolve_agent_cpus()"
Cohesion: 0.14
Nodes (13): format_cpuset(), parse_cpuset(), thread_siblings(), _agent_cpus_provenance(), resolve_agent_cpus(), _cores(), test_agent_cpus_derive_to_the_free_physical_cores(), test_agent_cpus_exclude_hyperthread_siblings_of_trial_cores() (+5 more)

### Community 134 - "lib: live_binary()"
Cohesion: 0.11
Nodes (11): resolve_entry(), signature(), live_binary(), live_iter(), _swap_run_time(), trial_online_dir(), test_campaign_level_dir_keeps_every_row(), test_other_trials_swaps_are_ignored() (+3 more)

### Community 135 - "mutation_capture.py"
Cohesion: 0.21
Nodes (8): build_generation_docker_command(), build_replay_timing_docker_command(), build_shim_build_docker_command(), _count_files(), _freeze_flat_corpus(), _parse_final_stats(), _run(), run_mutation_capture()

### Community 136 - "Representative transformations and limits"
Cohesion: 0.07
Nodes (29): E10: Propagate depth failure by returns before throwing, E11: Reuse scan knowledge for verbatim strings, E12: Reuse fixed default settings and literal keys, E13: Outline work into coverage-excluded helpers, E15: Sorted lookup index with linked stable iteration, E16: Skip recovery runs while retaining token boundaries, E17: Defer literal diagnostic strings and move owned messages, E18: Bounded word/SIMD scanning and short-prefix specialization (+21 more)

### Community 137 - "_optimize_and_build"
Cohesion: 0.07
Nodes (16): current_guard(), _clean_build_artifacts(), _containers_left(), _find_harness_source(), _invoke_agent_capture(), _invoke_agent_sandboxed(), _is_infra_build_error(), _optimize_and_build() (+8 more)

### Community 138 - "Representative transformations and assumptions"
Cohesion: 0.07
Nodes (29): E10. Synthesis lapping, copies and pointer filling, E11. Twiddle prepacking and alias broadcasts, E12. Synthetic silence replaces decoder arithmetic, E13. Half-dirty state and direct zero PCM output, E14. Floor rendering runs, SIMD and reciprocal division, E15. PCM pool and persistent zero accumulators, E16. Reusing zero spectra across packets, E17. Shared accumulator prototype and output broadcast (+21 more)

### Community 139 - "tools: screen_arvo_images.py"
Cohesion: 0.23
Nodes (12): test_run_child_exit_code(), compile_from_src(), discover_fuzz_target(), docker_pull(), docker_rmi(), log(), main(), persist() (+4 more)

### Community 140 - "smoke-pods.yaml"
Cohesion: 0.22
Nodes (9): Pod phase3-gpac-baseline-smoke, Pod phase3-gpac-optimized-smoke, name, apiVersion, kind, metadata, apiVersion, kind (+1 more)

### Community 141 - "corpus.py"
Cohesion: 0.12
Nodes (14): _flat_member_name(), stage_upstream_seed_corpus(), _seed_corpus_provenance(), _stage_online_seed_corpus(), test_online_staging_arvo_unchanged(), test_online_staging_empty_fuzzbench_corpus(), _names(), test_directories_are_recreated_each_call() (+6 more)

### Community 142 - "tools/drivers: run_mutresv_driver.sh"
Cohesion: 0.12
Nodes (14): BASH_DEFAULT_TIMEOUT_MS, BASH_MAX_TIMEOUT_MS, BENCHMARK_CLAUDE_MODEL, BENCHMARK_OPTIMIZER, OPTIMIZER_BACKEND, PHASE2_AGENT_BASH_TIMEOUT_MS, PHASE2_MUTATION_CAP, PHASE2_MUTATION_DURATION_SECS (+6 more)

### Community 143 - "triage_upstream_crashes.py"
Cohesion: 0.06
Nodes (35): docker_env_args(), c0_job(), _arm_order(), _artifact_list(), campaign_artifacts(), campaign_pins(), _campaign_pins_with_source(), classify_run() (+27 more)

### Community 144 - "shutil"
Cohesion: 0.05
Nodes (51): atomic(), build(), main(), lane(), publish(), sha(), digest(), extract_archive() (+43 more)

### Community 145 - "tests: _save_agent_session_output()"
Cohesion: 0.22
Nodes (9): _save_agent_session_output(), _transcript_summary(), _result(), test_a_harness_note_is_recorded(), test_an_unwritable_directory_does_not_kill_the_round(), test_attempts_do_not_overwrite_each_other(), test_output_is_written(), test_stderr_and_flags_are_captured() (+1 more)

### Community 146 - "Representative transformations and assumptions"
Cohesion: 0.07
Nodes (27): Deployment history, E1, E10, E11, E12, E13, E14, E15 (+19 more)

### Community 147 - "prework/fuzzbench_upstream: checkout_commit.py"
Cohesion: 0.19
Nodes (7): checkout_repo_commit(), get_repo_type(), git(), git_fetch_unshallow(), hg(), main(), RepoType

### Community 148 - "tools: run_one()"
Cohesion: 0.20
Nodes (8): cleanup_containers(), containers_under(), exp_dir_for(), _restore_ownership(), run_one(), _under(), verdict_src_for(), wipe_entry_dirs()

### Community 149 - "run_replay_speedup"
Cohesion: 0.09
Nodes (15): _dir_has_files(), _freeze_corpus_snapshot(), _load_replay_timing_module(), _phase2_fixed_corpus_dir(), _record_replay_rate(), _replay_rate_path(), _replay_unit_cap(), run_replay_speedup() (+7 more)

### Community 150 - "prework/upstream: fuzz_header.h"
Cohesion: 0.16
Nodes (5): fuzz_fclose(), fuzz_fgets(), fuzz_fopen(), fuzz_select(), fuzz_sendto()

### Community 151 - "k8s/phase3: entrypoint.sh"
Cohesion: 0.24
Nodes (13): add_supported_flag(), ASAN_OPTIONS, classify_fuzzer_exit(), collect_corpus_stats(), collect_crash_times(), finalize_coverage_json(), MSAN_OPTIONS, save_artifacts() (+5 more)

### Community 152 - "tests: test_build_corpus.py"
Cohesion: 0.29
Nodes (11): _args(), _load_module(), test_bulk_replay_command_is_readonly_runs0(), test_crash_filter_command_is_readwrite_and_removes(), test_grow_command_is_crash_tolerant(), test_grow_command_mounts_corpus_readwrite_with_no_perf(), test_grow_command_resolves_relative_paths_to_absolute(), test_run_build_corpus_filters_crashers_only_when_bulk_crashes() (+3 more)

### Community 153 - "tests: test_upstream_ccache_phase3."
Cohesion: 0.29
Nodes (10): _bin(), _good_build(), fn(), _prep(), test_fuzzbench_entry_is_not_handled(), test_noise_masked_does_one_extra_uncached_build(), test_template_failure_disables_campaign_ccache(), differs() (+2 more)

### Community 154 - "tests: test_upstream_sanitizer_env."
Cohesion: 0.18
Nodes (14): _ctx(), _env_pairs(), _load_profile(), _measured_cmds(), _profile_argv(), fake_run(), _profile_cmd(), test_host_gate_measure_binary_carries_the_kinds_set() (+6 more)

### Community 155 - "numpy"
Cohesion: 0.09
Nodes (16): build_matrix(), load(), main(), plot(), target_dir(), plot_experiment(), throughput(), band() (+8 more)

### Community 156 - "tests: map_function()"
Cohesion: 0.37
Nodes (11): map_function(), sample(), test_rejects_arbitrary_byte_store_without_counter_update(), test_rejects_branch_before_write(), test_rejects_clobbered_hoisted_pointer(), test_rejects_index_hashing(), test_rejects_low_high_byte_counter_alias(), test_rejects_nondominating_pointer_definition() (+3 more)

### Community 157 - "phase4_analysis.py"
Cohesion: 0.09
Nodes (14): generate_summary_table(), analyze_crash_artifact(), extract_execs_per_second(), format_duration(), generate_report(), _result_duration(), load_coverage_data(), main() (+6 more)

### Community 158 - "docs: One identity, three refreshe"
Cohesion: 0.18
Nodes (6): harvest_credentials fold-back, Phase-2 optimizer sandbox audit, Sandbox credential store, sandbox/egress.py credential flow, Allowlisting egress proxy (platform.claude.com), Three credential copies (host/store/session)

### Community 159 - "tests: test_optimizer_timeout.py"
Cohesion: 0.12
Nodes (14): _deadline_capped_timeout(), _make_apply_fuzz_source_folds_prompt_with_mode(), _optimizer_timeout(), _skill_mention(), test_a_positive_value_is_honoured(), test_an_empty_value_falls_back_instead_of_crashing_at_import(), test_garbage_falls_back_instead_of_crashing(), test_negative_means_no_cap() (+6 more)

### Community 160 - "k8s/phase3: env"
Cohesion: 0.15
Nodes (13): args, env, image, imagePullPolicy, name, securityContext, volumeMounts, name (+5 more)

### Community 161 - "k8s/phase3: volumes"
Cohesion: 0.18
Nodes (13): Pod phase3-librawspeed-optimized-smoke, medium, sizeLimit, spec, spec, apiVersion, kind, metadata (+5 more)

### Community 162 - "tests: test_paper_edge_set_replay.p"
Cohesion: 0.36
Nodes (7): fake_coverage(), discovery(), growth(), fixture_replay(), test_replay_fails_closed_on_missing_or_extra_map(), test_replay_fails_closed_when_log_incomplete(), test_replay_union_excludes_untimed_and_permits_skipped_empty()

### Community 163 - "tests: test_upstream_ccache_equival"
Cohesion: 0.36
Nodes (10): _bin(), _elf(), _out(), _pairs(), test_verdict_fail_loaded_code_diff(), test_verdict_fail_missing_pair_or_harness_set(), test_verdict_fail_warm_without_hits(), test_verdict_fail_when_cached_build_unused() (+2 more)

### Community 164 - "tools: configure_fuzz_host.sh scrip"
Cohesion: 0.19
Nodes (13): allowed_cmdline(), cmdline_extras(), cmdline_get(), grub_get(), grub_values(), in_list(), in_list_exact(), info() (+5 more)

### Community 165 - "analysis: verify_crashes.py"
Cohesion: 0.13
Nodes (11): _find_trial_dir(), _locate_artifact(), main(), _manifest(), _target_image(), _trial_records(), _fake_docker_logs(), test_get_container_duration_seconds_parses_docker_timestamps() (+3 more)

### Community 166 - "tests: test_replay_timing.py"
Cohesion: 0.29
Nodes (8): _load_replay_module(), test_compare_is_baseline_over_optimized(), test_measure_binary_medians_repeats_and_counts_units(), fake_runner(), test_measure_binary_raises_on_failed_run(), test_median_of_takes_middle_value(), test_parse_replay_stats_pulls_executed_units(), test_replay_command_is_deterministic_non_mutating()

### Community 167 - "k8s/phase3: env"
Cohesion: 0.17
Nodes (12): env, image, imagePullPolicy, name, securityContext, volumeMounts, name, value (+4 more)

### Community 168 - "mruby historical optimization report"
Cohesion: 0.07
Nodes (27): Deployed-round inventory, E10: Floating shifts and fixed-point exits, E11: Backtrace counting, memoized searches and direct packing, E12: Return results without caller output locals, E13: Pointer-keyed argument-format memoization, E14: Parser list-tail caches and local-variable absence filter, E15: Lexer buffer specialization, pushback and byte runs, E16: Compiler/pool capacity, lazy allocation and AST chunks (+19 more)

### Community 169 - "tools: grep_files()"
Cohesion: 0.17
Nodes (12): cron_get(), dockerd_flags_files_get(), dropin_get(), exec_override_get(), grep_files(), limits_get(), sd_conf_get(), slice_get() (+4 more)

### Community 170 - "tools/drivers: run_gpt55_driver.sh"
Cohesion: 0.18
Nodes (10): BENCHMARK_CODEX_MODEL, BENCHMARK_CODEX_REASONING, BENCHMARK_OPTIMIZER, OPTIMIZER_BACKEND, PHASE2_MUTATION_ENABLED, PHASE2_MUTATION_REQUIRED, PHASE2_MUTATION_SKIP_SIZING, PHASE2_OPTIMIZER_TIMEOUT_SECS (+2 more)

### Community 171 - "tools/drivers: run_nk2_driver.sh"
Cohesion: 0.20
Nodes (11): BENCHMARK_OPTIMIZER, OPTIMIZER_BACKEND, PHASE2_MAX_PARALLEL, PHASE2_OPTIMIZER_SKILL, PHASE2_OPTIMIZER_TIMEOUT_SECS, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS (+3 more)

### Community 172 - "analysis: cpu_cost_report.py"
Cohesion: 0.20
Nodes (8): find_ledgers(), _fmt_hms(), main(), print_human(), _recorded_trial_cores(), report_one(), load(), test_load_skips_a_torn_trailing_line()

### Community 173 - "Transformation examples and caveats"
Cohesion: 0.07
Nodes (27): Deployed rounds, E1, E10, E11, E12, E13, E14, E15 (+19 more)

### Community 174 - "_augment_corpus_with_mutations"
Cohesion: 0.11
Nodes (10): AgentNotRemovedError, _augment_corpus_with_mutations(), _fail(), _combine_seed_and_mutations(), MutationAugmentationError, required(), test_augment_corpus_required_hard_fails_on_zero_mutations(), test_augment_corpus_required_hard_fails_without_image() (+2 more)

### Community 175 - "optimization_reports/sqlite3.md"
Cohesion: 0.11
Nodes (15): Deployment history, Evidence boundary, SQLite3 historical optimization report, Direct matches, Files and interpretation, Functions with no optimized-covered physical IDs, Largest differences without a direct body edit, SQLite: baseline-only IDs versus deployed source optimizations (+7 more)

### Community 176 - "tests: test_real_fuzzer_profile.py"
Cohesion: 0.31
Nodes (8): _load_profile_module(), test_build_profile_commands_use_real_fuzzer_seed_duration_and_cpu(), test_probe_seed_uses_single_file_corpus_directory(), test_profile_command_mounts_corpus_readwrite_when_evolving(), test_sanitize_corpus_copy_filters_crashing_and_timed_out_inputs(), fake_probe(), test_seed_evolving_corpus_seeds_once_then_reuses(), test_snapshot_corpus_freezes_flat_copy()

### Community 177 - "Agents Optimize Code, But Never Fuzz Targets"
Cohesion: 0.07
Nodes (26): 1. Bottom line on novelty — what is and is not claimable, 2. Nearest prior art, closest first, 3. The recent landscape, 2025–2026, by area, 4. Older foundational work, by area, 5. Methodology and evaluation citations with exact prescribed numbers, 6. Open gaps this project can claim, 7. Verification-status appendix, Agentic performance optimization moved to repositories and away from C++ (+18 more)

### Community 178 - "tools/drivers: run_fable_selinux.sh"
Cohesion: 0.22
Nodes (10): BENCHMARK_CLAUDE_MODEL, BENCHMARK_OPTIMIZER, FUZZ_SOURCE_FOLDS_MAX_CORPUS_FILES, OPTIMIZER_BACKEND, PHASE2_MAX_PARALLEL, PHASE2_OPTIMIZER_SKILL, PHASE2_OPTIMIZER_TIMEOUT_SECS, restore() (+2 more)

### Community 179 - "tools/drivers: run_gpt56sol_driver.sh"
Cohesion: 0.18
Nodes (9): BENCHMARK_CODEX_MODEL, BENCHMARK_OPTIMIZER, OPTIMIZER_BACKEND, PHASE2_MUTATION_ENABLED, PHASE2_MUTATION_REQUIRED, PHASE2_MUTATION_SKIP_SIZING, PHASE2_OPTIMIZER_SKILL, PHASE2_OPTIMIZER_TIMEOUT_SECS (+1 more)

### Community 180 - "run_sandboxed_optimizer"
Cohesion: 0.08
Nodes (15): api_key(), credential_fingerprint(), credential_mode(), oauth_token(), redact_text(), redact_tree(), resolve_session_credential(), session_token() (+7 more)

### Community 181 - "Representative transformations and limits"
Cohesion: 0.08
Nodes (26): E10: Skip persistent-class cleanup when no request data was materialized, E11: Cache process signal installation state, E12: Cache a persistent-prefix class cleanup list, E13: Store small zend_stack contents inline, E14: Inline stack accessors and specialize small copies, E15: Change code-generation hints on hot allocator/error paths, E16: Geometric stack growth replaces fixed increments, E17: Batch live-range array reallocations (+18 more)

### Community 182 - "docs: apply-fuzz-source-folds opti"
Cohesion: 0.20
Nodes (6): FuzzBench online-loop integration, apply-fuzz-source-folds optimizer, selinux secilc-fuzzer positive control, fuzz-opt pipeline, Per-trial online optimizer + hot-swap, Sandbox broker + egress jail

### Community 183 - "mutation_dump_afl.c"
Cohesion: 0.38
Nodes (8): afl_custom_deinit(), afl_custom_init(), afl_custom_post_process(), env_ul(), mdump_flush(), mdump_next(), now_ms(), slot_set()

### Community 184 - "Coverage and measurement-method audit"
Cohesion: 0.20
Nodes (10): fuzzer_stats(), Authorized edge-identity follow-up, Coverage and measurement-method audit, Difference columns, Historical protocol exception, Meaning of the metric, Parallel replay and exact runtime transfer, Safe future replay plan (+2 more)

### Community 185 - "Explanations and code examples"
Cohesion: 0.08
Nodes (24): E10. Comparator and sort specialization, E12. Direct insertion splice and buffer capacity/layout fast paths, E13. Skip runs that cannot match the lookup, E14. Reuse lookup digests and skip disjoint whole-buffer lookups, E15. Batch feature resolution and direct tag lookup, E16. Reserve once and fill/copy vectors directly, E17. Variable-composite glyph field hoisting and bit-count sizing, E18. Remove disabled tracing overhead and reference materialization (+16 more)

### Community 186 - "Pod phase3-selinux-optimized"
Cohesion: 0.40
Nodes (5): Pod phase3-selinux-optimized, apiVersion, kind, metadata, spec

### Community 187 - "Representative transformations and limits"
Cohesion: 0.08
Nodes (24): E10 — batches of independent AES blocks and DRBG chains, E11 — schedule and HMAC caches are keyed on mutable cryptographic inputs, E12 — Joiner IDs use complete EUI-64 keys, or delayed computation, E13 — child-state summaries need complete invalidation, E14 — timer changes include a real alarm-call contract change, E15 — local traversal reduction and printable ASCII assumptions, E16 — MPL keeps packet-derived duplicate and eviction decisions, E17 — random-call replay requires stream and poststate discipline (+16 more)

### Community 188 - "prework/upstream: project.yaml"
Cohesion: 0.20
Nodes (9): auto_ccs, base_os_version, fuzzing_engines, help_url, homepage, language, main_repo, primary_contact (+1 more)

### Community 189 - "tests: test_check_fuzzbench_pocs.py"
Cohesion: 0.36
Nodes (6): _fake_check(), test_deployed_bins_skip_rejected_and_unfinished(), test_per_trial_flags_a_trial_that_never_reproduces(), test_per_trial_stops_at_latest_when_it_reproduces(), test_per_trial_walks_back_to_the_fixing_round(), _trial()

### Community 190 - "analysis_scripts/analyze_pc_table_fold_overlap.py"
Cohesion: 0.20
Nodes (16): analyze(), Binder, checked(), classify_owner(), index_functions(), inferred_harness_files(), linkage(), load() (+8 more)

### Community 191 - "build_capture_command"
Cohesion: 0.11
Nodes (12): shim_compiler(), build_capture_command(), capture_mutations(), test_capture_command_for_upstream_uses_the_launch_branch(), test_capture_loads_the_shim_at_runtime_not_by_relinking(), test_capture_seeds_are_mounted_read_only(), test_capture_sets_the_dump_controls(), test_captured_files_are_counted() (+4 more)

### Community 192 - "tools/drivers: run_aggr8h_driver.sh"
Cohesion: 0.20
Nodes (9): BASH_DEFAULT_TIMEOUT_MS, BASH_MAX_TIMEOUT_MS, BENCHMARK_CLAUDE_MODEL, BENCHMARK_OPTIMIZER, OPTIMIZER_BACKEND, PHASE2_MUTATION_ENABLED, PHASE2_MUTATION_REQUIRED, PHASE2_OPTIMIZER_SKILL (+1 more)

### Community 193 - "tools/drivers: run_codex_nk2.sh"
Cohesion: 0.24
Nodes (9): BENCHMARK_OPTIMIZER, FUZZ_SOURCE_FOLDS_MAX_CORPUS_FILES, OPTIMIZER_BACKEND, PHASE2_MAX_PARALLEL, PHASE2_OPTIMIZER_SKILL, PHASE2_OPTIMIZER_TIMEOUT_SECS, restore(), say() (+1 more)

### Community 194 - "tools/drivers: run_codex_selinux.sh"
Cohesion: 0.24
Nodes (9): BENCHMARK_OPTIMIZER, FUZZ_SOURCE_FOLDS_MAX_CORPUS_FILES, OPTIMIZER_BACKEND, PHASE2_MAX_PARALLEL, PHASE2_OPTIMIZER_SKILL, PHASE2_OPTIMIZER_TIMEOUT_SECS, restore(), say() (+1 more)

### Community 195 - "Representative transformations and assumptions"
Cohesion: 0.09
Nodes (22): Deployed rounds, E10 — Object configuration success cache, E11 — Direct OID binary search, E12 — Prebuilt static OID hash index, E13 — ASN.1 header/template specialization, E14 — Montgomery arithmetic in modular square root, E15 — GF2m squaring by bit spreading, E16 — GF2m reduction offsets, scratch storage and specialized reducers (+14 more)

### Community 196 - "session.py"
Cohesion: 0.13
Nodes (14): assert_sandbox_available(), _cleanup_at_exit(), _container_state(), _force_remove_ids(), _image_exists(), install_launcher_cleanup(), _labelled_containers(), launcher_state() (+6 more)

### Community 197 - "docs: ARVO target revalidation"
Cohesion: 0.22
Nodes (6): ARVO target revalidation, PcapPlusPlus dropped_wrong_bug, target_libs.py profiler library check, ARVO dataset, CyberGym ARVO-derived benchmark, Magma ground-truth fuzzing benchmark

### Community 198 - "docs/research_notes: Crash-reflection property cr"
Cohesion: 0.22
Nodes (8): CompCert verified compilation, Dead store elimination removes scrubbing, Differential fuzzing equivalence oracle, Don't Look UB (sanitizer-eliding optimizations), EqBench / EquiBench equivalence benchmarks, SWE-Perf functional pruning hazard, C-Reduce property-preserving program reduction, STACK optimization-unstable code

### Community 199 - "volumes"
Cohesion: 0.20
Nodes (10): Pod phase3-librawspeed-optimized, medium, sizeLimit, apiVersion, kind, metadata, spec, volumes (+2 more)

### Community 200 - "test_the_sessions_labels_reach_its_broker_containers"
Cohesion: 0.21
Nodes (10): _rounds_record(), _chown(), _no_tree_ops(), _orphan_ctx(), test_a_round_whose_agent_was_not_removed_leaves_the_tree_alone(), test_a_tree_that_cannot_be_chowned_is_not_reset_and_the_round_waits(), test_once_they_are_gone_the_tree_is_chowned_then_reset_before_the_round(), test_the_next_round_waits_while_the_containers_are_still_there() (+2 more)

### Community 201 - "Repository separation plan"
Cohesion: 0.09
Nodes (21): Analysis bundle, Artifact contracts, Completion checklist, Existing code destinations, Experiment bundle, Internal package structure, Migration sequence, Phase 0 Inventory and preserve the current state (+13 more)

### Community 202 - "prework/upstream: build.sh"
Cohesion: 0.25
Nodes (8): BOTAN_INCLUDE_PATH, build_blst(), CFLAGS, CXXFLAGS, LIBBOTAN_A_PATH, LIBFUZZER_LINK, LINK_FLAGS, build.sh script

### Community 203 - "prework/upstream: project.yaml"
Cohesion: 0.22
Nodes (8): architectures, auto_ccs, fuzzing_engines, homepage, language, main_repo, primary_contact, sanitizers

### Community 204 - "prework/upstream: project.yaml"
Cohesion: 0.22
Nodes (8): architectures, auto_ccs, fuzzing_engines, homepage, language, main_repo, primary_contact, sanitizers

### Community 205 - "prework/upstream: project.yaml"
Cohesion: 0.22
Nodes (8): auto_ccs, file_github_issue, fuzzing_engines, homepage, language, main_repo, primary_contact, sanitizers

### Community 206 - "prework/upstream: project.yaml"
Cohesion: 0.22
Nodes (8): auto_ccs, base_os_version, fuzzing_engines, homepage, language, main_repo, primary_contact, sanitizers

### Community 207 - "prework/upstream: project.yaml"
Cohesion: 0.22
Nodes (8): auto_ccs, base_os_version, fuzzing_engines, homepage, language, main_repo, primary_contact, sanitizers

### Community 208 - "tools: tally()"
Cohesion: 0.22
Nodes (9): c6_default_get(), freq_range_get(), hw_cpuinfo_range(), hw_rapl(), idle_get(), iommu_type_get(), per_cpu(), tally() (+1 more)

### Community 209 - "Worked transformation families"
Cohesion: 0.10
Nodes (21): E1, E10, E11, E12, E13, E14, E15, E16 (+13 more)

### Community 210 - "analysis_scripts/coverage_growth.py"
Cohesion: 0.16
Nodes (10): discovery_ms(), growth_from_maps(), main(), one_trial(), parse_replay_log(), replay_key(), replay_order(), _replay_trial() (+2 more)

### Community 211 - "20261109-before-c1-harfbuzz/analysis/paper_benchmark_results.py"
Cohesion: 0.18
Nodes (15): collect(), comparison(), curve_evidence(), digest(), fetch(), format_pvalue(), holm(), latex() (+7 more)

### Community 213 - "docs: profile-once-fuzz-folds Skil"
Cohesion: 0.29
Nodes (7): profile-once-fuzz-folds Skill Explained, Fold (source rewrite for throughput), codex-2 Corrected Crash Report, Baseline Corpus Replay Speedups, Phase3 Kubernetes Images, Differential Coverage / Corpus Replay Tooling, AFL++ Instrumentation Fold Denylist

### Community 214 - "docs/superpowers: Phase 3 Kubernetes Runner De"
Cohesion: 0.32
Nodes (8): Phase 3 Kubernetes Runner Plan, Phase 3 Kubernetes Runner Design, Biggest-baseline-corpus replay metric, Kubernetes Indexed Jobs trials, Paired seeds (k8s), PHASE3_BACKEND k8s/local toggle, phase3_k8s runner module, entrypoint crash_times + split corpus archive

### Community 215 - "Representative transformations and limits"
Cohesion: 0.10
Nodes (20): E10 — Existing SSE2 backend enabled by default, E11 — Little-endian RGB8 word/SSE2 path, E12 — Fuse pass expansion and sparse output copies, E13 — Pass-local skip cache, E14 — Inline combine/filter dispatch and small memory sizes, E15 — Zero-fill elimination with read/error-path assumptions, E16 — Discarded inflate output batching, E17 — CRC reset and conditional diagnostic formatting (+12 more)

### Community 216 - "Pod phase3-selinux-optimized-smoke"
Cohesion: 0.40
Nodes (5): Pod phase3-selinux-optimized-smoke, apiVersion, kind, metadata, spec

### Community 217 - "run_prework.py"
Cohesion: 0.15
Nodes (10): image_tag(), load_meta(), copy_src_from_image(), extract_arvo(), extract_source_only(), ExtractResult, _run(), main() (+2 more)

### Community 219 - "Representative transformations and limits"
Cohesion: 0.10
Nodes (20): E10 — Output string ownership and buffer sizing, E11 — QName colon search, E12 — Diagnostic formatting on the stack first, E13 — Bulk padding generation, E14 — Tokenizer delimiter preprocessing and word scans, E15 — Instrumentation annotations, E16 — Reusing a key() QName decomposition, E17 — XPointer scratch context reuse (+12 more)

### Community 220 - "Transformation examples and assumptions"
Cohesion: 0.11
Nodes (19): E10: Synthetic EOI refill and warning batching, E11: Virtual-array zeroing and allocation hooks, E12: Skipping starved entropy work, E13: Process-wide allocator policy and exclusions, E14: Marker scanning with memchr, E15: Grouped last-nonzero coefficient search, E16: Batching complete rowgroups, E1: Expansion-factor specialization (+11 more)

### Community 221 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.25
Nodes (7): commit, commit_date, fuzz_target, oss_fuzz_corpus_target, project, type, unsupported_fuzzers

### Community 222 - "prework/upstream: project.yaml"
Cohesion: 0.25
Nodes (7): auto_ccs, fuzzing_engines, homepage, language, main_repo, primary_contact, sanitizers

### Community 223 - "prework/upstream: project.yaml"
Cohesion: 0.25
Nodes (7): auto_ccs, base_os_version, fuzzing_engines, homepage, language, main_repo, primary_contact

### Community 224 - "prework/upstream: project.yaml"
Cohesion: 0.25
Nodes (7): auto_ccs, base_os_version, fuzzing_engines, homepage, language, main_repo, sanitizers

### Community 225 - "prework/upstream: project.yaml"
Cohesion: 0.25
Nodes (7): auto_ccs, fuzzing_engines, homepage, language, main_repo, primary_contact, sanitizers

### Community 226 - "prework/upstream: project.yaml"
Cohesion: 0.25
Nodes (7): auto_ccs, fuzzing_engines, homepage, language, main_repo, primary_contact, sanitizers

### Community 227 - "Transformation examples and limits"
Cohesion: 0.11
Nodes (19): E1, E10, E11, E12, E13, E14, E15, E16 (+11 more)

### Community 228 - "tools/drivers: run_aggr8h_covtime.sh"
Cohesion: 0.25
Nodes (7): COVTIME_DURATION, COVTIME_OPT_EXP, COVTIME_OUT, COVTIME_PROJECTS, COVTIME_PULL_DIR, COVTIME_SRC_EXP, run_aggr8h_covtime.sh script

### Community 229 - "Repository Separation — Migration Manifest (Phase 0)"
Cohesion: 0.12
Nodes (16): `analysis/`, `phase4`, `k8s/`, `docs/`, `tests/`, Destination legend, `lib/`, Metadata, `prework/` — preparation, Repository Separation — Migration Manifest (Phase 0), Root-level entry points & orchestration, `sandbox/`, `skills/` (+8 more)

### Community 230 - "test_online_final_validation_uses_current_scope_and_gate_only"
Cohesion: 0.10
Nodes (11): PrebuildFailedError, _prebuild_failing_round(), no_prebuild(), _prebuild_round_ctx(), test_a_deterministic_prebuild_failure_stops_the_optimizer_after_three(), test_fixed_snapshot_keeps_split_seed_across_rounds(), test_online_final_validation_uses_current_scope_and_gate_only(), test_online_round_without_snapshot_skips_before_agent() (+3 more)

### Community 231 - ".superpowers: FuzzBench ccache Verified Ta"
Cohesion: 0.33
Nodes (7): Task 4 Report: Upstream ccache Equivalence Tool, upstream_ccache_equivalence.py tool, FuzzBench Campaigns Split Across Two Servers, FuzzBench ccache Verified Targets List, aflplusplus Fuzzer Config (FuzzBench), Vendored FuzzBench Code (verbatim), Upstream-build ccache Verified Projects List

### Community 232 - "docs: Replay speedup decoupled fro"
Cohesion: 0.29
Nodes (3): Empty-input end-of-run boundary artifact, wolfssl unoptimized (genuine negative result), Mutation-capture custom-mutator shim

### Community 233 - "docs: Crash dedup by sanitizer sig"
Cohesion: 0.29
Nodes (6): Kubernetes phase-3 Indexed-Job runner, Crash dedup by sanitizer signature, Persistent NFS zip artifact archives, Phase3 Kubernetes fuzzing report, Crash bug identity (error kind + top frames), ASan ABRT assert-fail sanitizer fixture

### Community 234 - "k8s/phase3: resources"
Cohesion: 0.29
Nodes (7): resources, cpu, memory, cpu, memory, limits, requests

### Community 235 - "k8s/phase3: resources"
Cohesion: 0.29
Nodes (7): resources, cpu, memory, cpu, memory, limits, requests

### Community 236 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.29
Nodes (6): commit, commit_date, fuzz_target, project, type, unsupported_fuzzers

### Community 237 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.29
Nodes (6): commit, commit_date, fuzz_target, project, type, unsupported_fuzzers

### Community 238 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.29
Nodes (6): commit, commit_date, fuzz_target, project, type, unsupported_fuzzers

### Community 239 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.29
Nodes (6): commit, commit_date, fuzz_target, oss_fuzz_corpus_target, project, unsupported_fuzzers

### Community 240 - "sys"
Cohesion: 0.04
Nodes (16): _load_ct(), audited_build_benchmark(), capture_build_sources(), sha(), audited_build_benchmark(), capture_build_sources(), sha(), generate_manifest() (+8 more)

### Community 241 - "prework/upstream: project.yaml"
Cohesion: 0.29
Nodes (6): auto_ccs, fuzzing_engines, homepage, language, main_repo, primary_contact

### Community 242 - "prework/upstream: project.yaml"
Cohesion: 0.29
Nodes (6): auto_ccs, fuzzing_engines, homepage, language, main_repo, primary_contact

### Community 243 - "prework/upstream: project.yaml"
Cohesion: 0.29
Nodes (6): auto_ccs, fuzzing_engines, homepage, language, main_repo, primary_contact

### Community 244 - "prework/upstream: build.sh"
Cohesion: 0.29
Nodes (6): BOTAN_INCLUDE_PATH, CXXFLAGS, LIBBOTAN_A_PATH, LIBFUZZER_LINK, RELIC_PATH, build.sh script

### Community 245 - "prework/upstream: project.yaml"
Cohesion: 0.29
Nodes (6): auto_ccs, base_os_version, homepage, language, main_repo, primary_contact

### Community 246 - "prework/upstream: project.yaml"
Cohesion: 0.29
Nodes (6): auto_ccs, base_os_version, homepage, language, main_repo, primary_contact

### Community 247 - "tools/drivers: run_nk1_rerun_retry.sh"
Cohesion: 0.29
Nodes (6): BENCHMARK_OPTIMIZER, FUZZ_SOURCE_FOLDS_MAX_CORPUS_FILES, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, run_nk1_rerun_retry.sh script

### Community 248 - "tools/drivers: run_radare2_sizing_driver.sh"
Cohesion: 0.29
Nodes (6): BENCHMARK_OPTIMIZER, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, RATE_LIMIT_MAX_WAITS, run_radare2_sizing_driver.sh script

### Community 249 - "tools/drivers: run_radare2_sizing_v2_driver"
Cohesion: 0.29
Nodes (6): BENCHMARK_OPTIMIZER, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, RATE_LIMIT_MAX_WAITS, run_radare2_sizing_v2_driver.sh script

### Community 250 - "tools/drivers: run_round2_driver.sh"
Cohesion: 0.29
Nodes (6): BENCHMARK_OPTIMIZER, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, RATE_LIMIT_MAX_WAITS, run_round2_driver.sh script

### Community 251 - "tools/drivers: run_round2_rerun_driver.sh"
Cohesion: 0.29
Nodes (6): BENCHMARK_OPTIMIZER, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, RATE_LIMIT_MAX_WAITS, run_round2_rerun_driver.sh script

### Community 252 - "test_pc_inline_fold_overlap.py"
Cohesion: 0.22
Nodes (17): bound(), fn(), frame(), run(), test_ambiguous_physical_context_blocks_inline_matches(), test_any_final_exposures_distinct(), test_direct_seed_not_double_counted(), test_exact_header_inline_positive() (+9 more)

### Community 253 - "csv"
Cohesion: 0.18
Nodes (9): main(), sha(), main(), sha(), count(), generate(), latex_id(), main() (+1 more)

### Community 254 - "docs: AddressSanitizer heap-buffer"
Cohesion: 0.40
Nodes (6): 7 New Working ARVO Projects Report, ARVO Prebuilt Reproduce Images (n132/arvo), local-pinned Crashes Found Per Trial, ASan Heap-Buffer-Overflow Fixture (symbolized), AddressSanitizer heap-buffer-overflow bug class, ASan Heap-Buffer-Overflow Fixture (unsymbolized)

### Community 255 - "docs: Fuzzer trajectory variance d"
Cohesion: 0.33
Nodes (4): CPU-pinned local fuzzing comparison, Böhme Szekeres Metzman (ICSE 2022), Klees et al. Evaluating Fuzz Testing (CCS 2018), Schloegel SoK Prudent Evaluation Practices (S&P 2024)

### Community 256 - "docs/research_notes: Behavior-preservation / cras"
Cohesion: 0.33
Nodes (5): ClosureX correct persistent fuzzing, Pogofuzz PGO for fuzzing, SanRazor redundant sanitizer-check removal, cross_check_bugs introduced/removed check, wolfssl fp_div introduced bug

### Community 257 - "docs: Deterministic replay keep-ga"
Cohesion: 0.33
Nodes (4): Category-1/2 bit-preserving folds, Deterministic replay keep-gate, round2-8 optimization failure analysis, yara strcmp inline fold (the one success)

### Community 258 - "k8s/phase3: build-images.sh script"
Cohesion: 0.47
Nodes (4): copy_if_present(), build-images.sh script, usage(), smoke-kind.sh script

### Community 259 - "test_corrected_broker_violation_passes_authoritative_rebuild"
Cohesion: 0.14
Nodes (11): active_rejection(), _optimize(), test_active_scope_status_ignores_history_and_successful_report(), test_authoritative_build_retains_source_edits_but_not_generated_files(), build(), test_corrected_broker_violation_passes_authoritative_rebuild(), agent(), test_post_agent_rejection_precedes_build_and_restores_every_path() (+3 more)

### Community 260 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 261 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 262 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 263 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 264 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 265 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 266 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 267 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 268 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 269 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 270 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 271 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 272 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 273 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 274 - "prework/fuzzbench: benchmark.yaml"
Cohesion: 0.33
Nodes (5): commit, commit_date, fuzz_target, project, unsupported_fuzzers

### Community 275 - "prework/upstream: build.sh"
Cohesion: 0.40
Nodes (5): CFLAGS, CXXFLAGS, prefix_seed(), build.sh script, XMLSEC_DEPS_PATH

### Community 276 - "tests: test_pc_table_build_referenc"
Cohesion: 0.60
Nodes (5): frozen(), test_failed_attempt_requires_isolated_retry(), test_refuses_changed_frozen_binary(), test_refuses_reuse_with_different_image(), test_reuses_frozen_reference_without_running_docker()

### Community 277 - "run_optimizer_loop"
Cohesion: 0.13
Nodes (11): run_optimizer_loop(), test_a_two_tuple_round_still_counts_as_measured(), test_an_accepted_round_resets_the_counter(), test_infrastructure_failures_do_not_count_toward_convergence(), run_round(), test_measured_rejects_still_converge(), test_optimizer_loop_accept_resets_convergence(), test_optimizer_loop_all_terminal_short_circuits() (+3 more)

### Community 278 - "cpu_ledger.py"
Cohesion: 0.24
Nodes (8): _current_iter(), _current_project(), current_tags(), _current_trial(), ledger_path(), record(), _emit(), test_record_is_a_noop_without_a_ledger_path()

### Community 279 - "tools/drivers: run_gpac_rerun.sh"
Cohesion: 0.33
Nodes (5): OPTIMIZER_BACKEND, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, run_gpac_rerun.sh script

### Community 280 - "tools/drivers: run_kube1_driver.sh"
Cohesion: 0.33
Nodes (5): OPTIMIZER_BACKEND, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, run_kube1_driver.sh script

### Community 281 - "tools/drivers: run_kube2_driver.sh"
Cohesion: 0.33
Nodes (5): OPTIMIZER_BACKEND, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, run_kube2_driver.sh script

### Community 282 - "tools/drivers: run_kube3_driver.sh"
Cohesion: 0.33
Nodes (5): OPTIMIZER_BACKEND, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, run_kube3_driver.sh script

### Community 283 - "tools/drivers: run_nk1_rerun_v2.sh"
Cohesion: 0.33
Nodes (5): BENCHMARK_OPTIMIZER, PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, run_nk1_rerun_v2.sh script

### Community 284 - "definition_hash"
Cohesion: 0.23
Nodes (11): report(), save(), save(), definition_hash(), _target(), test_build_rebuilds_missing_and_stale_but_not_unverified_by_default(), test_check_images_uses_the_lowercase_tag(), test_image_state_classifies_all_four_cases() (+3 more)

### Community 285 - "test_ledger_round_tags.py"
Cohesion: 0.17
Nodes (11): E11. AAT header hoisting and local memoization, set_thread_round(), _round_ctx(), _rows(), test_a_crash_after_a_swap_records_that_rounds_binary(), test_broker_rows_carry_the_sessions_trial_round_and_core(), test_current_tags_reports_this_threads_round(), test_explicit_trial_id_beats_the_thread_tag() (+3 more)

### Community 288 - "k8s/phase3: Pod phase3-selinux-baseline"
Cohesion: 0.40
Nodes (5): Pod phase3-selinux-baseline, apiVersion, kind, metadata, spec

### Community 289 - "pods.yaml"
Cohesion: 0.20
Nodes (10): Pod phase3-gpac-baseline, Pod phase3-gpac-optimized, apiVersion, kind, spec, apiVersion, kind, metadata (+2 more)

### Community 290 - "k8s/phase3: Pod phase3-librawspeed-basel"
Cohesion: 0.40
Nodes (5): Pod phase3-librawspeed-baseline, apiVersion, kind, metadata, spec

### Community 291 - "labels"
Cohesion: 0.20
Nodes (11): Pod phase3-unrar-baseline, app, phase3-project, phase3-variant, labels, name, metadata, apiVersion (+3 more)

### Community 292 - "k8s/phase3: Pod phase3-unrar-optimized"
Cohesion: 0.40
Nodes (5): Pod phase3-unrar-optimized, apiVersion, kind, metadata, spec

### Community 293 - "k8s/phase3: Pod phase3-librawspeed-basel"
Cohesion: 0.40
Nodes (5): Pod phase3-librawspeed-baseline-smoke, apiVersion, kind, metadata, spec

### Community 294 - "afl_fsrv_run_target"
Cohesion: 0.23
Nodes (8): afl_fsrv_get_mapsize(), afl_fsrv_run_target(), afl_fsrv_start(), afl_fsrv_write_to_testcase(), afl_load_libnyx_plugin(), read_s32_timed(), report_error_and_exit(), showmap_run_target_nyx_mode()

### Community 295 - "k8s/phase3: Pod phase3-unrar-baseline-sm"
Cohesion: 0.22
Nodes (9): Pod phase3-unrar-baseline-smoke, app, phase3-project, phase3-variant, labels, apiVersion, kind, metadata (+1 more)

### Community 296 - "_preflight_profile"
Cohesion: 0.26
Nodes (11): _preflight_profile(), _fake_hotspots(), _preflight_kw(), test_preflight_profile_disables_and_needs_seeds(), test_preflight_profile_only_warns_on_a_lone_tiny_seed(), fake_profile(), test_preflight_profile_profiles_like_a_round(), fake_profile() (+3 more)

### Community 297 - "posixpath"
Cohesion: 0.38
Nodes (8): checked(), definition(), load(), main(), native_file_checksums(), norm(), rel(), symbol()

### Community 299 - "tests: test_paper_edge_set_copyback"
Cohesion: 0.70
Nodes (4): fixture_group(), test_commit_verifies_all201_files_and_preserves_canonical_symlink(), test_nonidentical_existing_destination_is_never_overwritten(), test_same_size_artifact_corruption_fails_before_publish()

### Community 300 - "test_overlap_analysis_independent.py"
Cohesion: 0.26
Nodes (10): evidence(), run(), test_duplicate_id_bucket_metadata_never_makes_two_distinct_edges(), test_ever_deployed_is_not_replaced_by_final_only(), test_exact_owner_with_macro_location_mismatch_cannot_be_called_unchanged(), test_guard_verification_is_not_source_owner_verification(), test_harness_is_excluded_and_inline_callee_does_not_change_physical_owner(), test_partial_inventory_retains_positive_and_unknown_nonmatch() (+2 more)

### Community 301 - "tools/drivers: run_aggr8h_phase3.sh"
Cohesion: 0.40
Nodes (4): PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, run_aggr8h_phase3.sh script

### Community 302 - "tools/drivers: run_nk1_rerun_phase34.sh"
Cohesion: 0.40
Nodes (4): PHASE3_BACKEND, PHASE3_K8S_PARALLELISM, PHASE3_K8S_TRIALS, run_nk1_rerun_phase34.sh script

### Community 303 - "set_ledger_path"
Cohesion: 0.13
Nodes (16): set_ledger_path(), set_round(), timed(), _rows(), test_concurrent_writers_do_not_corrupt_lines(), spam(), test_core_seconds_is_wall_times_cores(), test_explicit_arguments_beat_the_environment() (+8 more)

### Community 304 - "prework/fuzzbench: build.sh"
Cohesion: 0.50
Nodes (3): CFLAGS, CXXFLAGS, build.sh script

### Community 305 - "prework/fuzzbench: build.sh"
Cohesion: 0.50
Nodes (3): CFLAGS, CXXFLAGS, build.sh script

### Community 306 - "prework/fuzzbench: build.sh"
Cohesion: 0.50
Nodes (3): CFLAGS, CXXFLAGS, build.sh script

### Community 307 - "prework/fuzzbench: build.sh"
Cohesion: 0.50
Nodes (3): ASAN_OPTIONS, CFLAGS, build.sh script

### Community 308 - "prework/upstream: build.sh"
Cohesion: 0.50
Nodes (3): GEN_FUZZ, LD_LIBRARY_PATH, build.sh script

### Community 309 - "run_online_pertrial.sh"
Cohesion: 0.50
Nodes (3): BENCHMARK_CLAUDE_MODEL, BUILD_OPT_LEVEL, run_online_pertrial.sh script

### Community 311 - "tools: onboard_upstream_batch.sh"
Cohesion: 0.67
Nodes (3): run_one(), onboard_upstream_batch.sh script, SLOT_PID

### Community 313 - "analysis_scripts/analyze_pc_inline_fold_overlap.py"
Cohesion: 0.31
Nodes (7): analyze(), combine(), frame_index(), inspect_inline_frames(), match_frame(), signature(), source_key()

### Community 323 - "test_removed_overlap_independent.py"
Cohesion: 0.33
Nodes (10): evidence(), mutate(), run(), test_cross_trial_removed_and_inline_categories_can_overlap(), test_known_removed_positive_with_other_trials_missing(), test_nine_known_negatives_not_complete_negative(), test_stale_plan_fails(), test_unique_demangled_with_wrong_profile_key_stays_unknown() (+2 more)

### Community 325 - "tests/fixtures: UBSan Signed-Overflow Fixtur"
Cohesion: 1.00
Nodes (3): UBSan Signed-Overflow Fixture (minimal), UBSan Signed-Overflow Fixture (with stack trace), UndefinedBehaviorSanitizer signed-integer-overflow bug class

### Community 326 - "optimization_reports/verify.py"
Cohesion: 0.36
Nodes (9): artifact(), digest(), main(), read_json(), require(), round_key(), unique(), verify_content() (+1 more)

### Community 327 - "WOFF2 historical optimization report"
Cohesion: 0.15
Nodes (13): E10 — Heap scratch reused within glyph reconstruction, E1 — Decompression output storage, E2 — Loca and hmtx storage, with bounded reservation, E3 — Bounding box during decode, E4 — Small-glyph stack staging, E5 — Two distinct triplet lookup implementations, E6 — Destination staging for larger glyphs, E7 — Fused decoder produces byte runs instead of Point objects (+5 more)

### Community 377 - "sqlite3: what the optimizer changed and what it did to fuzzing"
Cohesion: 0.15
Nodes (12): 1. The target and the setup, 2. What the optimizer changed, 3. Effects on the live fuzzing run, 4. Coverage of the saved inputs, replayed on the original code, 5. Code the optimized corpora ran more, and code the baseline corpora ran more, 6. Code reached by only one arm, 7. Other things worth knowing, 8. Answer to the original question for this project (+4 more)

### Community 386 - "sqlite3: what the optimizer changed and what it did to fuzzing"
Cohesion: 0.15
Nodes (12): 1. The target and the setup, 2. What the optimizer changed, 3. Effects on the live fuzzing run, 4. Coverage of the saved inputs, replayed on the original code, 5. Code the optimized corpora ran more, and code the baseline corpora ran more, 6. Code reached by only one arm, 7. Other things worth knowing, 8. Answer to the original question for this project (+4 more)

### Community 387 - "_invoke_claude_capture"
Cohesion: 0.08
Nodes (14): _agent_child_env(), _invoke_claude_capture(), _invoke_codex(), _invoke_codex_capture(), _is_rate_limited(), _run_agent_cli(), test_claude_invocation_lifts_bash_tool_timeout(), test_invoke_codex_capture_timeout_is_not_success() (+6 more)

### Community 388 - "zlib historical source optimization report"
Cohesion: 0.17
Nodes (12): E10 — Coverage instrumentation exclusions and scope limits, E1 — Adler-32 SIMD accumulation, checksum domain, and dispatch, E2 — Match copies whose last store ends at the logical match end, E3 — Slack copies and observable bytes outside logical output, E4 — Geometric expansion of short repeating matches, E5 — Distance 8..15 specializations, E6 — Wide refill while retaining the original decoder, E7 — Four-entry literal speculation (+4 more)

### Community 389 - "yaml"
Cohesion: 0.14
Nodes (9): Representative commands (current → proposed), Section G — Reference behavior to preserve, Test baseline (known failures — to confirm), metadata_env_to_json(), write_trial_dir(), test_phase3_k8s_image_matrix_uses_codex4_artifacts(), test_phase3_k8s_manifests_reference_every_image(), test_metadata_env_to_json_maps_fields_and_parses_stats() (+1 more)

### Community 390 - "bug_discovery_curve.py"
Cohesion: 0.21
Nodes (7): _identity(), main(), replay_one(), trial_bugs(), replay(), replay_sanitizer_env(), test_replay_env_uses_fuzzbench_ubsan_options_plus_symbolize()

### Community 391 - "harfbuzz_hb-shape-fuzzer_17863b"
Cohesion: 0.18
Nodes (10): _comment, harfbuzz_hb-shape-fuzzer_17863b, bug, bug_class, fuzz_target, live_detectable_by_aflpp, negatives, notes (+2 more)

### Community 392 - "mruby_mruby_fuzzer_8c8bbd"
Cohesion: 0.18
Nodes (11): mruby_mruby_fuzzer_8c8bbd, bug, bug_class, fuzz_target, live_detectable_by_aflpp, negatives, notes, pocs (+3 more)

### Community 393 - "drive"
Cohesion: 0.25
Nodes (8): Bug C1 campaign: `harfbuzz_hb-shape-fuzzer_17863b`, Coverage campaign: `harfbuzz_hb-shape-fuzzer`, HarfBuzz: optimizations deployed in the paper campaigns, How to read the classifications, Important interpretation limits, Independent validation, Round-by-round changes, Round-by-round changes

### Community 394 - "bloaty_fuzz_target_52948c"
Cohesion: 0.20
Nodes (10): bloaty_fuzz_target_52948c, bug, bug_class, fuzz_target, live_detectable_by_aflpp, negatives, notes, pocs (+2 more)

### Community 395 - "mbedtls_fuzz_dtlsclient_7c6b0e"
Cohesion: 0.20
Nodes (10): mbedtls_fuzz_dtlsclient_7c6b0e, bug, bug_class, fuzz_target, live_detectable_by_aflpp, negatives, notes, pocs (+2 more)

### Community 396 - "php_php-fuzz-parser_0dbedb"
Cohesion: 0.20
Nodes (10): php_php-fuzz-parser_0dbedb, bug, bug_class, fuzz_target, live_detectable_by_aflpp, negatives, notes, pocs (+2 more)

### Community 397 - "audit_inline_supplement.py"
Cohesion: 0.38
Nodes (9): checked(), definition(), load(), main(), proof_for(), verify(), norm(), rel() (+1 more)

### Community 398 - "run_phase_setup"
Cohesion: 0.24
Nodes (8): load_manifest(), main(), save_manifest(), get_experiment_dir(), run_phase_setup(), _run_setup_batch(), _setup_entry(), test_standalone_phase2_installs_launcher_cleanup()

### Community 399 - "libxml2_xml_e85b9b"
Cohesion: 0.22
Nodes (9): libxml2_xml_e85b9b, bug, bug_class, fuzz_target, live_detectable_by_aflpp, negatives, notes, pocs (+1 more)

### Community 400 - "Baseline-only edges and deployed source folds"
Cohesion: 0.22
Nodes (8): Baseline-only edges and deployed source folds, Bloaty bug edited-owner pilot, Descriptive campaign table, Existing related evidence, Final-binary removal proxy, Hit-count buckets are excluded, Required data and matching, Statistical interpretation

### Community 401 - "curl historical optimization report"
Cohesion: 0.22
Nodes (9): curl historical optimization report, E1 — process-wide SIGPIPE state shadow (trial 3, round 4), E2 — zero-size transfer-speed fast path (trial 3/5 and trial 8/6), E3 — first-use debug environment caches (trial 3/5 and trial 8/6), E4 — reuse caller timestamps (trial 3, round 5), E5 — guard disabled diagnostic calls (trial 3, round 5), E6 — coalesce duplicate polling descriptors (trial 3, round 5), E7 — combine SIGPIPE installation and query without a shadow (trial 8, round 6) (+1 more)

### Community 402 - "_build_online_trials"
Cohesion: 0.18
Nodes (8): _build_online_trials(), parse_cpu_range(), test_online_trials_carry_their_entry(), test_build_online_trials_two_arms_and_core_pinning(), test_parse_cpu_range_dash(), test_parse_cpu_range_list(), test_parse_cpu_range_mixed(), test_per_trial_mode_gives_each_optimized_trial_its_own_binary()

### Community 403 - "T01 OA1: functions reached by only one arm (27 campaigns: OA1 21, OA1b 6)"
Cohesion: 0.22
Nodes (8): Answer, Caveats, Files, OA1b update (14:37 MST): the last 6 campaigns, tests over 26, Per campaign, T01 OA1: functions reached by only one arm (27 campaigns: OA1 21, OA1b 6), The strong interesting functions, by campaign, What was done

### Community 404 - "T01 OA1: functions reached by only one arm (27 campaigns: OA1 21, OA1b 6)"
Cohesion: 0.22
Nodes (8): Answer, Caveats, Files, OA1b update (14:37 MST): the last 6 campaigns, tests over 26, Per campaign, T01 OA1: functions reached by only one arm (27 campaigns: OA1 21, OA1b 6), The strong interesting functions, by campaign, What was done

### Community 405 - "data/paper/validation/test_exclusive_edges_audit.py"
Cohesion: 0.11
Nodes (3): test_logs_require_completion_and_preserve_exact_input_order(), test_logs_require_completion_and_preserve_exact_input_order(), test_prior_payload_inheritance_requires_identical_source_and_proof()

### Community 406 - "test_inline_mapping_independent.py"
Cohesion: 0.43
Nodes (5): maps(), test_call_clobbered_guard_rejected(), test_invalid_direct_guard_proof_rejected(), test_partial_width_and_segment_origin_rejected(), test_valid_local_chain()

### Community 407 - "Independent source and provenance audit"
Cohesion: 0.25
Nodes (7): Checks performed, Independent source and provenance audit, Independently reproduced per-benchmark values, Provenance caveat requiring disclosure, Result, Timing and uncharged interpretation, What this audit does not establish

### Community 408 - "Independent design review: baseline-only map IDs versus deployed folds"
Cohesion: 0.29
Nodes (6): Definitions to fix before counting, Deployment and source-state validity, Existing local T01 evidence and present feasibility, Independent design review: baseline-only map IDs versus deployed folds, Primary arithmetic and eligibility, Trial-aware uncertainty and causal limits

### Community 409 - "test_replay_command.py"
Cohesion: 0.24
Nodes (6): _ctx(), test_a_real_coverage_report_is_timed(), test_a_replay_with_no_coverage_report_is_not_timed(), test_replay_is_pinned_to_one_cpu(), test_replay_mounts_binary_and_corpus_read_only(), test_replay_uses_collect_coverage_mode()

### Community 410 - "build_sandbox_validation_env"
Cohesion: 0.20
Nodes (6): build_sandbox_validation_env(), test_command_env_keys_are_allowlisted_for_the_agent(), test_replay_and_mark_best_are_broker_clients_too(), test_validation_commands_are_broker_clients_not_docker(), test_validation_env_declares_wrapper_mode(), test_validation_env_leaks_no_host_paths()

### Community 411 - "20261109-before-c1-harfbuzz/paper/validation/test_exact_oci_import_audit.py"
Cohesion: 0.53
Nodes (4): fixture(), test_descriptor_size_mismatch_is_detected(), test_same_size_layer_tampering_is_detected(), test_valid_content_addressed_graph_and_all16_inspects_pass()

### Community 412 - "data/paper/validation/test_exact_oci_import_audit.py"
Cohesion: 0.53
Nodes (4): fixture(), test_descriptor_size_mismatch_is_detected(), test_same_size_layer_tampering_is_detected(), test_valid_content_addressed_graph_and_all16_inspects_pass()

### Community 413 - "PC-table reference rebuild and corpus replay"
Cohesion: 0.40
Nodes (4): Download and inspect, Folded-source context, Measurement definition, PC-table reference rebuild and corpus replay

### Community 414 - "Pod phase3-selinux-baseline-smoke"
Cohesion: 0.40
Nodes (5): Pod phase3-selinux-baseline-smoke, apiVersion, kind, metadata, spec

### Community 415 - "Pod phase3-unrar-optimized-smoke"
Cohesion: 0.40
Nodes (5): Pod phase3-unrar-optimized-smoke, apiVersion, kind, metadata, spec

### Community 416 - "scan"
Cohesion: 0.29
Nodes (4): reclassify(), scan(), _trial_online_dir(), classify_crash()

### Community 417 - "test_paper_coverage_refresh.py"
Cohesion: 0.60
Nodes (3): evidence(), test_fresh_coverage_uses_observed_sets_preserves_history_and_executions(), test_fresh_refresh_rejects_incomplete_or_unbound_measurements()

### Community 418 - "build_paper_strict_source_owners.py"
Cohesion: 0.19
Nodes (8): changed_hunks(), evidence(), parse(), process(), index(), Every deployed round, Histories, scope and remaining uncertainty, JsonCpp historical source optimizations

### Community 419 - "Baseline-only edges and deployed changes"
Cohesion: 0.50
Nodes (3): Baseline-only edges and deployed changes, Files, Per-benchmark edited-owner overlap

### Community 420 - "FuzzBench per-benchmark results (uncharged)"
Cohesion: 0.50
Nodes (3): FuzzBench per-benchmark results (uncharged), Reproduce, Source audit and limitations

### Community 421 - "libpcap: deployed optimization history"
Cohesion: 0.50
Nodes (4): Deployment evidence and limits, E1: remove the backwards closure pass, E2: skip dominator passes during statement optimization, libpcap: deployed optimization history

### Community 422 - "FuzzBench per-benchmark results (uncharged)"
Cohesion: 0.50
Nodes (3): FuzzBench per-benchmark results (uncharged), Reproduce, Source audit and limitations

### Community 425 - "_inspect_says"
Cohesion: 0.22
Nodes (5): _inspect_says(), test_a_container_stopped_for_good_counts_as_no_writer(), test_a_container_that_can_still_run_is_not_removed(), test_a_created_container_that_starts_meanwhile_is_live(), test_explicit_agent_cpus_on_a_trial_core_are_refused()

### Community 426 - "core_lock.py"
Cohesion: 0.31
Nodes (4): core_lock(), cpuset_lock(), _lock_path(), test_cpuset_lock_takes_every_core()

### Community 433 - "Coverage and measurement-method audit"
Cohesion: 0.25
Nodes (7): Authorized edge-identity follow-up, Coverage and measurement-method audit, Difference columns, Historical protocol exception, Meaning of the metric, Parallel replay and exact runtime transfer, Safe future replay plan

### Community 434 - "Independent source and provenance audit"
Cohesion: 0.29
Nodes (7): Checks performed, Independent source and provenance audit, Independently reproduced per-benchmark values, Provenance caveat requiring disclosure, Result, Timing and uncharged interpretation, What this audit does not establish

### Community 494 - "_online_target_strategy"
Cohesion: 0.29
Nodes (5): _is_n132_entry(), _online_target_strategy(), test_online_legacy_path_still_available_when_unsandboxed(), test_is_n132_vs_classic_entry(), test_broker_env_key_set_only_for_verified_optimized()

### Community 495 - "test_run_online_aborts_before_setup_on_a_bad_agent_cpuset"
Cohesion: 0.33
Nodes (4): _online_entry(), test_run_online_aborts_before_setup_on_a_bad_agent_cpuset(), test_run_online_pins_the_resolved_agent_cpuset_before_setup(), setup_must_not_run()

### Community 497 - "Three-agent validation of the uncharged paper table"
Cohesion: 0.40
Nodes (5): Corrections and qualifications included in the table, Independent roles and results, Reproduce the numerical checks, Three-agent validation of the uncharged paper table, Updated table

### Community 498 - "select_snapshot_trial"
Cohesion: 0.50
Nodes (4): select_snapshot_trial(), test_select_snapshot_trial_falls_back_when_none_running(), test_select_snapshot_trial_picks_largest_running(), _trial()

### Community 500 - "Independent statistics audit"
Cohesion: 0.50
Nodes (3): Independent statistics audit, Limits, Reproduce

### Community 504 - "Validation of the uncharged table with genuine exclusive edges"
Cohesion: 0.67
Nodes (3): Independent roles, Measurement qualifications, Validation of the uncharged table with genuine exclusive edges

## Knowledge Gaps
- **230 isolated node(s):** `FB_FOLD_DENYLIST`, `FB_FOLD_IGNORELIST`, `LC_ALL`, `BASH_DEFAULT_TIMEOUT_MS`, `BASH_MAX_TIMEOUT_MS` (+225 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 3822 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **154 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `OpenH264: deployed source transformations` connect `Transformation examples and limits` to `index.md`?**
  _High betweenness centrality (0.028) - this node is a cross-community bridge._
- **What connects `FB_FOLD_DENYLIST`, `FB_FOLD_IGNORELIST`, `LC_ALL` to the rest of the system?**
  _230 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Benchmark Entry / Orchestration` be split into smaller, more focused modules?**
  _Cohesion score 0.08961593172119488 - nodes in this community are weakly interconnected._
- **Why does `Bloaty: deployed optimization history for the paper` connect `Worked code examples` to `index.md`?**
  _High betweenness centrality (0.012) - this node is a cross-community bridge._
- **Should `Source-Scope Guard` be split into smaller, more focused modules?**
  _Cohesion score 0.07746478873239436 - nodes in this community are weakly interconnected._
- **Should `Phase3 Online Tests` be split into smaller, more focused modules?**
  _Cohesion score 0.04185486299307437 - nodes in this community are weakly interconnected._
- **Should `run_round` be split into smaller, more focused modules?**
  _Cohesion score 0.058001397624039136 - nodes in this community are weakly interconnected._