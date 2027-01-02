// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `hw_topology.rs`.

use super::{
    HostMemoryInfo, active_processor_mask_for, clamp_logical_cpus, compute_memory_load_percent,
    evaluate_x86_64_v3_flags, parse_cpu_list_count, parse_proc_meminfo,
};

#[test]
fn hw_topology_parses_cpu_list_meminfo_clamp_and_mask_edges() {
    assert_eq!(clamp_logical_cpus(0), 1);
    assert_eq!(clamp_logical_cpus(8), 8);
    assert_eq!(clamp_logical_cpus(128), 64);

    assert_eq!(active_processor_mask_for(0), 1);
    assert_eq!(active_processor_mask_for(1), 1);
    assert_eq!(active_processor_mask_for(8), 0xFF);
    assert_eq!(active_processor_mask_for(63), (1u64 << 63) - 1);
    assert_eq!(active_processor_mask_for(64), u64::MAX);
    assert_eq!(active_processor_mask_for(96), u64::MAX);

    assert_eq!(parse_cpu_list_count("0-15\n"), Some(16));
    assert_eq!(parse_cpu_list_count("0,2-3,8-11"), Some(7));
    assert_eq!(parse_cpu_list_count("0-127"), Some(64));
    assert_eq!(parse_cpu_list_count("0,0-3,2-5"), Some(6));
    assert_eq!(parse_cpu_list_count(""), None);
    assert_eq!(parse_cpu_list_count("bad"), None);
    assert_eq!(parse_cpu_list_count("5-2"), None);

    let normal = "\
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
Buffers:          512000 kB
Cached:          4096000 kB
SwapTotal:       4194304 kB
SwapFree:        3145728 kB
";
    assert_eq!(
        parse_proc_meminfo(normal),
        Some(HostMemoryInfo {
            total_ram_bytes: 16_384_000 * 1024,
            avail_ram_bytes: 8_192_000 * 1024,
            total_swap_bytes: 4_194_304 * 1024,
            free_swap_bytes: 3_145_728 * 1024,
        })
    );

    let no_available = "\
MemTotal:       16384000 kB
MemFree:         2048000 kB
Buffers:          512000 kB
Cached:          4096000 kB
";
    assert_eq!(
        parse_proc_meminfo(no_available),
        Some(HostMemoryInfo {
            total_ram_bytes: 16_384_000 * 1024,
            avail_ram_bytes: (2_048_000 + 512_000 + 4_096_000) * 1024,
            total_swap_bytes: 0,
            free_swap_bytes: 0,
        })
    );

    assert_eq!(parse_proc_meminfo(""), None);
    assert_eq!(parse_proc_meminfo("MemTotal: 0 kB\n"), None);
    assert_eq!(compute_memory_load_percent(0, 0), 0);
    assert_eq!(compute_memory_load_percent(100, 25), 75);
    assert_eq!(compute_memory_load_percent(100, 150), 0);
}

#[test]
fn hw_topology_evaluates_x86_64_v3_flags_across_intel_amd_and_legacy() {
    // Intel Haswell+ (/proc/cpuinfo nyata: tanpa `osxsave`, melaporkan `abm` bukan `lzcnt`).
    let intel = "processor\t: 0\nflags\t\t: fpu pni ssse3 fma cx16 sse4_1 sse4_2 movbe popcnt xsave avx f16c lahf_lm abm bmi1 avx2 bmi2 fsgsbase\n";
    let res_intel = evaluate_x86_64_v3_flags(intel);
    assert!(res_intel.x86_64_v3);
    assert!(res_intel.missing_v3_flags.is_empty());

    // AMD Zen 2 (x86-64-v3 tanpa fsgsbase, melaporkan `lzcnt` bukan `abm`, string flag langsung).
    let amd = "cx16 lahf_lm pni popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave lzcnt";
    let res_amd = evaluate_x86_64_v3_flags(amd);
    assert!(res_amd.x86_64_v3);
    assert!(res_amd.missing_v3_flags.is_empty());

    // Pre-v3 CPU: kurang `avx2`, `bmi2`, `cx16`, dan token substring palsu (`avx2_fake`) tidak boleh cocok.
    let legacy = "flags : lahf_lm pni popcnt sse4_1 sse4_2 ssse3 avx avx2_fake bmi1 f16c fma movbe xsave abm";
    let res_leg = evaluate_x86_64_v3_flags(legacy);
    assert!(!res_leg.x86_64_v3);
    assert!(res_leg.missing_v3_flags.contains(&"cx16"));
    assert!(res_leg.missing_v3_flags.contains(&"avx2"));
    assert!(res_leg.missing_v3_flags.contains(&"bmi2"));

    // Input kosong / tanpa `abm` maupun `lzcnt`.
    let no_lzcnt = "cx16 lahf_lm pni popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave";
    let res_no_lz = evaluate_x86_64_v3_flags(no_lzcnt);
    assert!(!res_no_lz.x86_64_v3);
    assert_eq!(res_no_lz.missing_v3_flags.as_slice(), &["lzcnt/abm"]);
    assert!(!evaluate_x86_64_v3_flags("").x86_64_v3);
}
