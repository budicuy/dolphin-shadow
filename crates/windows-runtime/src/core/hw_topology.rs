// Copyright (c) budicuy by dolphin developer 2026
//! Parser dan helper `#![no_std]` untuk topologi CPU serta memori host Linux.

use smallvec::SmallVec;

/// Jumlah maksimum prosesor logis pada processor group 0 Windows x64.
pub const MAX_WIN64_GROUP0_CPUS: u32 = 64;

/// HostMemoryInfo - Snapshot memori fisik dan swap host Linux dalam satuan byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemoryInfo {
    /// Total RAM fisik dalam byte.
    pub total_ram_bytes: u64,
    /// RAM tersedia (mempertimbangkan page cache yang dapat direklaim) dalam byte.
    pub avail_ram_bytes: u64,
    /// Total swap/page file dalam byte.
    pub total_swap_bytes: u64,
    /// Swap bebas dalam byte.
    pub free_swap_bytes: u64,
}

/// clamp_logical_cpus - Membatasi jumlah CPU logis ke rentang valid `1..=64`.
///
/// # Parameters
/// - `raw`: jumlah CPU mentah dari kernel atau parser.
///
/// # Returns
/// Nilai dalam rentang `1..=MAX_WIN64_GROUP0_CPUS`.
///
/// # Context
/// Murni dan bebas alokasi.
#[must_use]
pub fn clamp_logical_cpus(raw: u32) -> u32 {
    raw.clamp(1, MAX_WIN64_GROUP0_CPUS)
}

/// active_processor_mask_for - Menghitung bitmask affinity 64-bit tanpa overflow shift.
///
/// # Parameters
/// - `logical_cpus`: jumlah CPU logis aktif (akan di-clamp ke `1..=64`).
///
/// # Returns
/// Bitmask prosesor group 0 (`u64::MAX` bila `logical_cpus >= 64`).
///
/// # Context
/// Murni dan bebas alokasi.
#[must_use]
pub fn active_processor_mask_for(logical_cpus: u32) -> u64 {
    let clamped = clamp_logical_cpus(logical_cpus);
    if clamped == MAX_WIN64_GROUP0_CPUS {
        u64::MAX
    } else {
        (1u64 << clamped) - 1
    }
}

/// parse_cpu_list_count - Mengurai format kernel `/sys/devices/system/cpu/online`.
///
/// # Parameters
/// - `text`: isi berkas list CPU (misalnya `"0-15\n"` atau `"0,2-3,8-11"`).
///
/// # Returns
/// `Some(jumlah_cpu)` ter-clamp `1..=64`, atau `None` jika format kosong/rusak.
///
/// # Context
/// Murni, `#![no_std]`, bebas alokasi heap. Menggunakan bitmap 1.024-bit di stack
/// untuk menghindari penghitungan ganda pada rentang tumpang-tindih.
#[must_use]
pub fn parse_cpu_list_count(text: &str) -> Option<u32> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut bitmap = [0u64; 16];
    let mut overflow_seen = false;
    let mut any_valid = false;

    for token in trimmed.split(',') {
        let part = token.trim();
        if part.is_empty() {
            return None;
        }
        let (start, end) = if let Some((a, b)) = part.split_once('-') {
            let s = a.trim().parse::<u32>().ok()?;
            let e = b.trim().parse::<u32>().ok()?;
            if e < s {
                return None;
            }
            (s, e)
        } else {
            let id = part.parse::<u32>().ok()?;
            (id, id)
        };
        any_valid = true;

        let capped_end = end.min(1023);
        if end >= 1024 {
            overflow_seen = true;
        }
        if start <= capped_end {
            let mut cpu = start;
            loop {
                let word_idx = (cpu / 64) as usize;
                let bit_idx = cpu % 64;
                bitmap[word_idx] |= 1u64 << bit_idx;
                if cpu == capped_end {
                    break;
                }
                cpu += 1;
            }
        }
    }

    if !any_valid {
        return None;
    }
    let mut total = 0u32;
    for word in bitmap {
        total = total.saturating_add(word.count_ones());
    }
    if overflow_seen {
        total = total.max(MAX_WIN64_GROUP0_CPUS);
    }
    Some(clamp_logical_cpus(total))
}

fn parse_meminfo_kib(value: &str) -> Option<u64> {
    let token = value.split_whitespace().next()?;
    token.parse::<u64>().ok()
}

/// parse_proc_meminfo - Mengurai baris kunci memori dari `/proc/meminfo` (KiB ke byte).
///
/// # Parameters
/// - `text`: isi teks `/proc/meminfo`.
///
/// # Returns
/// `Some(HostMemoryInfo)` bila `MemTotal > 0`, atau `None` bila kosong/rusak.
///
/// # Context
/// Menggunakan `MemAvailable` bila ada; fallback ke `MemFree + Buffers + Cached`.
#[must_use]
pub fn parse_proc_meminfo(text: &str) -> Option<HostMemoryInfo> {
    let mut mem_total_kib: u64 = 0;
    let mut mem_free_kib: u64 = 0;
    let mut mem_available_kib: Option<u64> = None;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;
    let mut swap_total_kib: u64 = 0;
    let mut swap_free_kib: u64 = 0;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(kib) = parse_meminfo_kib(rest) else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kib = kib,
            "MemFree" => mem_free_kib = kib,
            "MemAvailable" => mem_available_kib = Some(kib),
            "Buffers" => buffers_kib = kib,
            "Cached" => cached_kib = kib,
            "SwapTotal" => swap_total_kib = kib,
            "SwapFree" => swap_free_kib = kib,
            _ => {}
        }
    }

    if mem_total_kib == 0 {
        return None;
    }

    let avail_kib = mem_available_kib
        .unwrap_or_else(|| mem_free_kib.saturating_add(buffers_kib).saturating_add(cached_kib))
        .min(mem_total_kib);

    Some(HostMemoryInfo {
        total_ram_bytes: mem_total_kib.saturating_mul(1024),
        avail_ram_bytes: avail_kib.saturating_mul(1024),
        total_swap_bytes: swap_total_kib.saturating_mul(1024),
        free_swap_bytes: swap_free_kib.min(swap_total_kib).saturating_mul(1024),
    })
}

/// compute_memory_load_percent - Menghitung persentase pemakaian RAM (`0..=100`).
///
/// # Parameters
/// - `total_ram`: total RAM fisik dalam byte.
/// - `avail_ram`: RAM tersedia dalam byte.
///
/// # Returns
/// Persentase bulat `0..=100`.
///
/// # Context
/// Murni dan aman terhadap `total_ram == 0` maupun `avail_ram > total_ram`.
#[must_use]
pub fn compute_memory_load_percent(total_ram: u64, avail_ram: u64) -> u32 {
    if total_ram == 0 {
        return 0;
    }
    let used = total_ram.saturating_sub(avail_ram);
    let pct = (u128::from(used) * 100) / u128::from(total_ram);
    u32::try_from(pct).unwrap_or(100).min(100)
}

/// CpuIsaProfile - Hasil evaluasi dukungan instruksi psABI `x86-64-v3` dari flag `/proc/cpuinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuIsaProfile {
    /// `true` apabila seluruh flag wajib `x86-64-v3` terpenuhi.
    pub x86_64_v3: bool,
    /// Daftar flag wajib `x86-64-v3` yang tidak ditemukan pada host.
    pub missing_v3_flags: SmallVec<[&'static str; 16]>,
}

/// evaluate_x86_64_v3_flags - Mengevaluasi kelengkapan flag psABI `x86-64-v3` dari `/proc/cpuinfo`.
///
/// # Parameters
/// - `cpuinfo_text`: Isi teks `/proc/cpuinfo` penuh atau satu baris token flag yang dipisahkan whitespace.
///
/// # Returns
/// `CpuIsaProfile` berisi status `x86_64_v3` dan daftar flag yang kurang.
///
/// # Context
/// Murni, `#![no_std]`, bebas alokasi heap. Tidak mensyaratkan `osxsave` karena kernel Linux
/// menghapus token tersebut sejak Linux 4.6, serta menerima `abm` (Intel) maupun `lzcnt` (AMD).
#[must_use]
pub fn evaluate_x86_64_v3_flags(cpuinfo_text: &str) -> CpuIsaProfile {
    const REQUIRED_V3_FLAGS: &[&str] = &[
        "cx16", "lahf_lm", "pni", "popcnt", "sse4_1", "sse4_2", "ssse3", "avx", "avx2", "bmi1",
        "bmi2", "f16c", "fma", "movbe", "xsave",
    ];
    let flags_slice = cpuinfo_text
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq("flags").then_some(v)
        })
        .unwrap_or(cpuinfo_text);

    let has_flag = |target: &str| flags_slice.split_whitespace().any(|tok| tok == target);
    let mut missing_v3_flags = SmallVec::<[&'static str; 16]>::new();
    for &req in REQUIRED_V3_FLAGS {
        if !has_flag(req) {
            missing_v3_flags.push(req);
        }
    }
    if !has_flag("abm") && !has_flag("lzcnt") {
        missing_v3_flags.push("lzcnt/abm");
    }
    CpuIsaProfile {
        x86_64_v3: missing_v3_flags.is_empty(),
        missing_v3_flags,
    }
}

#[cfg(test)]
mod tests {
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
}
