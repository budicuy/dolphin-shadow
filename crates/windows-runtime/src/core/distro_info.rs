// Copyright (c) budicuy by dolphin developer 2026
//! Klasifikasi distro Linux modern dari `/etc/os-release` dan saran perbaikan diagnostik.

use smallvec::SmallVec;

/// DistroFamily - Keluarga distro Linux untuk memilih saran paket yang relevan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistroFamily {
    /// Arch, CachyOS, EndeavourOS, Manjaro (`pacman`).
    Arch,
    /// Fedora Workstation, Nobara (`dnf`).
    Fedora,
    /// Fedora Silverblue/Kinoite, Bazzite (`rpm-ostree` / immutable).
    FedoraImmutable,
    /// SteamOS (read-only rootfs / immutable Arch).
    SteamOs,
    /// Debian, Ubuntu, Mint, Pop!_OS, PikaOS (`apt`).
    Debian,
    /// openSUSE Tumbleweed/Leap (`zypper`).
    Suse,
    /// NixOS (`configuration.nix`).
    NixOs,
    /// Distro lain atau `/etc/os-release` tidak terbaca.
    Unknown,
}

impl DistroFamily {
    /// as_str - Nama label keluarga distro untuk ditampilkan pada laporan diagnostik.
    ///
    /// # Returns
    /// String statis singkat keluarga distro.
    ///
    /// # Context
    /// Murni dan bebas alokasi.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Arch => "arch",
            Self::Fedora => "fedora",
            Self::FedoraImmutable => "fedora-immutable",
            Self::SteamOs => "steamos",
            Self::Debian => "debian",
            Self::Suse => "suse",
            Self::NixOs => "nixos",
            Self::Unknown => "unknown",
        }
    }
}

/// DoctorHintTopic - Topik pemeriksaan yang dapat memiliki saran perbaikan per distro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorHintTopic {
    /// CPU host tidak memenuhi baseline modern `x86-64-v3`.
    CpuIsaV3,
    /// Perangkat `/dev/ntsync` tidak tersedia atau tidak bisa diakses.
    NtSync,
    /// Kernel tidak mendukung `PR_SET_SYSCALL_USER_DISPATCH`.
    SyscallUserDispatch,
    /// Koneksi Wayland compositor gagal.
    Wayland,
    /// Loader `libvulkan.so.1` atau ICD driver tidak ditemukan.
    VulkanLoader,
    /// GPU terpilih belum mendukung Vulkan 1.3 atau menggunakan rasterizer CPU.
    VulkanVersion13,
    /// Driver Vulkan belum mengekspos `VK_EXT_graphics_pipeline_library`.
    VulkanGpl,
    /// Tidak ada backend audio aktif (jatuh ke `SilentTimer`).
    Audio,
    /// Pustaka `libssl.so.3` atau bundle CA sistem tidak lengkap.
    OpenSsl,
    /// Tidak ditemukan berkas font TrueType/OpenType sistem.
    Fonts,
    /// Tidak ada `/dev/input/event*` yang dapat dibaca user saat ini.
    GamepadPermissions,
    /// Bundle DLL grafis DXVK/vkd3d-proton belum tersedia.
    GraphicsBundle,
}

/// DistroInfo - Informasi hasil parsing `/etc/os-release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistroInfo {
    /// Nilai `PRETTY_NAME` (atau `"Linux"` bila tidak tersedia).
    pub pretty_name: SmallVec<[u8; 96]>,
    /// Keluarga distro terdeteksi.
    pub family: DistroFamily,
}

fn strip_quotes(raw: &str) -> &str {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn has_token_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .split_whitespace()
        .any(|tok| tok.eq_ignore_ascii_case(needle))
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

/// parse_os_release - Mengurai `/etc/os-release` dan penanda ostree immutable.
///
/// # Parameters
/// - `content`: isi teks `/etc/os-release`.
/// - `is_ostree_booted`: `true` bila `/run/ostree-booted` ada pada host.
///
/// # Returns
/// `DistroInfo` dengan nama tampilan dan `DistroFamily`.
///
/// # Context
/// Murni dan `#![no_std]`.
#[must_use]
pub fn parse_os_release(content: &str, is_ostree_booted: bool) -> DistroInfo {
    let mut pretty = SmallVec::<[u8; 96]>::new();
    let mut id = "";
    let mut id_like = "";

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        let cleaned = strip_quotes(value);
        match key.trim() {
            "PRETTY_NAME" => {
                pretty.clear();
                let limit = cleaned.len().min(96);
                pretty.extend_from_slice(&cleaned.as_bytes()[..limit]);
            }
            "ID" => id = cleaned,
            "ID_LIKE" => id_like = cleaned,
            _ => {}
        }
    }

    if pretty.is_empty() {
        pretty.extend_from_slice(b"Linux");
    }

    let family = if id.eq_ignore_ascii_case("steamos") {
        DistroFamily::SteamOs
    } else if id.eq_ignore_ascii_case("nixos") {
        DistroFamily::NixOs
    } else if id.eq_ignore_ascii_case("arch")
        || id.eq_ignore_ascii_case("cachyos")
        || id.eq_ignore_ascii_case("endeavouros")
        || id.eq_ignore_ascii_case("manjaro")
        || has_token_ci(id_like, "arch")
    {
        DistroFamily::Arch
    } else if id.eq_ignore_ascii_case("fedora")
        || id.eq_ignore_ascii_case("rhel")
        || has_token_ci(id_like, "fedora")
        || has_token_ci(id_like, "rhel")
    {
        if is_ostree_booted {
            DistroFamily::FedoraImmutable
        } else {
            DistroFamily::Fedora
        }
    } else if id.eq_ignore_ascii_case("debian")
        || id.eq_ignore_ascii_case("ubuntu")
        || has_token_ci(id_like, "debian")
        || has_token_ci(id_like, "ubuntu")
    {
        DistroFamily::Debian
    } else if has_token_ci(id, "suse")
        || contains_ci(id, "opensuse")
        || has_token_ci(id_like, "suse")
        || has_token_ci(id_like, "opensuse")
    {
        DistroFamily::Suse
    } else {
        DistroFamily::Unknown
    };

    DistroInfo {
        pretty_name: pretty,
        family,
    }
}

/// distro_hint - Mengembalikan saran perbaikan sesuai keluarga distro dan topik.
///
/// # Parameters
/// - `family`: keluarga distro hasil deteksi.
/// - `topic`: topik pemeriksaan yang menghasilkan peringatan/kegagalan.
///
/// # Returns
/// Pesan saran non-kosong yang aman untuk ditampilkan pada terminal.
///
/// # Context
/// Murni dan bebas alokasi.
#[must_use]
pub fn distro_hint(family: DistroFamily, topic: DoctorHintTopic) -> &'static str {
    match topic {
        DoctorHintTopic::CpuIsaV3 => {
            "Requires a modern x86-64-v3 CPU (Intel Haswell/Gen-4+ or AMD Zen/Excavator+ with AVX2, FMA, BMI1/2, F16C, MOVBE, ABM/LZCNT)."
        }
        DoctorHintTopic::NtSync => match family {
            DistroFamily::Arch => {
                "Requires kernel >= 6.14 with CONFIG_NTSYNC: run 'sudo modprobe ntsync' or install linux-cachyos/linux-zen."
            }
            DistroFamily::Fedora => {
                "Requires kernel >= 6.14 with ntsync: run 'sudo dnf upgrade kernel' and 'sudo modprobe ntsync'."
            }
            DistroFamily::FedoraImmutable => {
                "Requires kernel >= 6.14 with ntsync: run 'sudo modprobe ntsync' or rebase to a newer image ('rpm-ostree upgrade')."
            }
            DistroFamily::SteamOs => {
                "Update SteamOS to a release with kernel >= 6.14 and ntsync enabled (do not unlock rootfs unnecessarily)."
            }
            DistroFamily::Debian => {
                "Requires kernel >= 6.14 with CONFIG_NTSYNC: upgrade kernel (e.g. Liquorix/XanMod/backports) and run 'sudo modprobe ntsync'."
            }
            DistroFamily::Suse => {
                "Requires kernel >= 6.14 with ntsync: update Tumbleweed ('sudo zypper dup') and run 'sudo modprobe ntsync'."
            }
            DistroFamily::NixOs => {
                "Use pkgs.linuxPackages_latest (>= 6.14) and add \"ntsync\" to boot.kernelModules in configuration.nix."
            }
            DistroFamily::Unknown => {
                "Requires Linux kernel >= 6.14 with CONFIG_NTSYNC enabled and accessible /dev/ntsync ('modprobe ntsync')."
            }
        },
        DoctorHintTopic::SyscallUserDispatch => {
            "Kernel lacks PR_SET_SYSCALL_USER_DISPATCH; runtime falls back to seccomp-bpf (higher syscall overhead). Upgrade to kernel >= 5.11 (6.14+ recommended)."
        }
        DoctorHintTopic::Wayland => {
            "No active Wayland compositor detected. Start a Wayland session and ensure WAYLAND_DISPLAY and XDG_RUNTIME_DIR are exported."
        }
        DoctorHintTopic::VulkanLoader => match family {
            DistroFamily::Arch => {
                "Install Vulkan loader & ICD: 'sudo pacman -S vulkan-icd-loader' plus vulkan-radeon / nvidia-utils / vulkan-intel."
            }
            DistroFamily::Fedora => {
                "Install Vulkan loader & ICD: 'sudo dnf install vulkan-loader mesa-vulkan-drivers' (or akmod-nvidia)."
            }
            DistroFamily::FedoraImmutable => {
                "Install/layer Vulkan drivers via image update or 'rpm-ostree install vulkan-loader mesa-vulkan-drivers'."
            }
            DistroFamily::SteamOs => {
                "Verify SteamOS graphics drivers and Vulkan ICD manifests under /usr/share/vulkan/icd.d."
            }
            DistroFamily::Debian => {
                "Install Vulkan loader & ICD: 'sudo apt install libvulkan1 mesa-vulkan-drivers' (or nvidia-vulkan-icd)."
            }
            DistroFamily::Suse => {
                "Install Vulkan loader & ICD: 'sudo zypper install libvulkan1 Mesa-vulkan-drivers'."
            }
            DistroFamily::NixOs => {
                "Enable hardware.graphics.enable = true and ensure vulkan-loader is available in configuration.nix."
            }
            DistroFamily::Unknown => {
                "Install libvulkan.so.1 and a vendor Vulkan ICD driver (RADV, ANV, or NVIDIA)."
            }
        },
        DoctorHintTopic::VulkanVersion13 => {
            "DXVK v3.2.1 and vkd3d-proton v3.2 require Vulkan 1.3 hardware drivers. Update Mesa/NVIDIA drivers or pick a discrete GPU via GPU=dgpu."
        }
        DoctorHintTopic::VulkanGpl => {
            "Driver lacks VK_EXT_graphics_pipeline_library; shader compilation may stutter. Update to NVIDIA 550+ or Mesa RADV/ANV 24+."
        }
        DoctorHintTopic::Audio => match family {
            DistroFamily::Arch => {
                "Start PipeWire/WirePlumber or install 'sudo pacman -S libpipewire libpulse alsa-lib'."
            }
            DistroFamily::Fedora => {
                "Start PipeWire/WirePlumber or install 'sudo dnf install pipewire-libs pulseaudio-libs alsa-lib'."
            }
            DistroFamily::FedoraImmutable => {
                "Check user PipeWire service ('systemctl --user status pipewire pipewire-pulse')."
            }
            DistroFamily::SteamOs => {
                "Restart audio daemon ('systemctl --user restart pipewire wireplumber')."
            }
            DistroFamily::Debian => {
                "Start PipeWire/PulseAudio or install 'sudo apt install libpipewire-0.3-0 libpulse0 libasound2t64'."
            }
            DistroFamily::Suse => {
                "Start PipeWire or install 'sudo zypper install libpipewire-0_3-0 libpulse0 libasound2'."
            }
            DistroFamily::NixOs => {
                "Enable services.pipewire.enable = true (with pulse.enable and alsa.enable) in configuration.nix."
            }
            DistroFamily::Unknown => {
                "Ensure PipeWire, PulseAudio, or ALSA is running and libpipewire-0.3.so.0 / libpulse-simple.so.0 / libasound.so.2 is installed."
            }
        },
        DoctorHintTopic::OpenSsl => match family {
            DistroFamily::Arch => "Install 'sudo pacman -S openssl ca-certificates'.",
            DistroFamily::Fedora => "Install 'sudo dnf install openssl-libs ca-certificates'.",
            DistroFamily::FedoraImmutable => {
                "Verify system CA bundle and openssl-libs (use 'rpm-ostree' only if missing)."
            }
            DistroFamily::SteamOs => "Verify /etc/ssl/certs/ca-certificates.crt is present.",
            DistroFamily::Debian => "Install 'sudo apt install libssl3 ca-certificates'.",
            DistroFamily::Suse => "Install 'sudo zypper install libopenssl3 ca-certificates'.",
            DistroFamily::NixOs => "Include pkgs.openssl and pkgs.cacert in your environment.",
            DistroFamily::Unknown => {
                "Install OpenSSL 3 (libssl.so.3) and system CA certificates bundle."
            }
        },
        DoctorHintTopic::Fonts => match family {
            DistroFamily::Arch => {
                "Install fonts: 'sudo pacman -S noto-fonts noto-fonts-cjk ttf-liberation'."
            }
            DistroFamily::Fedora => {
                "Install fonts: 'sudo dnf install liberation-fonts google-noto-sans-fonts'."
            }
            DistroFamily::FedoraImmutable => {
                "Place fallback TTF/OTF fonts in ~/.local/share/fonts or update the base image."
            }
            DistroFamily::SteamOs => {
                "Check /usr/share/fonts or add user fonts under ~/.local/share/fonts."
            }
            DistroFamily::Debian => {
                "Install fonts: 'sudo apt install fonts-liberation fonts-noto-core'."
            }
            DistroFamily::Suse => {
                "Install fonts: 'sudo zypper install liberation-fonts noto-sans-fonts'."
            }
            DistroFamily::NixOs => {
                "Configure fonts.packages with noto-fonts and liberation_ttf in configuration.nix."
            }
            DistroFamily::Unknown => {
                "Install TrueType/OpenType fonts into /usr/share/fonts or ~/.local/share/fonts."
            }
        },
        DoctorHintTopic::GamepadPermissions => {
            "No readable /dev/input/event* devices found (OK if no gamepad is plugged in). For controllers, add your user to the 'input' group or install udev rules."
        }
        DoctorHintTopic::GraphicsBundle => {
            "Graphics DLL bundle (DXVK/vkd3d-proton) not found. Extract the full release tarball or run scripts/fetch-graphics-dlls.sh."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DistroFamily, DoctorHintTopic, distro_hint, parse_os_release};

    #[test]
    fn distro_info_classifies_modern_and_immutable_distros_and_provides_hints() {
        let cachy = "PRETTY_NAME=\"CachyOS Linux\"\nID=cachyos\nID_LIKE=arch\n";
        let info = parse_os_release(cachy, false);
        assert_eq!(info.family, DistroFamily::Arch);
        assert_eq!(info.pretty_name.as_slice(), b"CachyOS Linux");

        let bazzite = "PRETTY_NAME='Bazzite'\nID=bazzite\nID_LIKE=fedora\n";
        assert_eq!(
            parse_os_release(bazzite, true).family,
            DistroFamily::FedoraImmutable
        );

        let fedora = "PRETTY_NAME=\"Fedora Linux 42\"\nID=fedora\n";
        assert_eq!(parse_os_release(fedora, false).family, DistroFamily::Fedora);

        let steamos = "PRETTY_NAME=\"SteamOS\"\nID=steamos\nID_LIKE=arch\n";
        assert_eq!(
            parse_os_release(steamos, false).family,
            DistroFamily::SteamOs
        );

        let pika = "PRETTY_NAME=\"PikaOS\"\nID=pika\nID_LIKE=\"ubuntu debian\"\n";
        assert_eq!(parse_os_release(pika, false).family, DistroFamily::Debian);

        let suse = "PRETTY_NAME=\"openSUSE Tumbleweed\"\nID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n";
        assert_eq!(parse_os_release(suse, false).family, DistroFamily::Suse);

        let nixos = "PRETTY_NAME=\"NixOS 25.05\"\nID=nixos\n";
        assert_eq!(parse_os_release(nixos, false).family, DistroFamily::NixOs);

        let gentoo = "PRETTY_NAME=\"Gentoo Linux\"\nID=gentoo\n";
        assert_eq!(
            parse_os_release(gentoo, false).family,
            DistroFamily::Unknown
        );

        let families = [
            DistroFamily::Arch,
            DistroFamily::Fedora,
            DistroFamily::FedoraImmutable,
            DistroFamily::SteamOs,
            DistroFamily::Debian,
            DistroFamily::Suse,
            DistroFamily::NixOs,
            DistroFamily::Unknown,
        ];
        let topics = [
            DoctorHintTopic::CpuIsaV3,
            DoctorHintTopic::NtSync,
            DoctorHintTopic::SyscallUserDispatch,
            DoctorHintTopic::Wayland,
            DoctorHintTopic::VulkanLoader,
            DoctorHintTopic::VulkanVersion13,
            DoctorHintTopic::VulkanGpl,
            DoctorHintTopic::Audio,
            DoctorHintTopic::OpenSsl,
            DoctorHintTopic::Fonts,
            DoctorHintTopic::GamepadPermissions,
            DoctorHintTopic::GraphicsBundle,
        ];
        for family in families {
            assert!(!family.as_str().is_empty());
            for topic in topics {
                assert!(!distro_hint(family, topic).is_empty());
            }
        }
    }
}
