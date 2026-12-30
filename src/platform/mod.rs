pub mod linux;
pub mod macos;
pub mod windows;

use std::path::PathBuf;

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[cfg(not(target_os = "linux"))]
use crate::model::MemoryMetricKind;
use crate::model::{MemoryStats, SystemInfo};

#[derive(Debug, Clone)]
pub struct RawProcess {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub cmd: Vec<String>,
    pub cpu_percent: f32,
    pub fallback_rss_bytes: u64,
    pub memory: MemoryStats,
    pub mapped_libs: Vec<String>,
    pub cgroup_app: Option<String>,
}

pub fn collect_system_and_processes(include_maps: bool) -> (SystemInfo, Vec<RawProcess>) {
    let Ok(mut sys) = System::new() else {
        return (
            SystemInfo {
                os_label: build_os_label(),
                arch: std::env::consts::ARCH.to_string(),
                total_ram_bytes: 0,
                used_ram_bytes: 0,
                metric_label: active_metric_label(),
                rss_fallback_pids: 0,
            },
            Vec::new(),
        );
    };
    sys.refresh_memory();
    let refresh_kind = ProcessRefreshKind::nothing()
        .without_tasks()
        .with_memory()
        .with_cpu()
        .with_exe(UpdateKind::Always)
        .with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh_kind);

    let total_ram_bytes = sys.total_memory();
    let used_ram_bytes = sys.used_memory();
    let os_label = build_os_label();
    let arch = std::env::consts::ARCH.to_string();

    let mut processes = Vec::with_capacity(sys.processes().len());

    for (pid, proc_info) in sys.processes() {
        if proc_info.thread_kind().is_some() {
            continue;
        }
        let exe_path = proc_info.exe().map(|p| p.to_path_buf());
        let cmd: Vec<String> = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect();
        if exe_path.is_none() && cmd.is_empty() {
            continue;
        }

        let pid_u32 = pid.as_u32();
        let ppid = proc_info.parent().map(|p| p.as_u32());
        let name = proc_info.name().to_string_lossy().to_string();
        let cpu_percent = proc_info.cpu_usage();
        let fallback_rss = proc_info.memory();

        let (memory, mapped_libs, cgroup_app, _used_fallback) =
            enrich_process(pid_u32, fallback_rss, include_maps);

        processes.push(RawProcess {
            pid: pid_u32,
            ppid,
            name,
            exe_path,
            cmd,
            cpu_percent,
            fallback_rss_bytes: fallback_rss,
            memory,
            mapped_libs,
            cgroup_app,
        });
    }

    let metric_label = active_metric_label();
    let info = SystemInfo {
        os_label,
        arch,
        total_ram_bytes,
        used_ram_bytes,
        metric_label,
        rss_fallback_pids: 0,
    };

    (info, processes)
}

fn enrich_process(
    pid: u32,
    fallback_rss: u64,
    include_maps: bool,
) -> (MemoryStats, Vec<String>, Option<String>, bool) {
    #[cfg(target_os = "linux")]
    {
        linux::enrich_linux_process(pid, fallback_rss, include_maps)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = include_maps;
        match macos::read_phys_footprint(pid) {
            Some(fp) => (
                MemoryStats {
                    physical_bytes: fp,
                    unique_bytes: fp,
                    rss_bytes: fallback_rss,
                    swap_bytes: 0,
                    metric: MemoryMetricKind::PhysFootprint,
                },
                Vec::new(),
                None,
                false,
            ),
            None => (
                MemoryStats {
                    physical_bytes: fallback_rss,
                    unique_bytes: fallback_rss,
                    rss_bytes: fallback_rss,
                    swap_bytes: 0,
                    metric: MemoryMetricKind::RssFallback,
                },
                Vec::new(),
                None,
                true,
            ),
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = include_maps;
        match windows::read_private_working_set(pid) {
            Some(stats) => (stats, Vec::new(), None, false),
            None => (
                MemoryStats {
                    physical_bytes: fallback_rss,
                    unique_bytes: fallback_rss,
                    rss_bytes: fallback_rss,
                    swap_bytes: 0,
                    metric: MemoryMetricKind::RssFallback,
                },
                Vec::new(),
                None,
                true,
            ),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (pid, include_maps);
        (
            MemoryStats {
                physical_bytes: fallback_rss,
                unique_bytes: fallback_rss,
                rss_bytes: fallback_rss,
                swap_bytes: 0,
                metric: MemoryMetricKind::RssFallback,
            },
            Vec::new(),
            None,
            true,
        )
    }
}

fn active_metric_label() -> String {
    #[cfg(target_os = "linux")]
    {
        "PSS (Physical)".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "phys_footprint".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        "Private Working Set".to_string()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "RSS (fallback)".to_string()
    }
}

fn build_os_label() -> String {
    let name = System::name().unwrap_or_else(|_| std::env::consts::OS.to_string());
    let ver = System::os_version().unwrap_or_default();
    if ver.is_empty() {
        name
    } else {
        format!("{name} {ver}")
    }
}

pub fn measure_self_binary_bytes() -> u64 {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0)
}

pub fn measure_self_ram_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    if let Some(pss) = linux::read_self_pss_bytes() {
        return pss;
    }
    #[cfg(target_os = "macos")]
    if let Some(fp) = macos::read_phys_footprint(std::process::id()) {
        return fp;
    }
    #[cfg(target_os = "windows")]
    if let Some(stats) = windows::read_private_working_set(std::process::id()) {
        return stats.physical_bytes;
    }
    let Ok(mut sys) = System::new() else {
        return 0;
    };
    let me = sysinfo::Pid::from_u32(std::process::id());
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[me]),
        true,
        ProcessRefreshKind::nothing().without_tasks().with_memory(),
    );
    sys.process(me).map(|p| p.memory()).unwrap_or(0)
}

/// Gracefully terminate a set of PIDs, refusing to signal BloatRadar's own PID.
pub fn terminate_group(pids: &[u32]) -> Result<usize, String> {
    let self_pid = std::process::id();
    let mut signaled = 0usize;

    #[cfg(unix)]
    {
        for &pid in pids {
            if pid == 0 || pid == 1 || pid == self_pid {
                continue;
            }
            let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            if rc == 0 {
                signaled += 1;
            }
        }
        Ok(signaled)
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        for &pid in pids {
            if pid == 0 || pid == self_pid {
                continue;
            }
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !handle.is_null() {
                    if TerminateProcess(handle, 1) != 0 {
                        signaled += 1;
                    }
                    CloseHandle(handle);
                }
            }
        }
        Ok(signaled)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pids, self_pid, signaled);
        Err("Process termination not supported on this platform".to_string())
    }
}

/// Detect whether the binary was launched directly by double-clicking on Windows
/// (so we can open the interactive TUI automatically instead of flashing a console).
pub fn launched_by_double_click() -> bool {
    #[cfg(target_os = "windows")]
    unsafe {
        let mut pids = [0u32; 4];
        let count = windows_sys::Win32::System::Console::GetConsoleProcessList(
            pids.as_mut_ptr(),
            pids.len() as u32,
        );
        count == 1
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}
