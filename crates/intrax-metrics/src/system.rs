//! 跨平台主机/进程资源采样（带 2s 后台缓存，供面板 System API 与 UI 使用）。

use std::sync::{Arc, Mutex};

use serde::Serialize;
use sysinfo::{Pid, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct HostSnapshot {
  pub hostname: Option<String>,
  pub os_name: Option<String>,
  pub os_version: Option<String>,
  pub kernel_version: Option<String>,
  pub cpu_count: Option<u32>,
  pub load_avg: Option<[f64; 3]>,
  pub memory_total_bytes: Option<u64>,
  pub memory_used_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct ProcessSnapshot {
  pub pid: u32,
  pub rss_bytes: Option<u64>,
  pub cpu_percent: Option<f32>,
  pub open_fds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct SystemSnapshot {
  pub host: HostSnapshot,
  pub process: ProcessSnapshot,
}

struct Inner {
  sys: System,
  snapshot: SystemSnapshot,
}

#[derive(Clone)]
pub struct SystemSampler {
  inner: Arc<Mutex<Inner>>,
}

impl Default for SystemSampler {
  fn default() -> Self {
    Self::new()
  }
}

impl SystemSampler {
  pub fn new() -> Self {
    let pid = std::process::id();
    let mut sys = System::new();
    sys.refresh_cpu_all();
    sys.refresh_memory();
    sys.refresh_processes(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true);
    let sampler = Self {
      inner: Arc::new(Mutex::new(Inner {
        sys,
        snapshot: SystemSnapshot::default(),
      })),
    };
    sampler.refresh();
    sampler
  }

  /// 同步刷新采样（调用方应放在后台任务/spawn_blocking 中，避免阻塞异步执行器）。
  pub fn refresh(&self) {
    let pid = std::process::id();
    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let inner = &mut *inner;
    inner.sys.refresh_memory();
    inner.sys.refresh_cpu_usage();
    inner
      .sys
      .refresh_processes(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true);
    let proc = inner.sys.process(Pid::from_u32(pid));
    #[cfg(unix)]
    let load_avg = {
      let l = System::load_average();
      Some([l.one, l.five, l.fifteen])
    };
    #[cfg(not(unix))]
    let load_avg = None;
    #[cfg(target_os = "linux")]
    let open_fds = std::fs::read_dir("/proc/self/fd")
      .ok()
      .map(|it| it.count().saturating_sub(1) as u32);
    #[cfg(not(target_os = "linux"))]
    let open_fds = None;
    let total_memory = inner.sys.total_memory();
    let used_memory = inner.sys.used_memory();
    let cpu_count = inner.sys.cpus().len();
    inner.snapshot = SystemSnapshot {
      host: HostSnapshot {
        hostname: System::host_name(),
        os_name: System::name(),
        os_version: System::os_version(),
        kernel_version: System::kernel_version(),
        cpu_count: (cpu_count > 0).then_some(cpu_count as u32),
        load_avg,
        memory_total_bytes: (total_memory > 0).then_some(total_memory),
        memory_used_bytes: Some(used_memory),
      },
      process: ProcessSnapshot {
        pid,
        rss_bytes: proc.map(|p| p.memory()),
        cpu_percent: proc.map(|p| p.cpu_usage()),
        open_fds,
      },
    };
  }

  pub fn snapshot(&self) -> SystemSnapshot {
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .snapshot
      .clone()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn sampler_populates_current_process() {
    let sampler = SystemSampler::new();
    let snap = sampler.snapshot();
    assert_eq!(snap.process.pid, std::process::id());
    assert!(snap.process.rss_bytes.unwrap_or(0) > 0);
    assert!(snap.host.memory_total_bytes.unwrap_or(0) > 0);
  }
}
