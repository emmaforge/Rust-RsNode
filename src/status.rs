use crate::panel::{NetSpeedStat, StatusPayload};

/// Host metrics for the panel `metrics` object (xbnode parity:
/// per-core CPU, load averages, interface throughput).
#[derive(Debug, Clone, Default)]
pub struct HostMetrics {
    pub cpu_per_core: Vec<f64>,
    pub load: [f64; 3],
    pub net: NetSpeedStat,
}

static PROCESS_START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// Seconds since process start (metrics `uptime`).
pub fn process_uptime_secs() -> u64 {
    PROCESS_START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

pub fn collect_status() -> StatusPayload {
    collect_status_and_host().0
}

/// Status payload and host metrics from one sampling pass.
///
/// The CPU/network figures are deltas between samples held in
/// process-global samplers. Sampling separately for the status
/// payload and the metrics object (and again per node in machine
/// mode) split those deltas across near-simultaneous calls, so
/// each caller reported a slice of the interval instead of the
/// interval, on top of re-reading `/proc/stat`, `/proc/meminfo`,
/// `/proc/loadavg` and `/proc/net/dev` every time. One pass is
/// cached for two seconds — report cycles are at least five
/// seconds apart per node — and shared by every caller in the
/// window.
pub fn collect_status_and_host() -> (StatusPayload, HostMetrics) {
    #[cfg(target_os = "linux")]
    {
        linux::collect_status_and_host()
    }

    #[cfg(not(target_os = "linux"))]
    {
        (StatusPayload::default(), HostMetrics::default())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use libc::statvfs;
    use std::ffi::CString;
    use std::fs;
    use std::sync::{Mutex, OnceLock};

    use crate::panel::MemoryStat;

    static CPU_SAMPLER: OnceLock<Mutex<CpuSampler>> = OnceLock::new();

    pub fn collect_status_and_host() -> (StatusPayload, HostMetrics) {
        static CACHE: OnceLock<Mutex<Option<(std::time::Instant, StatusPayload, HostMetrics)>>> =
            OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(None));
        let mut cached = cache.lock().expect("status cache poisoned");
        if let Some((at, status, host)) = cached.as_ref()
            && at.elapsed() < std::time::Duration::from_secs(2)
        {
            return (status.clone(), host.clone());
        }
        let host = collect_host_metrics();
        let meminfo = read_meminfo();
        let status = StatusPayload {
            cpu: cpu_usage(),
            mem: memory(&meminfo),
            swap: swap(&meminfo),
            disk: disk(),
            net: Some(host.net.clone()),
            kernel_status: None,
        };
        *cached = Some((std::time::Instant::now(), status.clone(), host.clone()));
        (status, host)
    }

    fn cpu_usage() -> f64 {
        let sampler = CPU_SAMPLER.get_or_init(|| Mutex::new(CpuSampler::default()));
        let mut sampler = sampler.lock().expect("cpu sampler poisoned");
        read_proc_stat()
            .map(|sample| sampler.sample(sample))
            .unwrap_or_default()
    }

    fn memory(meminfo: &std::collections::HashMap<&'static str, u64>) -> MemoryStat {
        let total = meminfo.get("MemTotal").copied().unwrap_or(0);
        let available = meminfo
            .get("MemAvailable")
            .copied()
            .or_else(|| {
                Some(
                    meminfo.get("MemFree").copied().unwrap_or(0)
                        + meminfo.get("Buffers").copied().unwrap_or(0)
                        + meminfo.get("Cached").copied().unwrap_or(0),
                )
            })
            .unwrap_or(0);
        MemoryStat {
            total,
            used: total.saturating_sub(available),
        }
    }

    fn swap(meminfo: &std::collections::HashMap<&'static str, u64>) -> MemoryStat {
        let total = meminfo.get("SwapTotal").copied().unwrap_or(0);
        let free = meminfo.get("SwapFree").copied().unwrap_or(0);
        MemoryStat {
            total,
            used: total.saturating_sub(free),
        }
    }

    fn disk() -> MemoryStat {
        let path = match CString::new("/") {
            Ok(path) => path,
            Err(_) => return MemoryStat::default(),
        };
        let mut stats = std::mem::MaybeUninit::uninit();
        let result = unsafe { statvfs(path.as_ptr(), stats.as_mut_ptr()) };
        if result != 0 {
            return MemoryStat::default();
        }
        let stats = unsafe { stats.assume_init() };
        let block_size = stats.f_frsize.max(1);
        let total = stats.f_blocks.saturating_mul(block_size);
        let free = stats.f_bavail.saturating_mul(block_size);
        MemoryStat {
            total,
            used: total.saturating_sub(free),
        }
    }

    fn read_meminfo() -> std::collections::HashMap<&'static str, u64> {
        fs::read_to_string("/proc/meminfo")
            .ok()
            .map(|contents| parse_meminfo(&contents))
            .unwrap_or_default()
    }

    fn read_proc_stat() -> Option<CpuSample> {
        let contents = fs::read_to_string("/proc/stat").ok()?;
        parse_proc_stat(&contents)
    }

    fn parse_proc_stat(contents: &str) -> Option<CpuSample> {
        let line = contents.lines().find(|line| line.starts_with("cpu "))?;
        let mut parts = line.split_whitespace().skip(1);
        let user = parts.next()?.parse::<u64>().ok()?;
        let nice = parts.next()?.parse::<u64>().ok()?;
        let system = parts.next()?.parse::<u64>().ok()?;
        let idle = parts.next()?.parse::<u64>().ok()?;
        let iowait = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let irq = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let softirq = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let steal = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let idle_all = idle.saturating_add(iowait);
        let total = user
            .saturating_add(nice)
            .saturating_add(system)
            .saturating_add(idle_all)
            .saturating_add(irq)
            .saturating_add(softirq)
            .saturating_add(steal);
        Some(CpuSample {
            idle: idle_all,
            total,
        })
    }

    pub fn collect_host_metrics() -> HostMetrics {
        HostMetrics {
            cpu_per_core: cpu_per_core(),
            load: load_averages(),
            net: net_speed(),
        }
    }

    fn cpu_per_core() -> Vec<f64> {
        static SAMPLER: OnceLock<Mutex<Vec<CpuSample>>> = OnceLock::new();
        let contents = match fs::read_to_string("/proc/stat") {
            Ok(contents) => contents,
            Err(_) => return Vec::new(),
        };
        let samples = parse_proc_stat_per_core(&contents);
        let sampler = SAMPLER.get_or_init(|| Mutex::new(Vec::new()));
        let mut previous = sampler.lock().expect("cpu per-core sampler poisoned");
        let usage = samples
            .iter()
            .enumerate()
            .map(|(index, sample)| match previous.get(index) {
                Some(prev) => {
                    let idle_delta = sample.idle.saturating_sub(prev.idle);
                    let total_delta = sample.total.saturating_sub(prev.total);
                    if total_delta == 0 {
                        0.0
                    } else {
                        (total_delta.saturating_sub(idle_delta) as f64 / total_delta as f64) * 100.0
                    }
                }
                None => 0.0,
            })
            .collect();
        *previous = samples;
        usage
    }

    fn parse_proc_stat_per_core(contents: &str) -> Vec<CpuSample> {
        contents
            .lines()
            .filter(|line| {
                line.starts_with("cpu") && line[3..].starts_with(|c: char| c.is_ascii_digit())
            })
            .filter_map(parse_cpu_line)
            .collect()
    }

    fn parse_cpu_line(line: &str) -> Option<CpuSample> {
        let mut parts = line.split_whitespace().skip(1);
        let mut fields = [0u64; 8];
        for field in &mut fields {
            *field = parts
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
        }
        let idle_all = fields[3].saturating_add(fields[4]);
        Some(CpuSample {
            idle: idle_all,
            total: fields.iter().sum(),
        })
    }

    fn load_averages() -> [f64; 3] {
        fs::read_to_string("/proc/loadavg")
            .ok()
            .map(|contents| parse_loadavg(&contents))
            .unwrap_or_default()
    }

    fn parse_loadavg(contents: &str) -> [f64; 3] {
        let mut parts = contents.split_whitespace();
        let mut load = [0.0; 3];
        for slot in &mut load {
            *slot = parts
                .next()
                .and_then(|value| value.parse::<f64>().ok())
                .unwrap_or(0.0);
        }
        load
    }

    fn net_speed() -> NetSpeedStat {
        static SAMPLER: OnceLock<Mutex<Option<(std::time::Instant, u64, u64)>>> = OnceLock::new();
        let contents = match fs::read_to_string("/proc/net/dev") {
            Ok(contents) => contents,
            Err(_) => return NetSpeedStat::default(),
        };
        let (rx, tx) = parse_net_dev(&contents);
        let sampler = SAMPLER.get_or_init(|| Mutex::new(None));
        let mut previous = sampler.lock().expect("net sampler poisoned");
        let now = std::time::Instant::now();

        match previous.replace((now, rx, tx)) {
            Some((at, prev_rx, prev_tx)) => {
                let elapsed = now.duration_since(at).as_secs_f64();
                if elapsed > 0.0 {
                    NetSpeedStat {
                        in_speed: rx.saturating_sub(prev_rx) as f64 / elapsed,
                        out_speed: tx.saturating_sub(prev_tx) as f64 / elapsed,
                    }
                } else {
                    NetSpeedStat::default()
                }
            }
            None => NetSpeedStat::default(),
        }
    }

    /// Sum rx/tx bytes over non-loopback interfaces.
    fn parse_net_dev(contents: &str) -> (u64, u64) {
        let mut rx = 0u64;
        let mut tx = 0u64;
        for line in contents.lines() {
            let Some((iface, rest)) = line.split_once(':') else {
                continue;
            };
            if iface.trim() == "lo" {
                continue;
            }
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() < 16 {
                continue;
            }
            rx = rx.saturating_add(fields[0].parse::<u64>().unwrap_or(0));
            tx = tx.saturating_add(fields[8].parse::<u64>().unwrap_or(0));
        }
        (rx, tx)
    }

    fn parse_meminfo(contents: &str) -> std::collections::HashMap<&'static str, u64> {
        let mut parsed = std::collections::HashMap::new();
        for line in contents.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let bytes = value
                .split_whitespace()
                .next()
                .and_then(|number| number.parse::<u64>().ok())
                .map(|kilobytes| kilobytes.saturating_mul(1024))
                .unwrap_or(0);
            match key {
                "MemTotal" => {
                    parsed.insert("MemTotal", bytes);
                }
                "MemAvailable" => {
                    parsed.insert("MemAvailable", bytes);
                }
                "MemFree" => {
                    parsed.insert("MemFree", bytes);
                }
                "Buffers" => {
                    parsed.insert("Buffers", bytes);
                }
                "Cached" => {
                    parsed.insert("Cached", bytes);
                }
                "SwapTotal" => {
                    parsed.insert("SwapTotal", bytes);
                }
                "SwapFree" => {
                    parsed.insert("SwapFree", bytes);
                }
                _ => {}
            }
        }
        parsed
    }

    #[derive(Debug, Clone, Copy)]
    struct CpuSample {
        idle: u64,
        total: u64,
    }

    #[derive(Debug, Default)]
    struct CpuSampler {
        previous: Option<CpuSample>,
    }

    impl CpuSampler {
        fn sample(&mut self, next: CpuSample) -> f64 {
            let Some(previous) = self.previous.replace(next) else {
                return 0.0;
            };
            let idle_delta = next.idle.saturating_sub(previous.idle);
            let total_delta = next.total.saturating_sub(previous.total);
            if total_delta == 0 {
                return 0.0;
            }
            let busy_delta = total_delta.saturating_sub(idle_delta);
            (busy_delta as f64 / total_delta as f64) * 100.0
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_proc_stat_sample() {
            let sample = parse_proc_stat("cpu  100 5 20 200 10 1 2 3\n").expect("cpu sample");
            assert_eq!(sample.idle, 210);
            assert_eq!(sample.total, 341);
        }

        #[test]
        fn parses_per_core_load_and_net() {
            let cores = parse_proc_stat_per_core(
                "cpu  100 5 20 200 10 1 2 3\ncpu0 50 0 10 100 5 0 1 0\ncpu1 50 5 10 100 5 1 1 3\nintr 0\n",
            );
            assert_eq!(cores.len(), 2);
            assert_eq!(cores[0].idle, 105);
            assert_eq!(parse_loadavg("0.50 1.25 2.00 1/100 123"), [0.5, 1.25, 2.0]);
            let (rx, tx) = parse_net_dev(
                "Inter-| Receive | Transmit\n face |bytes packets\n    lo: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n  eth0: 3000 1 0 0 0 0 0 0 4000 1 0 0 0 0 0 0\n",
            );
            assert_eq!((rx, tx), (3000, 4000));
        }

        #[test]
        fn parses_meminfo_values() {
            let info = parse_meminfo(
                "MemTotal:       1024 kB\nMemAvailable:    256 kB\nSwapTotal:       128 kB\nSwapFree:        64 kB\n",
            );
            assert_eq!(info.get("MemTotal"), Some(&(1024 * 1024)));
            assert_eq!(info.get("MemAvailable"), Some(&(256 * 1024)));
            assert_eq!(info.get("SwapTotal"), Some(&(128 * 1024)));
            assert_eq!(info.get("SwapFree"), Some(&(64 * 1024)));
        }
    }
}
