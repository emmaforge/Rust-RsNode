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

/// Seconds since process start (metrics `uptime`). On Linux the
/// start instant is derived from /proc (boot time + process
/// start ticks) so the first call does not reset the clock;
/// elsewhere it falls back to first-call time.
pub fn process_uptime_secs() -> u64 {
    #[cfg(target_os = "linux")]
    if let Some(start_unix) = linux_process_start_unix() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(start_unix);
        return now.saturating_sub(start_unix);
    }
    PROCESS_START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

#[cfg(target_os = "linux")]
fn linux_process_start_unix() -> Option<u64> {
    static START: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *START.get_or_init(|| {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        // Field 22 (starttime, clock ticks since boot); comm in
        // parens may contain spaces/parens, so split after the
        // last ')'. Tokens after comm start at field 3.
        let after_comm = stat.rsplit_once(')')?.1;
        let start_ticks: u64 = after_comm.split_whitespace().nth(19)?.parse().ok()?;
        let proc_stat = std::fs::read_to_string("/proc/stat").ok()?;
        let boot_unix: u64 = proc_stat
            .lines()
            .find_map(|line| line.strip_prefix("btime "))?
            .trim()
            .parse()
            .ok()?;
        let ticks_per_sec = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let ticks_per_sec = if ticks_per_sec > 0 {
            ticks_per_sec as u64
        } else {
            100
        };
        Some(boot_unix + start_ticks / ticks_per_sec)
    })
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

    fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub fn collect_status_and_host() -> (StatusPayload, HostMetrics) {
        static CACHE: OnceLock<Mutex<Option<(std::time::Instant, StatusPayload, HostMetrics)>>> =
            OnceLock::new();
        static COLLECTING: OnceLock<Mutex<()>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(None));
        {
            let cached = lock(cache);
            if let Some((at, status, host)) = cached.as_ref()
                && at.elapsed() < std::time::Duration::from_secs(2)
            {
                return (status.clone(), host.clone());
            }
        }
        // Single-flight: one collector samples; concurrent
        // callers serve the stale cache instead of duplicating
        // /proc reads and splitting sampler deltas. With no
        // cache yet they wait for the first sample.
        let collecting = COLLECTING.get_or_init(|| Mutex::new(()));
        let _collect_guard = match collecting.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                let cached = lock(cache);
                if let Some((_, status, host)) = cached.as_ref() {
                    return (status.clone(), host.clone());
                }
                drop(cached);
                lock(collecting)
            }
        };
        {
            let cached = lock(cache);
            if let Some((at, status, host)) = cached.as_ref()
                && at.elapsed() < std::time::Duration::from_secs(2)
            {
                return (status.clone(), host.clone());
            }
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
        *lock(cache) = Some((std::time::Instant::now(), status.clone(), host.clone()));
        (status, host)
    }

    fn cpu_usage() -> f64 {
        let sampler = CPU_SAMPLER.get_or_init(|| Mutex::new(CpuSampler::default()));
        let mut sampler = lock(sampler);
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
                    meminfo
                        .get("MemFree")
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(meminfo.get("Buffers").copied().unwrap_or(0))
                        .saturating_add(meminfo.get("Cached").copied().unwrap_or(0)),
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
        // df-style used: total - f_bfree. f_bavail excludes
        // root-reserved blocks, counting them as used.
        let free = stats.f_bfree.saturating_mul(block_size);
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
        static SAMPLER: OnceLock<Mutex<std::collections::HashMap<usize, CpuSample>>> =
            OnceLock::new();
        let contents = match fs::read_to_string("/proc/stat") {
            Ok(contents) => contents,
            Err(_) => return Vec::new(),
        };
        // Align by core id, not position: CPU hotplug/offline
        // shifting indices would diff one core against another.
        let samples = parse_proc_stat_per_core(&contents);
        let sampler = SAMPLER.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
        let mut previous = lock(sampler);
        let usage = samples
            .iter()
            .map(|(core, sample)| match previous.get(core) {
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
        *previous = samples.into_iter().collect();
        usage
    }

    fn parse_proc_stat_per_core(contents: &str) -> Vec<(usize, CpuSample)> {
        contents
            .lines()
            .filter_map(|line| {
                let rest = line.strip_prefix("cpu")?;
                let (id, _) = rest.split_once(char::is_whitespace)?;
                let id: usize = id.parse().ok()?;
                Some((id, parse_cpu_line(line)?))
            })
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
            total: fields
                .iter()
                .fold(0u64, |sum, field| sum.saturating_add(*field)),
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
        type NetSampler = Mutex<
            Option<(
                std::time::Instant,
                std::collections::HashMap<String, (u64, u64)>,
            )>,
        >;
        static SAMPLER: OnceLock<NetSampler> = OnceLock::new();
        let contents = match fs::read_to_string("/proc/net/dev") {
            Ok(contents) => contents,
            Err(_) => return NetSpeedStat::default(),
        };
        // Per-interface deltas: an interface appearing or
        // disappearing must not spike/zero the aggregate (its
        // counters are not comparable across the change).
        let current: std::collections::HashMap<String, (u64, u64)> =
            parse_net_dev_ifaces(&contents)
                .into_iter()
                .map(|(name, rx, tx)| (name, (rx, tx)))
                .collect();
        let sampler = SAMPLER.get_or_init(|| Mutex::new(None));
        let mut previous = lock(sampler);
        let now = std::time::Instant::now();
        match previous.replace((now, current.clone())) {
            Some((at, prev)) => {
                let elapsed = now.saturating_duration_since(at).as_secs_f64();
                if elapsed <= 0.0 {
                    return NetSpeedStat::default();
                }
                let (mut rx_delta, mut tx_delta) = (0u64, 0u64);
                for (iface, (rx, tx)) in &current {
                    if let Some((prev_rx, prev_tx)) = prev.get(iface) {
                        rx_delta = rx_delta.saturating_add(rx.saturating_sub(*prev_rx));
                        tx_delta = tx_delta.saturating_add(tx.saturating_sub(*prev_tx));
                    }
                }
                NetSpeedStat {
                    in_speed: rx_delta as f64 / elapsed,
                    out_speed: tx_delta as f64 / elapsed,
                }
            }
            None => NetSpeedStat::default(),
        }
    }

    /// Rx/tx bytes per non-loopback interface.
    fn parse_net_dev_ifaces(contents: &str) -> Vec<(String, u64, u64)> {
        let mut ifaces = Vec::new();
        for line in contents.lines() {
            let Some((iface, rest)) = line.split_once(':') else {
                continue;
            };
            let iface = iface.trim();
            if iface == "lo" || is_virtual_iface(iface) {
                continue;
            }
            let fields: Vec<&str> = rest.split_whitespace().collect();
            if fields.len() < 16 {
                continue;
            }
            ifaces.push((
                iface.to_string(),
                fields[0].parse::<u64>().unwrap_or(0),
                fields[8].parse::<u64>().unwrap_or(0),
            ));
        }
        ifaces
    }

    /// Container/virtual interfaces whose counters duplicate
    /// the physical interface's traffic (docker bridge + veth
    /// pairs count the same bytes again).
    fn is_virtual_iface(iface: &str) -> bool {
        iface == "docker0"
            || iface.starts_with("veth")
            || iface.starts_with("br-")
            || iface.starts_with("virbr")
            || iface.starts_with("cni")
            || iface.starts_with("flannel")
            || iface.starts_with("kube")
            || iface.starts_with("cali")
    }

    /// Sum rx/tx bytes over non-loopback interfaces.
    #[cfg(test)]
    fn parse_net_dev(contents: &str) -> (u64, u64) {
        parse_net_dev_ifaces(contents).into_iter().fold(
            (0u64, 0u64),
            |(rx, tx), (_, iface_rx, iface_tx)| {
                (rx.saturating_add(iface_rx), tx.saturating_add(iface_tx))
            },
        )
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
            assert_eq!(cores[0].0, 0);
            assert_eq!(cores[0].1.idle, 105);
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
