//! Linux read-only measurements. Never substitutes zero for unavailable mandatory data.
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString},
    fs, io,
    path::Path,
};

fn invalid(detail: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}
fn number(s: &str) -> io::Result<u64> {
    s.parse().map_err(|_| invalid("invalid numeric counter"))
}
fn sysconf(key: libc::c_int) -> io::Result<u64> {
    // SAFETY: sysconf takes an integer selector and returns a scalar.
    let value = unsafe { libc::sysconf(key) };
    if value <= 0 {
        Err(invalid("sysconf unavailable"))
    } else {
        Ok(value as u64)
    }
}
fn read(path: &str) -> io::Result<String> {
    fs::read_to_string(path)
}
fn percent(used: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (1000.0 * used as f64 / total as f64).round() / 10.0
    }
}

#[derive(Debug, Serialize)]
pub struct CpuSeconds {
    pub user: f64,
    pub nice: f64,
    pub system: f64,
    pub idle: f64,
    pub iowait: f64,
    pub irq: f64,
    pub softirq: f64,
    pub steal: f64,
    pub guest: f64,
    pub guest_nice: f64,
}
pub fn parse_stat(stat: &str, hz: u64) -> io::Result<(CpuSeconds, usize, u64)> {
    if hz == 0 {
        return Err(invalid("zero clock ticks"));
    }
    let mut cpu = None;
    let mut count = 0;
    let mut boot = None;
    for line in stat.lines() {
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("cpu") => {
                let raw = fields.map(number).collect::<io::Result<Vec<_>>>()?;
                if raw.len() < 4 {
                    return Err(invalid("short aggregate CPU counters"));
                }
                let n = |i| raw.get(i).copied().unwrap_or(0) as f64 / hz as f64;
                cpu = Some(CpuSeconds {
                    user: n(0),
                    nice: n(1),
                    system: n(2),
                    idle: n(3),
                    iowait: n(4),
                    irq: n(5),
                    softirq: n(6),
                    steal: n(7),
                    guest: n(8),
                    guest_nice: n(9),
                });
            }
            Some("btime") => {
                boot = Some(number(
                    fields.next().ok_or_else(|| invalid("missing btime"))?,
                )?)
            }
            Some(name)
                if name
                    .strip_prefix("cpu")
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())) =>
            {
                count += 1
            }
            _ => {}
        }
    }
    if count == 0 {
        return Err(invalid("no logical CPU counters"));
    }
    Ok((
        cpu.ok_or_else(|| invalid("missing CPU counters"))?,
        count,
        boot.ok_or_else(|| invalid("missing boot time"))?,
    ))
}

#[derive(Debug, Serialize)]
pub struct Memory {
    pub total: u64,
    pub available: u64,
    pub percent: f64,
    pub used: u64,
    pub free: u64,
    pub active: u64,
    pub inactive: u64,
    pub buffers: u64,
    pub cached: u64,
    pub shared: u64,
    pub slab: u64,
}
#[derive(Debug, Serialize)]
pub struct Swap {
    pub total: u64,
    pub used: u64,
    pub free: u64,
    pub percent: f64,
    pub sin: u64,
    pub sout: u64,
}
pub fn parse_memory(mem: &str, vm: &str, page_size: u64) -> io::Result<(Memory, Swap)> {
    if page_size == 0 {
        return Err(invalid("zero page size"));
    }
    let mut m = BTreeMap::new();
    for line in mem.lines() {
        if let Some((key, rest)) = line.split_once(':') {
            let mut f = rest.split_whitespace();
            if let (Some(v), Some("kB")) = (f.next(), f.next()) {
                m.insert(
                    key,
                    number(v)?
                        .checked_mul(1024)
                        .ok_or_else(|| invalid("memory overflow"))?,
                );
            }
        }
    }
    let required = |key: &str| {
        m.get(key)
            .copied()
            .ok_or_else(|| invalid("missing mandatory meminfo field"))
    };
    let optional = |key: &str| m.get(key).copied().unwrap_or(0);
    let total = required("MemTotal")?;
    let free = required("MemFree")?;
    let available = required("MemAvailable")?;
    let buffers = required("Buffers")?;
    let cached = required("Cached")?
        .checked_add(optional("SReclaimable"))
        .ok_or_else(|| invalid("cache overflow"))?;
    let st = required("SwapTotal")?;
    let sf = required("SwapFree")?;
    if total == 0 || free > total || available > total || sf > st {
        return Err(invalid("inconsistent memory totals"));
    }
    let mut counters = BTreeMap::new();
    for line in vm.lines() {
        let mut f = line.split_whitespace();
        if let Some(key @ ("pswpin" | "pswpout")) = f.next() {
            counters.insert(
                key,
                number(f.next().ok_or_else(|| invalid("missing swap counter"))?)?
                    .checked_mul(page_size)
                    .ok_or_else(|| invalid("swap counter overflow"))?,
            );
        }
    }
    let counter = |key: &str| {
        counters
            .get(key)
            .copied()
            .ok_or_else(|| invalid("missing swap counter"))
    };
    Ok((
        Memory {
            total,
            available,
            percent: percent(total - available, total),
            used: total
                .saturating_sub(free)
                .saturating_sub(buffers)
                .saturating_sub(cached),
            free,
            active: optional("Active"),
            inactive: optional("Inactive"),
            buffers,
            cached,
            shared: optional("Shmem"),
            slab: optional("Slab"),
        },
        Swap {
            total: st,
            used: st - sf,
            free: sf,
            percent: percent(st - sf, st),
            sin: counter("pswpin")?,
            sout: counter("pswpout")?,
        },
    ))
}

pub fn decode_mount(input: &str) -> io::Result<String> {
    let mut out = Vec::new();
    let mut b = input.bytes();
    while let Some(c) = b.next() {
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let code = [b.next(), b.next(), b.next()];
        out.push(match code {
            [Some(b'0'), Some(b'4'), Some(b'0')] => b' ',
            [Some(b'0'), Some(b'1'), Some(b'1')] => b'\t',
            [Some(b'0'), Some(b'1'), Some(b'2')] => b'\n',
            [Some(b'1'), Some(b'3'), Some(b'4')] => b'\\',
            _ => return Err(invalid("invalid mount escape")),
        });
    }
    String::from_utf8(out).map_err(|_| invalid("invalid mount UTF-8"))
}
#[derive(Debug, Serialize)]
pub struct Disk {
    pub path: String,
    #[serde(rename = "type")]
    pub fs_type: String,
    pub total: u64,
    pub used: u64,
    pub free: u64,
    pub percent: f64,
}
#[allow(clippy::unnecessary_cast)] // statvfs field widths vary by Linux architecture.
fn disk(path: String, fs_type: String) -> io::Result<Disk> {
    let c = CString::new(path.as_bytes()).map_err(|_| invalid("mount contains NUL"))?;
    let mut v = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: valid C string and writable struct; initialized only on success.
    if unsafe { libc::statvfs(c.as_ptr(), v.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let v = unsafe { v.assume_init() };
    let bytes = |n: u64| {
        n.checked_mul(v.f_frsize as u64)
            .ok_or_else(|| invalid("disk byte overflow"))
    };
    let total = bytes(v.f_blocks as u64)?;
    let used = total.saturating_sub(bytes(v.f_bfree as u64)?);
    let free = bytes(v.f_bavail as u64)?;
    Ok(Disk {
        path,
        fs_type,
        total,
        used,
        free,
        percent: percent(used, used.saturating_add(free)),
    })
}
fn disks() -> io::Result<Vec<Disk>> {
    let physical: BTreeSet<_> = read("/proc/filesystems")?
        .lines()
        .filter_map(|l| {
            let fields: Vec<_> = l.split_whitespace().collect();
            match fields.as_slice() {
                [kind] => Some((*kind).to_owned()),
                ["nodev", kind]
                    if matches!(
                        *kind,
                        "zfs" | "fuse.sshfs" | "fuse.glusterfs" | "nfs" | "nfs4" | "cifs"
                    ) =>
                {
                    Some((*kind).to_owned())
                }
                _ => None,
            }
        })
        .collect();
    let mut out = Vec::new();
    for line in read("/proc/self/mounts")?.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() >= 3 && physical.contains(f[2]) {
            if let Ok(path) = decode_mount(f[1]) {
                if let Ok(v) = disk(path, f[2].to_owned()) {
                    out.push(v);
                }
            }
        }
    }
    Ok(out)
}
#[derive(Debug, Serialize)]
pub struct Temperature {
    pub label: String,
    pub current: f64,
    pub high: Option<f64>,
    pub critical: Option<f64>,
}
fn text(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}
fn temp(path: &Path) -> Option<f64> {
    text(path)?.parse::<i64>().ok().map(|v| v as f64 / 1000.0)
}
fn temperatures() -> BTreeMap<String, Vec<Temperature>> {
    let mut out: BTreeMap<String, Vec<Temperature>> = BTreeMap::new();
    if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = text(&p.join("name")) else {
                continue;
            };
            if let Ok(files) = fs::read_dir(&p) {
                for file in files.flatten() {
                    let n = file.file_name();
                    let Some(n) = n.to_str() else {
                        continue;
                    };
                    let Some(prefix) = n.strip_suffix("_input") else {
                        continue;
                    };
                    if !prefix.starts_with("temp") {
                        continue;
                    }
                    if let Some(current) = temp(&file.path()) {
                        out.entry(name.clone()).or_default().push(Temperature {
                            label: text(&p.join(format!("{prefix}_label"))).unwrap_or_default(),
                            current,
                            high: temp(&p.join(format!("{prefix}_max"))),
                            critical: temp(&p.join(format!("{prefix}_crit"))),
                        });
                    }
                }
            }
        }
    }
    out
}
fn uname() -> io::Result<(String, String, String)> {
    let mut u = std::mem::MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: uname fills the struct on success; POSIX fields are NUL-terminated.
    if unsafe { libc::uname(u.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let u = unsafe { u.assume_init() };
    let s = |p: *const libc::c_char| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    Ok((
        s(u.nodename.as_ptr()),
        s(u.release.as_ptr()),
        s(u.machine.as_ptr()),
    ))
}
#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub status: &'static str,
    pub kernel: String,
    pub boot_time: u64,
    pub cpu_count: usize,
    pub load: [f64; 3],
    pub cpu_seconds: CpuSeconds,
    pub memory: Memory,
    pub swap: Swap,
    pub disks: Vec<Disk>,
    pub temperatures: BTreeMap<String, Vec<Temperature>>,
    pub session: BTreeMap<&'static str, Option<String>>,
}
pub fn snapshot() -> io::Result<Snapshot> {
    let (_, kernel, _) = uname()?;
    let (cpu_seconds, cpu_count, boot_time) =
        parse_stat(&read("/proc/stat")?, sysconf(libc::_SC_CLK_TCK)?)?;
    let (memory, swap) = parse_memory(
        &read("/proc/meminfo")?,
        &read("/proc/vmstat")?,
        sysconf(libc::_SC_PAGESIZE)?,
    )?;
    let raw = read("/proc/loadavg")?;
    let mut load = [0.0; 3];
    let mut f = raw.split_whitespace();
    for v in &mut load {
        *v = f
            .next()
            .ok_or_else(|| invalid("short load average"))?
            .parse::<f64>()
            .map_err(|_| invalid("invalid load average"))?;
        if !v.is_finite() || *v < 0.0 {
            return Err(invalid("invalid load average"));
        }
    }
    let session = [
        "XDG_SESSION_ID",
        "XDG_SESSION_TYPE",
        "WAYLAND_DISPLAY",
        "HYPRLAND_INSTANCE_SIGNATURE",
    ]
    .into_iter()
    .map(|k| (k, std::env::var(k).ok()))
    .collect();
    Ok(Snapshot {
        status: "ok",
        kernel,
        boot_time,
        cpu_count,
        load,
        cpu_seconds,
        memory,
        swap,
        disks: disks()?,
        temperatures: temperatures(),
        session,
    })
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineStatus {
    pub hostname: String,
    pub platform: String,
    pub release: String,
    pub uptime_seconds: u64,
    pub total_memory_bytes: u64,
    pub free_memory_bytes: u64,
    pub configured_root: String,
}
impl MachineStatus {
    pub fn mcp_result(&self) -> serde_json::Result<Value> {
        Ok(json!({"content":[{"type":"text","text":serde_json::to_string_pretty(self)?}]}))
    }
}
pub fn machine_status(configured_root: String) -> io::Result<MachineStatus> {
    let (hostname, release, arch) = uname()?;
    let arch = match arch.as_str() {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "i686" | "i386" => "ia32",
        other => other,
    };
    let raw = read("/proc/uptime")?;
    let uptime_seconds = number(
        raw.split_whitespace()
            .next()
            .and_then(|s| s.split('.').next())
            .ok_or_else(|| invalid("missing uptime"))?,
    )?;
    let mem = read("/proc/meminfo")?;
    let read_mem = |key: &str| -> io::Result<u64> {
        let line = mem
            .lines()
            .find(|s| s.split_once(':').is_some_and(|(k, _)| k == key))
            .ok_or_else(|| invalid("missing memory field"))?;
        let mut f = line.split_whitespace();
        f.next();
        let n = number(f.next().ok_or_else(|| invalid("missing memory counter"))?)?;
        if f.next() != Some("kB") {
            return Err(invalid("invalid memory units"));
        }
        n.checked_mul(1024)
            .ok_or_else(|| invalid("memory overflow"))
    };
    Ok(MachineStatus {
        hostname,
        platform: format!("linux {arch}"),
        release,
        uptime_seconds,
        total_memory_bytes: read_mem("MemTotal")?,
        free_memory_bytes: read_mem("MemFree")?,
        configured_root,
    })
}
