//! Runtime tuning knobs loaded from `\EFI\stela\tuning.cfg`.
//!
//! Whitelisted values only. Unknown keys are ignored.
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const FILE_NAME: &str = "tuning.cfg";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// Probe GPU ACPI (_DSM/_DOD/JT/NVOP) for backlight/panel info.
    /// Disable on desktops to avoid long ACPI DSM timeouts (default: true).
    pub gpu_acpi_probe: bool,
    pub gpu_acpi_timeout_ms: u32,
    pub net_rx_poll_active_ms: u64,
    pub net_rx_poll_idle_ms: u64,
    pub net_rx_poll_partial_ms: u64,
    pub net_rx_burst_max: usize,
    pub net_tx_nudge_ms: u64,
    pub audio_target_lead_ms: u32,
    pub audio_max_lead_ms: u32,
    pub audio_max_pending_frames: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            gpu_acpi_probe: true,
            gpu_acpi_timeout_ms: 2_000,
            net_rx_poll_active_ms: 1,
            net_rx_poll_idle_ms: 6,
            net_rx_poll_partial_ms: 3,
            net_rx_burst_max: 96,
            net_tx_nudge_ms: 2,
            audio_target_lead_ms: 64,
            audio_max_lead_ms: 192,
            audio_max_pending_frames: 96,
        }
    }
}

static GPU_ACPI_PROBE: AtomicU32 = AtomicU32::new(1);
static GPU_ACPI_TIMEOUT_MS: AtomicU32 = AtomicU32::new(2_000);
static NET_RX_POLL_ACTIVE_MS: AtomicU64 = AtomicU64::new(1);
static NET_RX_POLL_IDLE_MS: AtomicU64 = AtomicU64::new(6);
static NET_RX_POLL_PARTIAL_MS: AtomicU64 = AtomicU64::new(3);
static NET_RX_BURST_MAX: AtomicUsize = AtomicUsize::new(96);
static NET_TX_NUDGE_MS: AtomicU64 = AtomicU64::new(2);
static AUDIO_TARGET_LEAD_MS: AtomicU32 = AtomicU32::new(64);
static AUDIO_MAX_LEAD_MS: AtomicU32 = AtomicU32::new(192);
static AUDIO_MAX_PENDING_FRAMES: AtomicUsize = AtomicUsize::new(96);

impl Tuning {
    pub fn parse(text: &str) -> Self {
        let mut t = Self::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            match key {
                "gpu_acpi_probe" => {
                    if let Ok(v) = value.parse::<u32>() {
                        t.gpu_acpi_probe = v != 0;
                    } else if value == "true" || value == "1" {
                        t.gpu_acpi_probe = true;
                    } else if value == "false" || value == "0" {
                        t.gpu_acpi_probe = false;
                    }
                }
                "gpu_acpi_timeout_ms" => {
                    if let Ok(v) = value.parse::<u32>() {
                        t.gpu_acpi_timeout_ms = v.clamp(100, 10_000);
                    }
                }
                "net_rx_poll_active_ms" => {
                    if let Ok(v) = value.parse::<u64>() {
                        t.net_rx_poll_active_ms = v.clamp(1, 100);
                    }
                }
                "net_rx_poll_idle_ms" => {
                    if let Ok(v) = value.parse::<u64>() {
                        t.net_rx_poll_idle_ms = v.clamp(1, 100);
                    }
                }
                "net_rx_poll_partial_ms" => {
                    if let Ok(v) = value.parse::<u64>() {
                        t.net_rx_poll_partial_ms = v.clamp(1, 100);
                    }
                }
                "net_rx_burst_max" => {
                    if let Ok(v) = value.parse::<usize>() {
                        t.net_rx_burst_max = v.clamp(8, 256);
                    }
                }
                "net_tx_nudge_ms" => {
                    if let Ok(v) = value.parse::<u64>() {
                        t.net_tx_nudge_ms = v.clamp(1, 100);
                    }
                }
                "audio_target_lead_ms" => {
                    if let Ok(v) = value.parse::<u32>() {
                        t.audio_target_lead_ms = v.clamp(16, 500);
                    }
                }
                "audio_max_lead_ms" => {
                    if let Ok(v) = value.parse::<u32>() {
                        t.audio_max_lead_ms = v.clamp(32, 1000);
                    }
                }
                "audio_max_pending_frames" => {
                    if let Ok(v) = value.parse::<usize>() {
                        t.audio_max_pending_frames = v.clamp(8, 512);
                    }
                }
                _ => {}
            }
        }
        if t.audio_max_lead_ms < t.audio_target_lead_ms {
            t.audio_max_lead_ms = t.audio_target_lead_ms;
        }
        t
    }

    pub fn apply_global(&self) {
        GPU_ACPI_PROBE.store(if self.gpu_acpi_probe { 1 } else { 0 }, Ordering::Relaxed);
        GPU_ACPI_TIMEOUT_MS.store(self.gpu_acpi_timeout_ms, Ordering::Relaxed);
        NET_RX_POLL_ACTIVE_MS.store(self.net_rx_poll_active_ms, Ordering::Relaxed);
        NET_RX_POLL_IDLE_MS.store(self.net_rx_poll_idle_ms, Ordering::Relaxed);
        NET_RX_POLL_PARTIAL_MS.store(self.net_rx_poll_partial_ms, Ordering::Relaxed);
        NET_RX_BURST_MAX.store(self.net_rx_burst_max, Ordering::Relaxed);
        NET_TX_NUDGE_MS.store(self.net_tx_nudge_ms, Ordering::Relaxed);
        AUDIO_TARGET_LEAD_MS.store(self.audio_target_lead_ms, Ordering::Relaxed);
        AUDIO_MAX_LEAD_MS.store(self.audio_max_lead_ms, Ordering::Relaxed);
        AUDIO_MAX_PENDING_FRAMES.store(self.audio_max_pending_frames, Ordering::Relaxed);
    }

    pub fn from_global() -> Self {
        Self {
            gpu_acpi_probe: GPU_ACPI_PROBE.load(Ordering::Relaxed) != 0,
            gpu_acpi_timeout_ms: GPU_ACPI_TIMEOUT_MS.load(Ordering::Relaxed),
            net_rx_poll_active_ms: NET_RX_POLL_ACTIVE_MS.load(Ordering::Relaxed),
            net_rx_poll_idle_ms: NET_RX_POLL_IDLE_MS.load(Ordering::Relaxed),
            net_rx_poll_partial_ms: NET_RX_POLL_PARTIAL_MS.load(Ordering::Relaxed),
            net_rx_burst_max: NET_RX_BURST_MAX.load(Ordering::Relaxed),
            net_tx_nudge_ms: NET_TX_NUDGE_MS.load(Ordering::Relaxed),
            audio_target_lead_ms: AUDIO_TARGET_LEAD_MS.load(Ordering::Relaxed),
            audio_max_lead_ms: AUDIO_MAX_LEAD_MS.load(Ordering::Relaxed),
            audio_max_pending_frames: AUDIO_MAX_PENDING_FRAMES.load(Ordering::Relaxed),
        }
    }

    pub fn to_string_pretty(&self) -> String {
        format!(
            "# Stela tuning (loaded at boot from \\EFI\\stela\\tuning.cfg)\n# Unknown keys are ignored. Delete file to restore defaults.\ngpu_acpi_probe={}\ngpu_acpi_timeout_ms={}\nnet_rx_poll_active_ms={}\nnet_rx_poll_idle_ms={}\nnet_rx_poll_partial_ms={}\nnet_rx_burst_max={}\nnet_tx_nudge_ms={}\naudio_target_lead_ms={}\naudio_max_lead_ms={}\naudio_max_pending_frames={}\n",
            if self.gpu_acpi_probe { 1 } else { 0 },
            self.gpu_acpi_timeout_ms,
            self.net_rx_poll_active_ms,
            self.net_rx_poll_idle_ms,
            self.net_rx_poll_partial_ms,
            self.net_rx_burst_max,
            self.net_tx_nudge_ms,
            self.audio_target_lead_ms,
            self.audio_max_lead_ms,
            self.audio_max_pending_frames,
        )
    }
}

pub fn gpu_acpi_probe() -> bool {
    GPU_ACPI_PROBE.load(Ordering::Relaxed) != 0
}
pub fn gpu_acpi_timeout_ms() -> u32 {
    GPU_ACPI_TIMEOUT_MS.load(Ordering::Relaxed)
}
pub fn net_rx_poll_active_ms() -> u64 {
    NET_RX_POLL_ACTIVE_MS.load(Ordering::Relaxed)
}
pub fn net_rx_poll_idle_ms() -> u64 {
    NET_RX_POLL_IDLE_MS.load(Ordering::Relaxed)
}
pub fn net_rx_poll_partial_ms() -> u64 {
    NET_RX_POLL_PARTIAL_MS.load(Ordering::Relaxed)
}
pub fn net_rx_burst_max() -> usize {
    NET_RX_BURST_MAX.load(Ordering::Relaxed)
}
pub fn net_tx_nudge_ms() -> u64 {
    NET_TX_NUDGE_MS.load(Ordering::Relaxed)
}
pub fn audio_target_lead_ms() -> u32 {
    AUDIO_TARGET_LEAD_MS.load(Ordering::Relaxed)
}
pub fn audio_max_lead_ms() -> u32 {
    AUDIO_MAX_LEAD_MS.load(Ordering::Relaxed)
}
pub fn audio_max_pending_frames() -> usize {
    AUDIO_MAX_PENDING_FRAMES.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_round_trip() {
        let t = Tuning::default();
        let parsed = Tuning::parse(&t.to_string_pretty());
        assert_eq!(parsed, t);
    }
    #[test]
    fn clamps_and_ignores_unknown() {
        let t = Tuning::parse(
            "gpu_acpi_timeout_ms=1\nnet_rx_poll_active_ms=999\nunknown=42\naudio_max_lead_ms=10\n",
        );
        assert_eq!(t.gpu_acpi_timeout_ms, 100);
        assert_eq!(t.net_rx_poll_active_ms, 100);
        assert_eq!(t.audio_max_lead_ms, t.audio_target_lead_ms);
    }
}
