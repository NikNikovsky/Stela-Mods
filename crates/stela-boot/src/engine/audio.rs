//! Live host playback bridge behind the guest's virtual USB Audio Class 2.0
//! speaker (`stela_soc::usb::audio`).
//!
//! A USB audio device that was plugged in when the boot started plays the
//! guest's sound first, the way plugged-in headphones take over a PC's
//! sound: the first device with a playback format that starts at 48 kHz
//! wins, stereo formats before others. Otherwise this picks the first
//! discovered native HDA controller with a usable analog output route
//! (preferring a physically plugged-in jack when jack sense is available,
//! falling back to firmware Line-Out / Speaker ordering and minimal
//! transport-only codecs such as QEMU's `hda-duplex`).
//!
//! During each host service turn, the guest's waiting stereo 48 kHz frames
//! move behind those still pending, under the devices' lock. Everything that
//! touches the host drivers runs under `RestoreRoot::try_enter`, so audio
//! never stalls other cores waiting for the host drivers' lock: a turn that
//! finds that lock taken keeps its frames pending for the next turn.
//!
//! For HD Audio the frames are converted to 16-bit signed little-endian PCM
//! and written ahead of the hardware LPIB playback cursor. Already-played
//! bytes are scrubbed back to zero behind LPIB so short sounds never loop on
//! the next cyclic lap.
//!
//! For a USB device the frames are converted to its format and queued behind
//! the PCM its isochronous packets have not taken yet. Silence tops that
//! queue up to [`USB_LEAD_FRAMES`] while the guest is quiet, since the class
//! driver ends a continuous stream that runs dry. A stream that ends (an
//! underrun, a USB error or no progress) starts again on the next turn; a
//! device that cannot start again (unplugged, or given up on) hands the
//! guest's sound to the first HD Audio output that starts, and only with
//! none does the bridge stop for the boot.
use super::{output, storage::RestoreRoot};
use alloc::{string::String, vec, vec::Vec};
use stela_boot_core::audio_bridge::{
    self, CHANNELS, FRAME_BYTES, RATE, RingBridge, USB_LEAD_FRAMES,
};
use stela_drivers::{
    Clock,
    audio::Direction,
    probe::native::hda::{Host as HdaHost, PlaybackInfo},
    usb::audio::{Error as UsbError, UsbAudio},
};
use stela_soc::machine::{AppleDevices, UsbAudioStatus};

/// Most stereo frames pending between the guest's speaker and the host.
fn pending_frames() -> usize {
    stela_boot_core::tuning::audio_max_pending_frames().max(8)
}

fn target_lead_bytes() -> usize {
    (stela_boot_core::tuning::audio_target_lead_ms() as usize) * 192
}

fn max_lead_bytes() -> usize {
    (stela_boot_core::tuning::audio_max_lead_ms() as usize) * 192
}

/// Static silence slice used to scrub played DMA regions without heap allocation.
static ZERO_CHUNK: [u8; 4096] = [0u8; 4096];

/// Stream ends and restarts logged one by one; after them, every hundredth.
const USB_EVENTS_LOGGED: u64 = 3;

pub struct HostAudio {
    sink: Sink,
    unused_hda: Vec<HdaHost>,
    unused_usb: Vec<UsbAudio>,
    location: String,
    root: u64,
    clock: Clock,
    failed: bool,
    last_bits: u8,
    last_muted: bool,
    last_volume: i16,
    reported_written: u64,
    /// Guest frames taken and not yet written to the host: a turn that found
    /// the host drivers' lock taken keeps them for the next.
    frames: Vec<[i32; CHANNELS]>,
    pending: usize,
    status: Option<UsbAudioStatus>,
    pcm_scratch: Vec<u8>,
}

/// Where the guest's sound plays. One `Sink` lives for the whole boot, so
/// the USB variant's size costs nothing: boxing it would only add an
/// allocation.
#[allow(clippy::large_enum_variant)]
enum Sink {
    /// The PC's HD Audio analog output: a cyclic DMA ring behind LPIB.
    Hda {
        host: Option<HdaHost>,
        #[allow(dead_code)]
        info: PlaybackInfo,
        bridge: RingBridge,
    },
    /// A USB audio device's continuous isochronous playback stream.
    Usb(UsbSink),
}

struct UsbSink {
    device: Option<UsbAudio>,
    /// The playback format's index in the device's binding.
    format: usize,
    channels: usize,
    subslot: usize,
    /// The stream is not running and starts on the next turn.
    restart: bool,
    /// The stream has run once, so its next start is a restart.
    ran: bool,
    ends: u64,
    restarts: u64,
    written_bytes: u64,
    silence_bytes: u64,
    dropped_bytes: u64,
    /// Zeroed PCM for topping the queue up: `USB_LEAD_FRAMES` frames.
    silence: Vec<u8>,
}

impl Drop for HostAudio {
    fn drop(&mut self) {
        let unused_hda = core::mem::take(&mut self.unused_hda);
        let unused_usb = core::mem::take(&mut self.unused_usb);
        let root = self.root;
        let sink = &mut self.sink;
        super::network::in_loader_root(root, || {
            match sink {
                Sink::Hda { host, .. } => {
                    let mut host = host.take();
                    if let Some(host) = host.as_mut() {
                        let _ = host.stop_playback();
                    }
                    // Keep HDA controller DMA/MMIO owners alive for the boot just as
                    // storage.rs retains other native device owners.
                    if let Some(host) = host {
                        core::mem::forget(host);
                    }
                }
                Sink::Usb(usb) => {
                    if let Some(mut device) = usb.device.take() {
                        let _ = device.stop_playback();
                        // Its packets' DMA stays the device's for the boot.
                        core::mem::forget(device);
                    }
                }
            }
            Vec::leak(unused_hda);
            Vec::leak(unused_usb);
        });
    }
}

impl HostAudio {
    /// Start live 48 kHz playback: on the first USB audio device with a
    /// playback format that starts, else as 16-bit stereo analog playback on
    /// the first discovered HDA controller that exposes a usable analog
    /// output route.
    ///
    /// Must be called inside the loader's identity root (during `storage::open`).
    pub fn first(hosts: Vec<HdaHost>, usb: Vec<UsbAudio>, root: u64, clock: Clock) -> Option<Self> {
        let (usb_sink, unused_usb) = start_usb(usb);
        if let Some((sink, location)) = usb_sink {
            for host in &hosts {
                output::arguments(format_args!(
                    "HOST AUDIO unused {}: the guest's sound goes to the USB audio device\n",
                    host.location
                ));
            }
            let frame_bytes = sink.channels * sink.subslot;
            return Some(Self::new(
                Sink::Usb(sink),
                location,
                hosts,
                unused_usb,
                root,
                clock,
                frame_bytes,
            ));
        }
        let (active, unused) = start_hda(hosts);
        let Some((host, info)) = active else {
            output::arguments(format_args!(
                "HOST AUDIO no output for the guest's Stela USB Audio: {}\n",
                if unused.is_empty() {
                    "no HD Audio controller started (see HOST DEVICE FAILED)"
                } else {
                    "no started HD Audio controller could play"
                }
            ));
            Vec::leak(unused);
            Vec::leak(unused_usb);
            return None;
        };
        let location = host.location.clone();
        let bridge =
            RingBridge::new_with_max(info.ring_bytes, target_lead_bytes(), max_lead_bytes());
        Some(Self::new(
            Sink::Hda {
                host: Some(host),
                info,
                bridge,
            },
            location,
            unused,
            unused_usb,
            root,
            clock,
            FRAME_BYTES,
        ))
    }

    fn new(
        sink: Sink,
        location: String,
        unused_hda: Vec<HdaHost>,
        unused_usb: Vec<UsbAudio>,
        root: u64,
        clock: Clock,
        frame_bytes: usize,
    ) -> Self {
        Self {
            sink,
            unused_hda,
            unused_usb,
            location,
            root,
            clock,
            failed: false,
            last_bits: 0,
            last_muted: false,
            last_volume: 0,
            reported_written: 0,
            frames: vec![[0; CHANNELS]; pending_frames()],
            pending: 0,
            status: None,
            pcm_scratch: vec![0u8; pending_frames() * frame_bytes],
        }
    }

    /// Moves the guest speaker's waiting frames behind those still pending,
    /// with its status, under the devices' lock.
    pub fn take(&mut self, devices: &mut AppleDevices) {
        let pending = self.pending;
        self.pending += devices.audio_take(&mut self.frames[pending..]);
        self.status = devices.audio_status();
    }

    /// Pump the pending guest PCM frames into the host's output. For HD
    /// Audio: into the live cyclic playback ring, scrubbing already-played
    /// bytes back to silence behind hardware LPIB. For USB: into the
    /// device's queue, topped up with silence, then its packets move. While
    /// another core holds the host drivers' lock, the frames stay pending.
    pub fn pump(&mut self) {
        if let Some(st) = self.status
            && (st.bits != self.last_bits
                || st.muted != self.last_muted
                || st.volume != self.last_volume)
        {
            self.last_bits = st.bits;
            self.last_muted = st.muted;
            self.last_volume = st.volume;
            output::arguments(format_args!(
                "GUEST AUDIO bits={} muted={} volume_256db={} received={} overflowed={} split={}\n",
                st.bits,
                st.muted,
                st.volume,
                st.counters.received,
                st.counters.overflowed,
                st.counters.split,
            ));
        }
        if self.failed {
            // The bridge stopped for the boot: the guest's frames go nowhere.
            self.pending = 0;
            return;
        }
        // SAFETY: the loader root `storage::open` captured maps the HDA BAR0
        // and coherent DMA ring, and the USB controllers' rings and packet
        // DMA, for the entire boot.
        let Some(_root) = (unsafe { RestoreRoot::try_enter(self.root) }) else {
            // Another core holds the host drivers: the frames stay pending.
            return;
        };
        match &mut self.sink {
            Sink::Hda { host, bridge, .. } => {
                let Some(host) = host.as_mut() else {
                    return;
                };
                let hw_status = match host.playback_status() {
                    Ok(status) => status,
                    Err(error) => {
                        return report_failure(&mut self.failed, &self.location, "status", error);
                    }
                };
                if !hw_status.running {
                    return report_failure(
                        &mut self.failed,
                        &self.location,
                        "stream stopped",
                        "running=false",
                    );
                }
                let now_us = self.clock.now_us();
                let scrub = bridge.advance_and_plan_scrub(hw_status.position_bytes, now_us);
                for seg in scrub.as_slice() {
                    let mut offset = seg.ring_offset;
                    let mut remaining = seg.len;
                    while remaining > 0 {
                        let chunk = remaining.min(ZERO_CHUNK.len());
                        if let Err(error) = host.write_playback(offset, &ZERO_CHUNK[..chunk]) {
                            return report_failure(
                                &mut self.failed,
                                &self.location,
                                "scrub",
                                error,
                            );
                        }
                        offset += chunk;
                        remaining -= chunk;
                    }
                }
                let pending = core::mem::take(&mut self.pending);
                if pending > 0 {
                    let pcm_len = audio_bridge::frames_to_s16le(
                        &self.frames[..pending],
                        &mut self.pcm_scratch,
                    );
                    let write = bridge.plan_write(pcm_len);
                    for seg in write.as_slice() {
                        let slice = &self.pcm_scratch[seg.src_offset..seg.src_offset + seg.len];
                        if let Err(error) = host.write_playback(seg.ring_offset, slice) {
                            return report_failure(
                                &mut self.failed,
                                &self.location,
                                "write",
                                error,
                            );
                        }
                    }
                }
            }
            Sink::Usb(usb) => {
                let pending = core::mem::take(&mut self.pending);
                if pump_usb(
                    usb,
                    &self.frames[..pending],
                    &mut self.pcm_scratch,
                    &self.location,
                ) {
                    // Still under the host drivers' root, as starting HD
                    // Audio playback needs.
                    self.fall_back_to_hda();
                }
            }
        }
    }

    /// The USB device stopped and could not start again (unplugged, or the
    /// class driver gave up on it): the guest's sound moves to the first
    /// HD Audio output that starts, the way a PC goes back to its speakers
    /// when headphones are pulled. With none, the bridge stops for the boot.
    ///
    /// Must run under the host drivers' root. The HD Audio stream's ring
    /// comes from the controller's own DMA memory, reserved when it was
    /// prepared, so starting it this late allocates nothing the guest owns.
    fn fall_back_to_hda(&mut self) {
        let (active, unused) = start_hda(core::mem::take(&mut self.unused_hda));
        self.unused_hda = unused;
        let Some((host, info)) = active else {
            output::arguments(format_args!(
                "HOST AUDIO no output left for the guest's Stela USB Audio: {} stopped \
                 and no HD Audio controller could play\n",
                self.location
            ));
            self.failed = true;
            return;
        };
        output::arguments(format_args!(
            "HOST AUDIO {} stopped: the guest's sound moves to {}\n",
            self.location, host.location
        ));
        self.location = host.location.clone();
        let bridge =
            RingBridge::new_with_max(info.ring_bytes, target_lead_bytes(), max_lead_bytes());
        let old = core::mem::replace(
            &mut self.sink,
            Sink::Hda {
                host: Some(host),
                info,
                bridge,
            },
        );
        if let Sink::Usb(mut usb) = old
            && let Some(mut device) = usb.device.take()
        {
            let _ = device.stop_playback();
            // Its packets' DMA stays the device's for the boot.
            core::mem::forget(device);
        }
        // The HD Audio counters start from zero.
        self.reported_written = 0;
        // A mono or 16-bit USB format's scratch can be smaller than the
        // HD Audio stereo 16-bit frames need.
        let needed = pending_frames() * FRAME_BYTES;
        if self.pcm_scratch.len() < needed {
            self.pcm_scratch.resize(needed, 0);
        }
    }

    /// Periodically log host playback counters once guest audio has streamed.
    pub fn report(&mut self) {
        match &self.sink {
            Sink::Hda { bridge, .. } => {
                let c = bridge.counters();
                if c.written_bytes > self.reported_written {
                    self.reported_written = c.written_bytes;
                    output::arguments(format_args!(
                        "HOST AUDIO {} written_bytes={} dropped_bytes={} underruns={} buffered={}\n",
                        self.location,
                        c.written_bytes,
                        c.dropped_bytes,
                        c.underruns,
                        bridge.buffered_bytes(),
                    ));
                }
            }
            Sink::Usb(usb) => {
                if usb.written_bytes > self.reported_written {
                    self.reported_written = usb.written_bytes;
                    let progress = usb
                        .device
                        .as_ref()
                        .map(|device| device.progress())
                        .unwrap_or_default();
                    output::arguments(format_args!(
                        "HOST AUDIO {} written_bytes={} silence_bytes={} dropped_bytes={} \
                         ends={} restarts={} played_frames={} packet_errors={}\n",
                        self.location,
                        usb.written_bytes,
                        usb.silence_bytes,
                        usb.dropped_bytes,
                        usb.ends,
                        usb.restarts,
                        progress.playback_frames,
                        progress.packet_errors,
                    ));
                }
            }
        }
    }

    /// Stop active playback DMA before machine shutdown or restart.
    pub fn stop(&mut self) {
        let root = self.root;
        match &mut self.sink {
            Sink::Hda {
                host: Some(host), ..
            } => {
                super::network::in_loader_root(root, || {
                    let _ = host.stop_playback();
                });
            }
            Sink::Usb(usb) => {
                if let Some(device) = usb.device.as_mut() {
                    super::network::in_loader_root(root, || {
                        let _ = device.stop_playback();
                    });
                }
                // A stopped USB stream must not start again on a later turn.
                self.failed = true;
            }
            Sink::Hda { host: None, .. } => {}
        }
    }
}

/// Starts 16-bit stereo analog playback on the first HD Audio controller
/// with a usable output route, logging the route it took or why each
/// controller was skipped. The others are returned unused.
fn start_hda(hosts: Vec<HdaHost>) -> (Option<(HdaHost, PlaybackInfo)>, Vec<HdaHost>) {
    let mut active: Option<(HdaHost, PlaybackInfo)> = None;
    let mut unused = Vec::new();
    for mut host in hosts {
        if active.is_some() {
            output::arguments(format_args!("HOST AUDIO unused {}\n", host.location));
            unused.push(host);
            continue;
        }
        match host.start_playback() {
            Ok(info) => {
                output::arguments(format_args!(
                    "HOST AUDIO guest uses {} codec={} pin={:#x} dac={:#x} device={:?} \
                     jack={} ring={} transport_only={}\n",
                    host.location,
                    info.codec,
                    info.pin,
                    info.converter,
                    info.device,
                    info.jack_detected,
                    info.ring_bytes,
                    info.transport_only,
                ));
                active = Some((host, info));
            }
            Err(error) => {
                output::arguments(format_args!(
                    "HOST AUDIO skipped {}: {error:?}\n",
                    host.location
                ));
                unused.push(host);
            }
        }
    }
    (active, unused)
}

/// Logs the bridge's first failure and stops it for the boot.
fn report_failure(failed: &mut bool, location: &str, what: &str, error: impl core::fmt::Debug) {
    if !*failed {
        output::arguments(format_args!(
            "HOST AUDIO FAILED {location} {what}: {error:?}\n"
        ));
        *failed = true;
    }
}

/// Picks the first USB audio device whose playback format starts at 48 kHz,
/// trying each device's formats best first, and stops that test start again
/// so the first service turn starts the stream fresh. Every other device
/// stays idle and is returned as unused.
fn start_usb(devices: Vec<UsbAudio>) -> (Option<(UsbSink, String)>, Vec<UsbAudio>) {
    let mut active = None;
    let mut unused = Vec::new();
    for mut device in devices {
        if active.is_some() {
            unused.push(device);
            continue;
        }
        let location = device.location();
        let formats = usb_formats(&device);
        if formats.is_empty() {
            output::arguments(format_args!(
                "HOST AUDIO USB {location} has no playback format the bridge feeds\n"
            ));
            unused.push(device);
            continue;
        }
        let mut started = None;
        for index in formats {
            let format = &device.binding().formats[index];
            let (channels, subslot) = (usize::from(format.channels), usize::from(format.subslot));
            let tried = start_usb_stream(&mut device, index, channels * subslot)
                .and_then(|()| device.stop_playback());
            match tried {
                Ok(()) => {
                    started = Some((index, channels, subslot));
                    break;
                }
                Err(error) => output::arguments(format_args!(
                    "HOST AUDIO USB {location} format {index} did not start at {RATE} Hz: {error:?}\n"
                )),
            }
        }
        let Some((format, channels, subslot)) = started else {
            unused.push(device);
            continue;
        };
        let f = &device.binding().formats[format];
        output::arguments(format_args!(
            "HOST AUDIO guest uses USB {location} format={format} interface={} alternate={} \
             channels={channels} bytes_per_sample={subslot} bits={} rate={RATE} speed={} \
             interval_us={} max_packet={} sync={:?}\n",
            f.interface,
            f.alternate,
            f.bits,
            device.binding().speed,
            u64::from(f.service_microframes) * 125,
            f.max_bytes,
            f.sync,
        ));
        if let Some((requested, running)) = device.clock_mismatch {
            output::arguments(format_args!(
                "HOST AUDIO USB {location} runs at {running} Hz, not the {requested} Hz asked\n"
            ));
        }
        active = Some((
            UsbSink {
                device: Some(device),
                format,
                channels,
                subslot,
                restart: true,
                ran: false,
                ends: 0,
                restarts: 0,
                written_bytes: 0,
                silence_bytes: 0,
                dropped_bytes: 0,
                silence: vec![0u8; USB_LEAD_FRAMES * channels * subslot],
            },
            location,
        ));
    }
    (active, unused)
}

/// The device's playback formats the bridge can feed, in the order
/// [`audio_bridge::usb_format_order`] tries them.
fn usb_formats(device: &UsbAudio) -> Vec<usize> {
    let shapes: Vec<(bool, u8, u8)> = device
        .binding()
        .formats
        .iter()
        .map(|f| (f.direction == Direction::Playback, f.channels, f.subslot))
        .collect();
    audio_bridge::usb_format_order(&shapes)
}

/// Starts continuous 48 kHz playback primed with 20 ms of silence: the class
/// driver takes no empty start.
fn start_usb_stream(
    device: &mut UsbAudio,
    format: usize,
    frame_bytes: usize,
) -> Result<(), UsbError> {
    let silence = vec![0u8; USB_LEAD_FRAMES / 2 * frame_bytes];
    device.start_playback(format, RATE, &silence, false)
}

/// One turn of a USB device's stream: start it if it is not running, queue
/// the guest's frames, top the queue up with silence and move its packets.
///
/// Returns true when the stream could not start again, so the device is
/// done for the boot and the caller falls back to HD Audio.
fn pump_usb(
    usb: &mut UsbSink,
    frames: &[[i32; CHANNELS]],
    pcm_scratch: &mut [u8],
    location: &str,
) -> bool {
    let Some(device) = usb.device.as_mut() else {
        return false;
    };
    let frame_bytes = usb.channels * usb.subslot;
    if usb.restart {
        if let Err(error) = start_usb_stream(device, usb.format, frame_bytes) {
            output::arguments(format_args!(
                "HOST AUDIO FAILED {location} USB stream start: {error:?}\n"
            ));
            return true;
        }
        usb.restart = false;
        if usb.ran {
            usb.restarts += 1;
            if usb.restarts <= USB_EVENTS_LOGGED || usb.restarts.is_multiple_of(100) {
                output::arguments(format_args!(
                    "HOST AUDIO {location} started its USB stream again (restart {})\n",
                    usb.restarts
                ));
            }
        }
        usb.ran = true;
    }
    if !frames.is_empty() {
        let queued = device.queued_playback_bytes() / frame_bytes;
        let len = audio_bridge::frames_to_pcm(frames, usb.channels, usb.subslot, pcm_scratch);
        if audio_bridge::usb_takes_guest_frames(queued) {
            match device.write_playback(&pcm_scratch[..len]) {
                Ok(()) => usb.written_bytes += len as u64,
                Err(UsbError::Overrun) => usb.dropped_bytes += len as u64,
                Err(error) => {
                    usb_stream_ended(usb, location, error);
                    return false;
                }
            }
        } else {
            usb.dropped_bytes += len as u64;
        }
    }
    let silence = audio_bridge::usb_silence_frames(device.queued_playback_bytes() / frame_bytes);
    if silence > 0 {
        let fill = silence * frame_bytes;
        match device.write_playback(&usb.silence[..fill]) {
            Ok(()) => usb.silence_bytes += fill as u64,
            Err(error) => {
                usb_stream_ended(usb, location, error);
                return false;
            }
        }
    }
    if let Err(error) = device.poll() {
        usb_stream_ended(usb, location, error);
    }
    false
}

/// The class driver ended the stream (an underrun, a USB error or no
/// progress): it starts again on the next turn. A device the driver gave up
/// on cannot start again: that start reports why, and the bridge falls back
/// to HD Audio.
fn usb_stream_ended(usb: &mut UsbSink, location: &str, error: UsbError) {
    usb.restart = true;
    usb.ends += 1;
    if usb.ends <= USB_EVENTS_LOGGED || usb.ends.is_multiple_of(100) {
        output::arguments(format_args!(
            "HOST AUDIO {location} USB stream ended (end {}): {error:?}\n",
            usb.ends
        ));
    }
}
