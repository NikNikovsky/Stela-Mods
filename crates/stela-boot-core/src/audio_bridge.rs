//! Host cyclic DMA ring scheduler and PCM converter for bridging guest USB
//! Audio Class 2.0 (48 kHz stereo MSB-aligned 32-bit) streams into a live HDA
//! 16-bit stereo playback ring buffer.
//!
//! Pure, `no_std` state machine so it can be thoroughly tested on the host
//! while running inside the UEFI boot engine (`stela-boot`).

/// Sample rate shared by `stela_soc::usb::audio` and the HDA playback stream.
pub const RATE: u32 = 48_000;
/// Stereo channel count.
pub const CHANNELS: usize = 2;
/// Bytes per interleaved 16-bit stereo frame (`2 channels * 2 bytes`).
pub const FRAME_BYTES: usize = 4;
/// Bytes per HDA BDL period (4 KiB = 1,024 stereo frames = 21.33 ms).
pub const PERIOD_BYTES: usize = 4096;
/// Number of periods in the cyclic HDA DMA ring (16 * 4 KiB = 64 KiB = 341.3 ms).
pub const PERIODS: usize = 16;
/// Total cyclic DMA ring buffer size in bytes.
pub const RING_BYTES: usize = PERIOD_BYTES * PERIODS;
/// Target playback lead ahead of hardware LPIB when starting from silence:
/// four periods (~85 ms) for jitter tolerance during guest/translation stalls
/// while 0.5.144+ saturation drops keep max-lead bounded.
pub const TARGET_LEAD_BYTES: usize = 4 * PERIOD_BYTES;
/// Bytes kept free between the write cursor and the hardware playback head:
/// one full period.
pub const GUARD_BYTES: usize = PERIOD_BYTES;
/// Maximum buffered audio kept ahead of hardware LPIB (~256 ms), leaving guard
/// and capping at 3x target lead to avoid max-lead saturation drops.
pub const MAX_LEAD_BYTES: usize = TARGET_LEAD_BYTES * 3;
/// Wall-clock gap above which hardware may have lapped the cyclic ring (~450 ms).
/// Must be >= ring duration (341 ms) to avoid false stall resets on jitter.
pub const STALL_US: u64 = 450_000;

/// Converts MSB-aligned 32-bit stereo frames (as returned by
/// `stela_soc::usb::audio::Audio::take`) into interleaved signed 16-bit
/// little-endian stereo PCM bytes.
///
/// Returns the number of PCM bytes written into `out` (always a multiple of 4).
pub fn frames_to_s16le(frames: &[[i32; CHANNELS]], out: &mut [u8]) -> usize {
    let (slots, _) = out.as_chunks_mut::<FRAME_BYTES>();
    let count = frames.len().min(slots.len());
    for (frame, slot) in frames[..count].iter().zip(slots.iter_mut()) {
        let [l0, l1] = ((frame[0] >> 16) as i16).to_le_bytes();
        let [r0, r1] = ((frame[1] >> 16) as i16).to_le_bytes();
        *slot = [l0, l1, r0, r1];
    }
    count * FRAME_BYTES
}

/// Converts MSB-aligned 32-bit stereo frames into interleaved little-endian
/// PCM for a USB audio playback format: `channels` channels of `subslot`
/// bytes each (2, 3 or 4), the USB Audio Type I layout, where a sample keeps
/// the frame's most significant bytes. A one-channel format gets the average
/// of left and right; channels after the second stay silent.
///
/// Returns the number of PCM bytes written into `out`: whole frames only, so
/// 0 for an unsupported layout or an `out` too small for one frame.
pub fn frames_to_pcm(
    frames: &[[i32; CHANNELS]],
    channels: usize,
    subslot: usize,
    out: &mut [u8],
) -> usize {
    if channels == 0 || !(2..=4).contains(&subslot) {
        return 0;
    }
    let frame_bytes = channels * subslot;
    let count = frames.len().min(out.len() / frame_bytes);
    for (frame, slot) in frames[..count]
        .iter()
        .zip(out.chunks_exact_mut(frame_bytes))
    {
        let mono = ((i64::from(frame[0]) + i64::from(frame[1])) / 2) as i32;
        for (channel, sample) in slot.chunks_exact_mut(subslot).enumerate() {
            let value = match (channels, channel) {
                (1, _) => mono,
                (_, 0) => frame[0],
                (_, 1) => frame[1],
                _ => 0,
            };
            sample.copy_from_slice(&value.to_le_bytes()[4 - subslot..]);
        }
    }
    count * frame_bytes
}

/// Frames a USB device's queue keeps ahead of its packets: silence tops it
/// up to this while the guest is quiet (100 ms at 48 kHz).
pub const USB_LEAD_FRAMES: usize = RATE as usize * 5 / 50;

/// Frames a USB device's queue may hold before the guest's newest frames are
/// dropped, so a device clock slower than the guest's cannot grow the delay
/// without bound (192 ms at 48 kHz).
pub const USB_MAX_FRAMES: usize = RATE as usize * 192 / 1000;

/// Whether the guest's newest frames join a USB device's queue that already
/// holds `queued` frames: past [`USB_MAX_FRAMES`] they are dropped instead.
pub fn usb_takes_guest_frames(queued: usize) -> bool {
    queued <= USB_MAX_FRAMES
}

/// Silent frames that top a USB device's queue of `queued` frames up to
/// [`USB_LEAD_FRAMES`], so its continuous stream never runs dry.
pub fn usb_silence_frames(queued: usize) -> usize {
    USB_LEAD_FRAMES.saturating_sub(queued)
}

/// The order a USB device's formats are tried in, as indexes into
/// `formats`, each given as (playback, channels, bytes per sample): only
/// playback formats of 1 to 8 channels in 2-, 3- or 4-byte samples, stereo
/// first, then smaller samples, then descriptor order.
pub fn usb_format_order(formats: &[(bool, u8, u8)]) -> alloc::vec::Vec<usize> {
    let mut order: alloc::vec::Vec<(bool, u8, usize)> = formats
        .iter()
        .enumerate()
        .filter(|&(_, &(playback, channels, subslot))| {
            playback && (1..=8).contains(&channels) && (2..=4).contains(&subslot)
        })
        .map(|(index, &(_, channels, subslot))| (channels != 2, subslot, index))
        .collect();
    order.sort_unstable();
    order.into_iter().map(|(_, _, index)| index).collect()
}

/// One contiguous ring-buffer transfer segment (never wraps past `ring_bytes`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub ring_offset: usize,
    pub src_offset: usize,
    pub len: usize,
}

/// Up to two contiguous ring-buffer segments representing a possibly wrapped
/// copy or zero-scrub range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpanPlan {
    count: usize,
    segments: [Segment; 2],
}

impl SpanPlan {
    pub fn as_slice(&self) -> &[Segment] {
        &self.segments[..self.count]
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn total_bytes(&self) -> usize {
        self.as_slice().iter().map(|s| s.len).sum()
    }

    fn push(&mut self, segment: Segment) {
        if segment.len == 0 {
            return;
        }
        debug_assert!(self.count < 2);
        self.segments[self.count] = segment;
        self.count += 1;
    }

    fn wrapped(ring_bytes: usize, start: usize, len: usize) -> Self {
        let mut plan = Self::default();
        if len == 0 || ring_bytes == 0 {
            return plan;
        }
        let clamped = len.min(ring_bytes);
        let first = clamped.min(ring_bytes - start);
        plan.push(Segment {
            ring_offset: start,
            src_offset: 0,
            len: first,
        });
        let second = clamped - first;
        if second > 0 {
            plan.push(Segment {
                ring_offset: 0,
                src_offset: first,
                len: second,
            });
        }
        plan
    }
}

/// Diagnostic counters for the host audio bridge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BridgeCounters {
    pub written_bytes: u64,
    pub dropped_bytes: u64,
    pub underruns: u64,
}

/// Tracks hardware playback progress (`LPIB`) around a cyclic HDA DMA buffer,
/// schedules trailing silence scrubs so played audio never loops, and schedules
/// wrapped PCM writes safely ahead of the hardware read pointer.
pub struct RingBridge {
    ring_bytes: usize,
    lead_bytes: usize,
    max_lead_bytes: usize,
    last_hw_pos: usize,
    write_cursor: usize,
    buffered: usize,
    dirty_remaining: usize,
    last_poll_us: Option<u64>,
    counters: BridgeCounters,
}

impl RingBridge {
    pub fn new(ring_bytes: usize, lead_bytes: usize) -> Self {
        Self::new_with_max(ring_bytes, lead_bytes, lead_bytes.saturating_mul(3))
    }

    pub fn new_with_max(ring_bytes: usize, lead_bytes: usize, max_lead_bytes: usize) -> Self {
        let ring_bytes = (ring_bytes & !3).max(FRAME_BYTES * 4);
        let lead_bytes = (lead_bytes & !3).clamp(FRAME_BYTES, ring_bytes / 2);
        let max_lead_bytes = (max_lead_bytes & !3)
            .max(lead_bytes)
            .min(ring_bytes.saturating_sub(GUARD_BYTES * 2))
            .max(lead_bytes);
        Self {
            ring_bytes,
            lead_bytes,
            max_lead_bytes,
            last_hw_pos: 0,
            write_cursor: lead_bytes % ring_bytes,
            buffered: 0,
            dirty_remaining: 0,
            last_poll_us: None,
            counters: BridgeCounters::default(),
        }
    }

    pub fn counters(&self) -> BridgeCounters {
        self.counters
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered
    }

    /// Observe the hardware's current playback byte coordinate (`LPIB`) and
    /// monotonic timestamp (`now_us`).
    ///
    /// Returns zero-scrub segments covering already-played bytes that still
    /// contain non-zero PCM so the cyclic ring falls completely silent once
    /// the guest stops streaming.
    pub fn advance_and_plan_scrub(&mut self, hw_pos_raw: u32, now_us: u64) -> SpanPlan {
        let hw_pos = ((hw_pos_raw as usize) % self.ring_bytes) & !3;
        let Some(prev_us) = self.last_poll_us else {
            self.last_poll_us = Some(now_us);
            self.last_hw_pos = hw_pos;
            return SpanPlan::default();
        };
        let elapsed = now_us.saturating_sub(prev_us);
        self.last_poll_us = Some(now_us);
        if elapsed >= STALL_US {
            self.last_hw_pos = hw_pos;
            if self.buffered > 0 {
                self.counters.underruns += 1;
            }
            self.buffered = 0;
            if self.dirty_remaining > 0 {
                self.dirty_remaining = 0;
                return SpanPlan::wrapped(self.ring_bytes, 0, self.ring_bytes);
            }
            return SpanPlan::default();
        }
        let prev = self.last_hw_pos;
        let advanced = (hw_pos + self.ring_bytes - prev) % self.ring_bytes;
        self.last_hw_pos = hw_pos;
        if advanced > 0 && self.buffered > 0 {
            if advanced >= self.buffered {
                self.buffered = 0;
            } else {
                self.buffered -= advanced;
            }
        }
        if self.dirty_remaining > 0 && advanced > 0 {
            self.dirty_remaining = self.dirty_remaining.saturating_sub(advanced);
            return SpanPlan::wrapped(self.ring_bytes, prev, advanced);
        }
        SpanPlan::default()
    }

    /// Plan wrapped writes for `pcm_bytes` of fresh 16-bit stereo PCM ahead of
    /// the hardware read pointer.
    pub fn plan_write(&mut self, pcm_bytes: usize) -> SpanPlan {
        let pcm_bytes = pcm_bytes & !3;
        if pcm_bytes == 0 {
            return SpanPlan::default();
        }
        if self.buffered == 0 {
            self.write_cursor = (self.last_hw_pos + self.lead_bytes) % self.ring_bytes;
            self.buffered = self.lead_bytes;
        }
        let mut room = self.max_lead_bytes.saturating_sub(self.buffered) & !3;
        if room < pcm_bytes {
            // Keep newest audio: drop oldest buffered data when near cap.
            let need = (pcm_bytes - room) & !3;
            let keep = self.lead_bytes.min(self.buffered);
            let can_drop = self.buffered.saturating_sub(keep) & !3;
            let drop_old = need.min(can_drop) & !3;
            if drop_old > 0 {
                self.buffered -= drop_old;
                self.counters.dropped_bytes += drop_old as u64;
                room = self.max_lead_bytes.saturating_sub(self.buffered) & !3;
            }
        }
        let to_write = pcm_bytes.min(room);
        self.counters.dropped_bytes += (pcm_bytes - to_write) as u64;
        if to_write == 0 {
            return SpanPlan::default();
        }
        let plan = SpanPlan::wrapped(self.ring_bytes, self.write_cursor, to_write);
        self.write_cursor = (self.write_cursor + to_write) % self.ring_bytes;
        self.buffered += to_write;
        self.dirty_remaining = self.ring_bytes;
        self.counters.written_bytes += to_write as u64;
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_msb_aligned_32bit_stereo_to_s16le() {
        let frames = [
            [0x7fff_0000u32 as i32, 0x8000_0000u32 as i32],
            [0x1234_5600u32 as i32, -0x0100_0000i32],
        ];
        let mut out = [0u8; 16];
        let n = frames_to_s16le(&frames, &mut out);
        assert_eq!(n, 8);
        assert_eq!(i16::from_le_bytes([out[0], out[1]]), i16::MAX);
        assert_eq!(i16::from_le_bytes([out[2], out[3]]), i16::MIN);
        assert_eq!(i16::from_le_bytes([out[4], out[5]]), 0x1234);
        assert_eq!(i16::from_le_bytes([out[6], out[7]]), -0x0100);
    }

    #[test]
    fn usb_pcm_16bit_stereo_matches_the_hd_audio_conversion() {
        let frames = [
            [0x7fff_0000u32 as i32, 0x8000_0000u32 as i32],
            [0x1234_5600u32 as i32, -0x0100_0000i32],
        ];
        let mut hda = [0u8; 8];
        let mut usb = [0u8; 8];
        assert_eq!(frames_to_s16le(&frames, &mut hda), 8);
        assert_eq!(frames_to_pcm(&frames, 2, 2, &mut usb), 8);
        assert_eq!(usb, hda);
    }

    #[test]
    fn usb_pcm_keeps_the_most_significant_bytes() {
        let frames = [[0x1122_3344, 0x5566_7788]];
        let mut three = [0u8; 6];
        assert_eq!(frames_to_pcm(&frames, 2, 3, &mut three), 6);
        assert_eq!(three, [0x33, 0x22, 0x11, 0x77, 0x66, 0x55]);
        let mut four = [0u8; 8];
        assert_eq!(frames_to_pcm(&frames, 2, 4, &mut four), 8);
        assert_eq!(four, [0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55]);
    }

    #[test]
    fn usb_pcm_mixes_mono_and_silences_extra_channels() {
        let frames = [[1000 << 16, 3000 << 16]];
        let mut mono = [0u8; 2];
        assert_eq!(frames_to_pcm(&frames, 1, 2, &mut mono), 2);
        assert_eq!(i16::from_le_bytes(mono), 2000);
        let mut six = [0xffu8; 12];
        assert_eq!(frames_to_pcm(&frames, 6, 2, &mut six), 12);
        assert_eq!(i16::from_le_bytes([six[0], six[1]]), 1000);
        assert_eq!(i16::from_le_bytes([six[2], six[3]]), 3000);
        assert!(six[4..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn usb_pcm_mixes_full_scale_mono_without_overflow() {
        let frames = [[i32::MAX, i32::MAX], [i32::MIN, i32::MIN]];
        let mut out = [0u8; 8];
        assert_eq!(frames_to_pcm(&frames, 1, 4, &mut out), 8);
        assert_eq!(
            i32::from_le_bytes([out[0], out[1], out[2], out[3]]),
            i32::MAX
        );
        assert_eq!(
            i32::from_le_bytes([out[4], out[5], out[6], out[7]]),
            i32::MIN
        );
    }

    #[test]
    fn usb_pcm_writes_whole_frames_only() {
        let frames = [[1 << 16, 2 << 16], [3 << 16, 4 << 16]];
        let mut short = [0u8; 7];
        assert_eq!(frames_to_pcm(&frames, 2, 2, &mut short), 4);
        let mut out = [0u8; 16];
        assert_eq!(frames_to_pcm(&frames, 2, 1, &mut out), 0);
        assert_eq!(frames_to_pcm(&frames, 2, 5, &mut out), 0);
        assert_eq!(frames_to_pcm(&frames, 0, 2, &mut out), 0);
    }

    #[test]
    fn usb_formats_try_stereo_first_then_smaller_samples() {
        let formats = [
            (true, 2, 3),  // 0: stereo, 24-bit
            (false, 2, 2), // 1: capture, never tried
            (true, 1, 2),  // 2: mono, 16-bit
            (true, 2, 2),  // 3: stereo, 16-bit
            (true, 6, 2),  // 4: 5.1, 16-bit
            (true, 2, 1),  // 5: 8-bit samples, not fed
            (true, 10, 2), // 6: too many channels
            (true, 2, 4),  // 7: stereo, 32-bit
        ];
        assert_eq!(usb_format_order(&formats), [3, 0, 7, 2, 4]);
        assert!(usb_format_order(&[(false, 2, 2)]).is_empty());
    }

    #[test]
    fn usb_queue_keeps_a_lead_of_silence_and_caps_the_delay() {
        assert_eq!(USB_LEAD_FRAMES, 4800);
        assert_eq!(USB_MAX_FRAMES, 9216);
        assert_eq!(usb_silence_frames(0), USB_LEAD_FRAMES);
        assert_eq!(usb_silence_frames(1000), 3800);
        assert_eq!(usb_silence_frames(USB_LEAD_FRAMES), 0);
        assert_eq!(usb_silence_frames(USB_MAX_FRAMES), 0);
        assert!(usb_takes_guest_frames(0));
        assert!(usb_takes_guest_frames(USB_MAX_FRAMES));
        assert!(!usb_takes_guest_frames(USB_MAX_FRAMES + 1));
    }

    #[test]
    fn steady_streaming_wraps_cleanly_and_scrubs_behind_hw() {
        let mut ring = [0u8; RING_BYTES];
        let mut bridge = RingBridge::new(RING_BYTES, TARGET_LEAD_BYTES);

        // Initial silent poll at hw=0.
        assert!(bridge.advance_and_plan_scrub(0, 1_000).is_empty());

        // Write 960 bytes (5 ms) of non-zero audio.
        let src = [0x42u8; 960];
        let write = bridge.plan_write(src.len());
        assert_eq!(write.total_bytes(), 960);
        assert_eq!(write.as_slice()[0].ring_offset, TARGET_LEAD_BYTES);
        for seg in write.as_slice() {
            ring[seg.ring_offset..seg.ring_offset + seg.len]
                .copy_from_slice(&src[seg.src_offset..seg.src_offset + seg.len]);
        }

        // Advance hardware all the way around the ring in 4096-byte steps with no more writes.
        let mut hw = 0u32;
        let mut t = 1_000u64;
        for _ in 0..PERIODS {
            hw = (hw + PERIOD_BYTES as u32) % RING_BYTES as u32;
            t += 21_000;
            let scrub = bridge.advance_and_plan_scrub(hw, t);
            for seg in scrub.as_slice() {
                ring[seg.ring_offset..seg.ring_offset + seg.len].fill(0);
            }
        }
        // Entire ring must now be scrubbed back to pure silence so sound never loops.
        assert!(ring.iter().all(|&b| b == 0));
        // Further idle advances produce no unnecessary scrub writes.
        assert!(
            bridge
                .advance_and_plan_scrub(PERIOD_BYTES as u32, t + 21_000)
                .is_empty()
        );
    }

    #[test]
    fn write_splits_cleanly_across_ring_end() {
        let mut bridge = RingBridge::new(RING_BYTES, TARGET_LEAD_BYTES);
        // Hardware near end so write_cursor starts 256 bytes before RING_BYTES.
        let hw = (RING_BYTES - TARGET_LEAD_BYTES - 256) as u32;
        assert!(bridge.advance_and_plan_scrub(hw, 0).is_empty());

        let write = bridge.plan_write(1024);
        assert_eq!(write.as_slice().len(), 2);
        assert_eq!(
            write.as_slice()[0],
            Segment {
                ring_offset: RING_BYTES - 256,
                src_offset: 0,
                len: 256,
            }
        );
        assert_eq!(
            write.as_slice()[1],
            Segment {
                ring_offset: 0,
                src_offset: 256,
                len: 768,
            }
        );
    }

    #[test]
    fn stall_recovery_scrubs_full_ring_and_counts_underrun() {
        let mut bridge = RingBridge::new(RING_BYTES, TARGET_LEAD_BYTES);
        assert!(bridge.advance_and_plan_scrub(0, 10_000).is_empty());
        assert_eq!(bridge.plan_write(1024).total_bytes(), 1024);

        // Simulate a stall that exceeds STALL_US.
        let scrub = bridge.advance_and_plan_scrub(8192, 10_000 + STALL_US + 10_000);
        assert_eq!(scrub.total_bytes(), RING_BYTES);
        assert_eq!(bridge.buffered_bytes(), 0);
        assert_eq!(bridge.counters().underruns, 1);

        // Next write resyncs cleanly TARGET_LEAD_BYTES ahead of current hw_pos (8192).
        let next = bridge.plan_write(512);
        assert_eq!(next.as_slice()[0].ring_offset, 8192 + TARGET_LEAD_BYTES);
    }

    #[test]
    fn caps_writes_to_max_lead_without_overwriting_unplayed_audio() {
        let mut bridge = RingBridge::new(RING_BYTES, TARGET_LEAD_BYTES);
        assert!(bridge.advance_and_plan_scrub(0, 0).is_empty());
        // First write snaps buffered to TARGET_LEAD_BYTES, leaving room up to MAX_LEAD_BYTES.
        let requested = RING_BYTES;
        let plan = bridge.plan_write(requested);
        assert_eq!(plan.total_bytes(), MAX_LEAD_BYTES - TARGET_LEAD_BYTES);
        assert_eq!(
            bridge.counters().dropped_bytes,
            (requested - (MAX_LEAD_BYTES - TARGET_LEAD_BYTES)) as u64
        );
    }

    #[test]
    fn a_turn_late_within_the_lead_keeps_streaming_without_a_resync() {
        let mut bridge = RingBridge::new(RING_BYTES, TARGET_LEAD_BYTES);
        assert!(bridge.advance_and_plan_scrub(0, 0).is_empty());
        let first = bridge.plan_write(960);
        assert_eq!(first.as_slice()[0].ring_offset, TARGET_LEAD_BYTES);
        // The next turn comes 30 ms later, as when another core held the host
        // drivers' lock: the hardware played 30 ms (5,760 bytes) meanwhile.
        let played = 30 * RATE as usize / 1000 * FRAME_BYTES;
        let scrub = bridge.advance_and_plan_scrub(played as u32, 30_000);
        assert_eq!(scrub.total_bytes(), played);
        assert_eq!(bridge.buffered_bytes(), TARGET_LEAD_BYTES + 960 - played);
        // Fresh audio continues right after the last write: no gap, no resync.
        let next = bridge.plan_write(960);
        assert_eq!(next.as_slice()[0].ring_offset, TARGET_LEAD_BYTES + 960);
    }

    #[test]
    fn converts_only_the_whole_frames_that_fit() {
        let frames = [[0x0001_0000, 0x0002_0000]; 3];
        let mut out = [0xaau8; 10];
        assert_eq!(frames_to_s16le(&frames, &mut out), 8);
        assert_eq!(out, [1, 0, 2, 0, 1, 0, 2, 0, 0xaa, 0xaa]);
    }
}
