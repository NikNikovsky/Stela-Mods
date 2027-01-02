// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 Stela contributors
//! Native descriptor ownership. DMA storage survives every error until reboot.
use super::{LinkError, MAX_FRAME, MIN_FRAME, registers::*};
use crate::{
    block::BlockError,
    bus::dma::{DmaAllocator, DmaBuffer},
    ring::write_transmit_frame,
};
#[cfg(test)]
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

/// What an offered receive buffer starts with: an Ethernet header from the
/// broadcast address, which no frame is sent from. A completed descriptor
/// whose buffer still starts with it did not get its frame.
const UNWRITTEN: [u8; 12] = [
    0x02, 0x53, 0x74, 0x65, 0x6c, 0x61, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

pub(super) struct Ring {
    pub descriptors: DmaBuffer,
    buffers: DmaBuffer,
    /// Bytes from one slot's buffer to the next: [`BUFFER`], or a receive
    /// ring's [`RECEIVE_BUFFER`].
    stride: usize,
    next: usize,
    /// Completed receive descriptors taken, and those of them dropped.
    pub taken: u64,
    pub dropped: u64,
    /// Dropped receive descriptors that came back complete and error-free
    /// while their own buffer was left as offered ([`UNWRITTEN`]).
    pub misplaced: u64,
}
impl Ring {
    /// A ring of [`BUFFER`]-sized buffers packed in one allocation: every
    /// transmit ring.
    pub fn new(dma: &mut dyn DmaAllocator, wide: bool) -> Result<Self, BlockError> {
        let descriptors = dma.allocate(DESCRIPTORS * DESCRIPTOR, RING_ALIGN)?;
        let buffers = dma.allocate(DESCRIPTORS * BUFFER, 256)?;
        Self::over(descriptors, buffers, BUFFER, wide)
    }
    /// A receive ring laid out as Linux r8169's: each descriptor's buffer
    /// is [`RECEIVE_BUFFER`] bytes on a boundary of that size. Where the
    /// DMA memory has no room for that, the packed layout of [`Self::new`].
    pub fn receive_ring(dma: &mut dyn DmaAllocator, wide: bool) -> Result<Self, BlockError> {
        let descriptors = dma.allocate(DESCRIPTORS * DESCRIPTOR, RING_ALIGN)?;
        match dma.allocate(DESCRIPTORS * RECEIVE_BUFFER, RECEIVE_BUFFER) {
            Ok(buffers) => Self::over(descriptors, buffers, RECEIVE_BUFFER, wide),
            Err(_) => {
                let buffers = dma.allocate(DESCRIPTORS * BUFFER, 256)?;
                Self::over(descriptors, buffers, BUFFER, wide)
            }
        }
    }
    fn over(
        descriptors: DmaBuffer,
        buffers: DmaBuffer,
        stride: usize,
        wide: bool,
    ) -> Result<Self, BlockError> {
        for allocation in [&descriptors, &buffers] {
            if !wide && !fits32(allocation.bus_address(), allocation.len()) {
                return Err(BlockError::Unsupported(
                    "RTL8169/8168B requires DMA below 4 GiB",
                ));
            }
        }
        Ok(Self {
            descriptors,
            buffers,
            stride,
            next: 0,
            taken: 0,
            dropped: 0,
            misplaced: 0,
        })
    }
    /// Whether the receive buffers are laid out as Linux's
    /// ([`Self::receive_ring`]).
    pub fn linux_layout(&self) -> bool {
        self.stride == RECEIVE_BUFFER
    }
    /// A receive descriptor's buffer size field: Linux's
    /// `R8169_RX_BUF_SIZE` for its layout, else the packed buffer's size.
    fn offered(&self) -> u32 {
        match self.linux_layout() {
            true => (RECEIVE_BUFFER - 1) as u32,
            false => BUFFER as u32,
        }
    }

    /// Re-offer every receive buffer to the controller and restart the ring
    /// cursor. Used when the NIC's RX engine has stalled (RDU/FOVW) and no
    /// longer completes descriptors. Keeps counters so diagnostics preserve
    /// history and the misplaced-frame workaround stays sticky.
    pub fn reset_receive(&mut self) {
        self.next = 0;
        self.initialize(true);
    }

    /// Reset a transmit ring after a chip reset. Pending in-flight frames are
    /// dropped.
    #[allow(dead_code)]
    pub fn reset_transmit(&mut self) {
        self.next = 0;
        self.initialize(false);
    }
    /// RxMaxSize for this ring: Linux's `R8169_RX_BUF_SIZE + 1` for its
    /// layout, else one packed buffer, so no frame passes its own buffer.
    pub fn receive_maximum(&self) -> u16 {
        match self.linux_layout() {
            true => RECEIVE_BUFFER as u16,
            false => BUFFER as u16,
        }
    }
    /// Bytes from one slot's buffer to the next.
    pub fn stride(&self) -> usize {
        self.stride
    }
    pub fn initialize(&mut self, receive: bool) {
        for index in 0..DESCRIPTORS {
            let offset = index * DESCRIPTOR;
            self.descriptors.write(
                offset + 8,
                self.buffers.bus_address() + (index * self.stride) as u64,
            );
            self.descriptors.write(offset + 4, 0u32);
            self.descriptors.write(offset, end(index));
            if receive {
                self.offer(index);
            }
        }
    }
    fn offer(&mut self, index: usize) {
        let start = index * self.stride;
        self.buffers.bytes_mut()[start..start + UNWRITTEN.len()].copy_from_slice(&UNWRITTEN);
        self.descriptors.write(index * DESCRIPTOR + 4, 0u32);
        fence(Ordering::Release);
        self.descriptors
            .write(index * DESCRIPTOR, OWN | end(index) | self.offered());
    }
    /// The next slot the driver looks at.
    pub fn next(&self) -> usize {
        self.next
    }
    /// Whether the device owns each of the `N` slots from the next one.
    pub fn owned<const N: usize>(&self) -> [bool; N] {
        core::array::from_fn(|ahead| {
            let index = (self.next + ahead) % DESCRIPTORS;
            self.descriptors.read::<u32>(index * DESCRIPTOR) & OWN != 0
        })
    }
    /// How many slots the device owns.
    pub fn device_owned(&self) -> usize {
        (0..DESCRIPTORS)
            .filter(|index| self.descriptors.read::<u32>(index * DESCRIPTOR) & OWN != 0)
            .count()
    }
    pub fn available(&self) -> bool {
        self.descriptors.read::<u32>(self.next * DESCRIPTOR) & OWN == 0
    }
    pub fn transmit(&mut self, frame: &[u8]) -> Result<(), LinkError> {
        if !(14..=MAX_FRAME).contains(&frame.len()) {
            return Err(LinkError::Invalid("frame length is outside 14..=1514"));
        }
        if !self.available() {
            return Err(LinkError::Busy);
        }
        fence(Ordering::Acquire);
        let length = frame.len().max(MIN_FRAME);
        let start = self.next * self.stride;
        let data = &mut self.buffers.bytes_mut()[start..start + length];
        write_transmit_frame(data, frame, length);
        let offset = self.next * DESCRIPTOR;
        self.descriptors.write(offset + 4, 0u32);
        // Publish OWN last. Never rewrite a device-owned descriptor or buffer.
        fence(Ordering::Release);
        self.descriptors
            .write(offset, OWN | end(self.next) | FIRST | LAST | length as u32);
        self.next = (self.next + 1) % DESCRIPTORS;
        Ok(())
    }
    #[cfg(test)]
    pub fn receive(&mut self) -> Option<Vec<u8>> {
        self.receive_with(<[u8]>::to_vec)
    }
    /// Completes the next receive slot with `frame` and a four-byte FCS,
    /// as the controller would.
    #[cfg(test)]
    pub fn deliver(&mut self, frame: &[u8]) {
        self.deliver_at(self.next, frame);
    }
    /// [`Self::deliver`] into slot `index`.
    #[cfg(test)]
    pub fn deliver_at(&mut self, index: usize, frame: &[u8]) {
        let start = index * self.stride;
        let bytes = self.buffers.bytes_mut();
        bytes[start..start + frame.len()].copy_from_slice(frame);
        bytes[start + frame.len()..start + frame.len() + 4].fill(0xcd);
        self.descriptors.write(
            index * DESCRIPTOR,
            FIRST | LAST | end(index) | (frame.len() + 4) as u32,
        );
    }
    /// The next good frame, passed to `take` while its buffer is still
    /// held, before the slot goes back to the controller.
    pub fn receive_with<T>(&mut self, mut take: impl FnMut(&[u8]) -> T) -> Option<T> {
        for _ in 0..DESCRIPTORS {
            let status = self.descriptors.read::<u32>(self.next * DESCRIPTOR);
            if status & OWN != 0 {
                return None;
            }
            fence(Ordering::Acquire);
            let start = self.next * self.stride;
            let frame = match received_length(status) {
                Some(length) => {
                    let bytes = &self.buffers.bytes()[start..start + length];
                    match bytes.starts_with(&UNWRITTEN) {
                        true => {
                            self.misplaced += 1;
                            None
                        }
                        false => Some(take(bytes)),
                    }
                }
                None => None,
            };
            self.taken += 1;
            self.dropped += u64::from(frame.is_none());
            self.offer(self.next);
            self.next = (self.next + 1) % DESCRIPTORS;
            if frame.is_some() {
                return frame;
            }
        }
        None
    }
}
/// A completed receive descriptor's frame length without the FCS, as Linux
/// `rtl_rx` decodes it: none with the error summary (RxRES, which Linux's
/// `rtl8169_check_rx_desc_error` alone tests: RWT, RUNT and CRC only say
/// which error it was), none for a fragment (a frame over one buffer), and
/// none outside 14..=1514 bytes.
fn received_length(status: u32) -> Option<usize> {
    let length = (status & LENGTH) as usize;
    (status & RX_RES == 0
        && status & (FIRST | LAST) == FIRST | LAST
        && (18..=MAX_FRAME + 4).contains(&length))
    .then(|| length - 4)
}
fn end(index: usize) -> u32 {
    if index == DESCRIPTORS - 1 { END } else { 0 }
}
fn fits32(address: u64, length: usize) -> bool {
    address
        .checked_add(length as u64)
        .is_some_and(|end| end <= 1u64 << 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::dma::TestRegion;

    #[test]
    fn dma_limit_checks_entire_range_and_overflow() {
        assert!(fits32(0xffff_f000, 4096));
        assert!(!fits32(0xffff_f000, 4097));
        assert!(!fits32(1u64 << 32, 1));
        assert!(!fits32(u64::MAX - 3, 8));
    }
    #[test]
    fn receive_status_decodes_length_fragments_and_errors() {
        let whole = FIRST | LAST;
        assert_eq!(received_length(whole | 64), Some(60));
        assert_eq!(received_length(whole | 18), Some(14));
        assert_eq!(
            received_length(whole | (MAX_FRAME as u32 + 4)),
            Some(MAX_FRAME)
        );
        assert_eq!(received_length(whole | 17), None);
        assert_eq!(received_length(whole | (MAX_FRAME as u32 + 5)), None);
        // Checksum results, the ring end and the address-match bits above
        // the 14-bit length change neither the length nor the verdict.
        let above = (7 << 14) | (1 << 17) | (1 << 18) | (7 << 25) | END;
        assert_eq!(received_length(whole | above | 64), Some(60));
        // The error summary drops the frame, with or without its reason.
        assert_eq!(received_length(whole | RX_RES | 64), None);
        for bit in [19, 20, 22] {
            assert_eq!(
                received_length(whole | RX_RES | (1 << bit) | 64),
                None,
                "{bit}"
            );
            // A reason bit without the summary is no error to Linux.
            assert_eq!(received_length(whole | (1 << bit) | 64), Some(60), "{bit}");
        }
        // Fragments of a frame over one buffer are dropped, as Linux does.
        for fragment in [FIRST, LAST, 0] {
            assert_eq!(received_length(fragment | 64), None);
        }
    }
    /// The receive ring is laid out as Linux r8169's where the DMA memory
    /// has room: the ring on a page, each buffer 16 KiB on a 16 KiB
    /// boundary, offered with `R8169_RX_BUF_SIZE`. Where it has not, the
    /// packed 2 KiB layout is used.
    #[test]
    fn the_receive_ring_is_laid_out_as_linux_where_memory_allows() {
        let mut dma = TestRegion::new(DESCRIPTORS * RECEIVE_BUFFER + (1 << 16));
        let mut rx = Ring::receive_ring(&mut dma, true).unwrap();
        rx.initialize(true);
        assert!(rx.linux_layout());
        assert_eq!(rx.receive_maximum(), 16384);
        assert_eq!(rx.descriptors.bus_address() % 4096, 0);
        for index in 0..DESCRIPTORS {
            let offset = index * DESCRIPTOR;
            let address = rx.descriptors.read::<u64>(offset + 8);
            assert_eq!(address % RECEIVE_BUFFER as u64, 0);
            assert_eq!(
                address,
                rx.buffers.bus_address() + (index * RECEIVE_BUFFER) as u64
            );
            assert_eq!(
                rx.descriptors.read::<u32>(offset),
                OWN | end(index) | 0x3fff
            );
        }
        rx.deliver(&[0x5a; MAX_FRAME]);
        assert_eq!(rx.receive().unwrap(), [0x5a; MAX_FRAME]);
        assert_eq!(rx.descriptors.read::<u32>(0), OWN | 0x3fff);
        // Room for the ring and packed buffers only.
        let mut dma = TestRegion::new(DESCRIPTORS * (DESCRIPTOR + BUFFER) + 4096);
        let mut rx = Ring::receive_ring(&mut dma, true).unwrap();
        rx.initialize(true);
        assert!(!rx.linux_layout());
        // The start says so once (`Warning::PackedReceiveBuffers`).
        let said = alloc::format!("{}", crate::realtek::Warning::PackedReceiveBuffers);
        assert!(said.contains("packed 2 KiB buffers"), "{said}");
        assert_eq!(rx.receive_maximum(), 2048);
        assert_eq!(rx.descriptors.bus_address() % 4096, 0);
        assert_eq!(rx.descriptors.read::<u32>(0), OWN | BUFFER as u32);
    }
    /// A completed, error-free descriptor whose own buffer still holds
    /// what it was offered with did not get its frame: it is dropped and
    /// counted, where it was handed on as a frame of stale bytes.
    #[test]
    fn a_completed_descriptor_with_an_unwritten_buffer_is_dropped_and_counted() {
        let mut dma = TestRegion::new(DESCRIPTORS * (DESCRIPTOR + BUFFER) + 4096);
        let mut rx = Ring::new(&mut dma, true).unwrap();
        rx.initialize(true);
        rx.descriptors.write(0, FIRST | LAST | 64);
        rx.deliver_at(1, &[0x77; 60]);
        assert_eq!(rx.receive().unwrap(), [0x77; 60]);
        assert_eq!((rx.taken, rx.dropped, rx.misplaced), (2, 1, 1));
        // Both slots are offered again, unwritten.
        for index in [0, 1] {
            assert_eq!(
                rx.descriptors.read::<u32>(index * DESCRIPTOR),
                OWN | BUFFER as u32
            );
            assert!(rx.buffers.bytes()[index * BUFFER..].starts_with(&UNWRITTEN));
        }
    }
    #[test]
    fn device_ownership_ring_wrap_padding_fcs_and_corruption_boundaries() {
        // Both rings, plus room for alignment.
        let mut dma = TestRegion::new((2 * DESCRIPTORS * (DESCRIPTOR + BUFFER) + 4096) / 8 * 8);
        let mut tx = Ring::new(&mut dma, true).unwrap();
        let mut rx = Ring::new(&mut dma, true).unwrap();
        tx.initialize(false);
        rx.initialize(true);
        // Each slot sees every length, and the ring wraps.
        for pass in 0..4 {
            for index in 0..DESCRIPTORS {
                let length = [14, 59, 60, MAX_FRAME][(pass + index) % 4];
                let frame: Vec<u8> = (0..length)
                    .map(|p| (p * 19 + pass * 7 + index) as u8)
                    .collect();
                tx.transmit(&frame).unwrap();
                let offset = index * DESCRIPTOR;
                let status = tx.descriptors.read::<u32>(offset);
                assert_eq!(
                    status,
                    OWN | end(index) | FIRST | LAST | length.max(60) as u32
                );
                let address = tx.descriptors.read::<u64>(offset + 8);
                assert_eq!(address, tx.buffers.bus_address() + (index * BUFFER) as u64);
                let packet = &tx.buffers.bytes()[index * BUFFER..index * BUFFER + length.max(60)];
                assert_eq!(&packet[..length], frame);
                assert!(packet[length..].iter().all(|b| *b == 0));
                // Independent device completion: strip OWN, leave all remaining bits.
                tx.descriptors.write(offset, status & !OWN);
                let wirelen = length + 4;
                rx.buffers.bytes_mut()[index * BUFFER..index * BUFFER + length]
                    .copy_from_slice(&frame);
                rx.buffers.bytes_mut()[index * BUFFER + length..index * BUFFER + wirelen]
                    .fill(0xcd);
                rx.descriptors
                    .write(offset, FIRST | LAST | end(index) | wirelen as u32);
                assert_eq!(rx.receive().unwrap(), frame);
                assert_eq!(
                    rx.descriptors.read::<u32>(offset),
                    OWN | end(index) | BUFFER as u32
                );
            }
        }
        for _ in 0..DESCRIPTORS {
            tx.transmit(&[0xab; 14]).unwrap();
        }
        let original = tx.buffers.bytes().to_vec();
        let descriptors = tx.descriptors.bytes().to_vec();
        assert!(tx.transmit(&[0xcd; 14]).is_err());
        assert_eq!(tx.buffers.bytes(), original);
        assert_eq!(tx.descriptors.bytes(), descriptors);
        assert!(tx.transmit(&[0; 13]).is_err());
        assert!(tx.transmit(&[0; MAX_FRAME + 1]).is_err());
        for bad in [
            0u32,
            3,
            17,
            MAX_FRAME as u32 + 5,
            LENGTH,
            FIRST | 18,
            LAST | 18,
            FIRST | LAST | 18 | RX_ERRORS,
        ] {
            let index = rx.next;
            rx.descriptors.write(index * DESCRIPTOR, bad | end(index));
            assert_eq!(rx.receive(), None);
            assert_eq!(
                rx.descriptors.read::<u32>(index * DESCRIPTOR),
                OWN | end(index) | BUFFER as u32
            );
        }
        // All bad descriptors are bounded to one pass; receive cannot spin forever.
        for index in 0..DESCRIPTORS {
            rx.descriptors.write(index * DESCRIPTOR, end(index));
        }
        assert_eq!(rx.receive(), None);
    }
}
