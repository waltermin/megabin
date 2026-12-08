#![no_std]

use core::sync::atomic::{AtomicU32, Ordering};
use heapless::{String, Vec};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Command {
    Telemetry {
        sensor_id: u16,
        temp_c: f32,
        pressure_kpa: f32,
        tag: String<16>,
    },
    CipherBlock {
        nonce: [u8; 12],
        digest: [u8; 32],
        payload: Vec<u8, 64>,
    },
    Ack {
        seq: u32,
        ok: bool,
    },
}

/// Shared deduplicated codec counter (isolated per task that encodes/decodes).
static CODEC_OPS: AtomicU32 = AtomicU32::new(1);

#[inline(never)]
pub fn encode_command(cmd: &Command, out: &mut [u8]) -> Result<usize, postcard::Error> {
    let _ = CODEC_OPS.fetch_add(1, Ordering::Relaxed);
    let used = postcard::to_slice(cmd, out)?;
    Ok(used.len())
}

#[inline(never)]
pub fn decode_command(bytes: &[u8]) -> Result<Command, postcard::Error> {
    let _ = CODEC_OPS.fetch_add(1, Ordering::Relaxed);
    postcard::from_bytes(bytes)
}

/// Trait object interface to exercise `dyn Trait` vtables across crates.
pub trait FrameTransport {
    fn tx(&mut self, frame: &[u8]) -> u32;
    fn transport_name(&self) -> &'static str;
}

#[inline(never)]
pub fn send_via_transport(t: &mut dyn FrameTransport, cmd: &Command, scratch: &mut [u8]) -> u32 {
    match encode_command(cmd, scratch) {
        Ok(len) => {
            let sent = t.tx(&scratch[..len]);
            let name_len = t.transport_name().len() as u32;
            sent.wrapping_add(name_len).wrapping_add(CODEC_OPS.load(Ordering::Relaxed))
        }
        Err(_) => 0xEEEE_0001,
    }
}
