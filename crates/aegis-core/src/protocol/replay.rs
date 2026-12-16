/// 64-bit monotonic sequence anti-replay sliding window (128-packet window).
#[derive(Debug, Default)]
pub struct ReplayWindow {
    highest_seq: u64,
    bitmap: u128,
    initialized: bool,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `seq` is fresh and records it; `false` if replayed or too stale.
    pub fn check_and_accept(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if !self.initialized {
            self.highest_seq = seq;
            self.bitmap = 1;
            self.initialized = true;
            return true;
        }

        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 128 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
            return true;
        }

        let diff = self.highest_seq - seq;
        if diff >= 128 {
            return false;
        }
        let mask = 1u128 << diff;
        if (self.bitmap & mask) != 0 {
            return false;
        }
        self.bitmap |= mask;
        true
    }
}
