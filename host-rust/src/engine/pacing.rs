use std::time::Duration;

/// Adaptive frame-rate pacer: 5 FPS idle -> 30 FPS active (2 FPS -> 15 FPS in Low-Spec mode).
pub struct AdaptivePacer {
    low_spec_mode: bool,
    idle_streak: u32,
    preferred_max_fps: u8,
}

impl AdaptivePacer {
    pub fn new(low_spec_mode: bool) -> Self {
        Self {
            low_spec_mode,
            idle_streak: 0,
            preferred_max_fps: 30,
        }
    }

    pub fn set_low_spec(&mut self, enabled: bool) {
        self.low_spec_mode = enabled;
    }

    pub fn set_preferred_max_fps(&mut self, fps: u8) {
        self.preferred_max_fps = fps.clamp(5, 30);
    }

    pub fn next_interval(&mut self, dirty_tiles_count: usize) -> Duration {
        let max_fps = if self.low_spec_mode {
            self.preferred_max_fps.min(15)
        } else {
            self.preferred_max_fps.min(30)
        };
        let min_fps = if self.low_spec_mode { 2 } else { 5 };

        if dirty_tiles_count > 0 {
            self.idle_streak = 0;
            Duration::from_millis(1000 / (max_fps as u64))
        } else {
            self.idle_streak = self.idle_streak.saturating_add(1);
            if self.idle_streak >= 6 {
                Duration::from_millis(1000 / (min_fps as u64))
            } else {
                // Smooth ramp-down to avoid abrupt stutter after brief pauses
                let mid_fps = ((max_fps as u64) + (min_fps as u64)) / 2;
                Duration::from_millis(1000 / mid_fps.max(1))
            }
        }
    }
}
