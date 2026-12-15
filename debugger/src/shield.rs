use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExceptionPolicy {
    SecondChanceOnly,
    StopFirstChance,
    PassAll,
}

impl ExceptionPolicy {
    pub fn should_stop(self, first_chance: bool) -> bool {
        match self {
            Self::SecondChanceOnly => !first_chance,
            Self::StopFirstChance => true,
            Self::PassAll => false,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SecondChanceOnly => "Second chance only",
            Self::StopFirstChance => "Stop on first chance too",
            Self::PassAll => "Pass everything",
        }
    }

    pub const ALL: [Self; 3] = [Self::SecondChanceOnly, Self::StopFirstChance, Self::PassAll];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShieldMode {
    Off,
    Log,
    Spoof,
}

impl ShieldMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Log => "Log only",
            Self::Spoof => "Spoof",
        }
    }

    pub fn enabled(self) -> bool {
        self != Self::Off
    }

    pub const ALL: [Self; 3] = [Self::Off, Self::Log, Self::Spoof];
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShieldConfig {
    pub restricted_token: bool,
    pub job_limits: bool,
    pub block_exit_windows: bool,
    pub memory_limit_mb: u64,
    pub active_process_limit: u32,
    pub timeout_secs: u64,
    pub watch_critical: bool,
    pub bare_metal_warning: bool,
    pub exception_policy: ExceptionPolicy,
    pub peb: ShieldMode,
    pub debugger_present: ShieldMode,
    pub process_info: ShieldMode,
    pub thread_hide: ShieldMode,
    pub debug_registers: ShieldMode,
    pub time_sources: ShieldMode,
    pub guard_calls: ShieldMode,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            restricted_token: true,
            job_limits: true,
            block_exit_windows: true,
            memory_limit_mb: 0,
            active_process_limit: 0,
            timeout_secs: 0,
            watch_critical: true,
            bare_metal_warning: true,
            exception_policy: ExceptionPolicy::SecondChanceOnly,
            peb: ShieldMode::Off,
            debugger_present: ShieldMode::Off,
            process_info: ShieldMode::Off,
            thread_hide: ShieldMode::Off,
            debug_registers: ShieldMode::Off,
            time_sources: ShieldMode::Off,
            guard_calls: ShieldMode::Off,
        }
    }
}

impl ShieldConfig {
    pub fn containment_applies_at_launch(&self) -> bool {
        self.restricted_token || self.job_limits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_contained_and_not_hidden() {
        let config = ShieldConfig::default();
        assert!(config.restricted_token);
        assert!(config.job_limits);
        assert!(config.block_exit_windows);
        assert!(config.watch_critical);
        assert_eq!(config.exception_policy, ExceptionPolicy::SecondChanceOnly);
        assert_eq!(config.peb, ShieldMode::Off);
        assert_eq!(config.guard_calls, ShieldMode::Off);
    }

    #[test]
    fn exception_policy_decides_by_chance() {
        assert!(!ExceptionPolicy::SecondChanceOnly.should_stop(true));
        assert!(ExceptionPolicy::SecondChanceOnly.should_stop(false));
        assert!(ExceptionPolicy::StopFirstChance.should_stop(true));
        assert!(!ExceptionPolicy::PassAll.should_stop(false));
    }

    #[test]
    fn partial_json_gets_the_safe_defaults() {
        let config: ShieldConfig =
            serde_json::from_str(r#"{"timeout_secs":30,"peb":"Log"}"#).unwrap();
        assert_eq!(config.timeout_secs, 30);
        assert_eq!(config.peb, ShieldMode::Log);
        assert!(config.restricted_token);
        assert_eq!(config.process_info, ShieldMode::Off);
    }

    #[test]
    fn config_round_trips_through_json() {
        let config = ShieldConfig {
            memory_limit_mb: 512,
            peb: ShieldMode::Spoof,
            ..ShieldConfig::default()
        };
        let text = serde_json::to_string(&config).unwrap();
        let restored: ShieldConfig = serde_json::from_str(&text).unwrap();
        assert_eq!(restored, config);
    }
}
