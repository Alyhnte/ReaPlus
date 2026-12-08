//! rea-supervise — süreç ağacı temizliği ve sonuç etiketlerinin yürütülebilir
//! şartnamesi (RP-PROC-01/02). Harici bağımlılık YOK.
//!
//! TS çalışma zamanı (`src/rea-domains/firmware-browser/ProcessCapture.ts`)
//! aynı kararları uygular; `tests/process-outcome-tags.test.mjs` bu crate'in
//! stdio köprüsüyle eşleşmesini doğrular (REA_SUPERVISE_BIN). Bu crate gerçek
//! süreç öldürmez; yalnızca kimin sahip olduğunu ve sonucun nasıl etiketleneceğini
//! belirler.

/// Windows taskkill güvenli zamanlayıcısı (ms).
pub const TASKKILL_TIMEOUT_MS: u64 = 3_000;
/// Akış başına korunan azami bayt (ENOBUFS eşiği).
pub const MAX_BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupOwner {
    /// Windows: taskkill /PID <pid> /T /F, sonra doğrudan çocuk kill.
    Taskkill,
    /// POSIX detached grup: process.kill(-pid, SIGKILL).
    Group,
    /// Grup yoksa yalnızca doğrudan çocuk.
    Direct,
}

impl CleanupOwner {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Taskkill => "taskkill",
            Self::Group => "group",
            Self::Direct => "direct",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupFailure {
    pub owner: CleanupOwner,
    pub cause: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupOutcome {
    pub owner: CleanupOwner,
    pub completed: bool,
    pub failures: Vec<CleanupFailure>,
}

impl CleanupOutcome {
    pub fn ok(owner: CleanupOwner) -> Self {
        Self { owner, completed: true, failures: Vec::new() }
    }

    pub fn failure(owner: CleanupOwner, cause: impl Into<String>) -> Self {
        Self {
            owner,
            completed: false,
            failures: vec![CleanupFailure { owner, cause: cause.into() }],
        }
    }
}

/// Sahiplik seçimi: Windows ağacı taskkill ile, POSIX yeni grup ise grup
/// sinyaliyle, aksi halde doğrudan çocukla temizlenir.
pub fn cleanup_plan(platform: &str, detached: bool) -> CleanupOwner {
    if platform.eq_ignore_ascii_case("win32") || platform.eq_ignore_ascii_case("windows") {
        CleanupOwner::Taskkill
    } else if detached {
        CleanupOwner::Group
    } else {
        CleanupOwner::Direct
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeTag {
    Timeout,
    OutputLimit,
    Signal,
}

impl OutcomeTag {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::OutputLimit => "output_limit",
            Self::Signal => "signal",
        }
    }
}

/// Etiket önceliği: timeout > output_limit > sinyal. Hiçbiri yoksa temiz
/// sonuç (etiket yok) — spawn hatasından gelen null kod bunun içindedir.
pub fn outcome_tag(timeout: bool, output_limit: bool, signalled: bool) -> Option<OutcomeTag> {
    if timeout {
        Some(OutcomeTag::Timeout)
    } else if output_limit {
        Some(OutcomeTag::OutputLimit)
    } else if signalled {
        Some(OutcomeTag::Signal)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_uses_taskkill_owner() {
        assert_eq!(cleanup_plan("win32", true), CleanupOwner::Taskkill);
        assert_eq!(cleanup_plan("Windows", false), CleanupOwner::Taskkill);
    }

    #[test]
    fn posix_detached_uses_group_owner() {
        assert_eq!(cleanup_plan("linux", true), CleanupOwner::Group);
        assert_eq!(cleanup_plan("darwin", true), CleanupOwner::Group);
    }

    #[test]
    fn posix_without_new_group_uses_direct_owner() {
        assert_eq!(cleanup_plan("linux", false), CleanupOwner::Direct);
    }

    #[test]
    fn timeout_beats_output_limit_and_signal() {
        assert_eq!(outcome_tag(true, true, true), Some(OutcomeTag::Timeout));
    }

    #[test]
    fn output_limit_beats_signal() {
        assert_eq!(outcome_tag(false, true, true), Some(OutcomeTag::OutputLimit));
    }

    #[test]
    fn signal_is_distinct_from_clean_exit() {
        assert_eq!(outcome_tag(false, false, true), Some(OutcomeTag::Signal));
        assert_eq!(outcome_tag(false, false, false), None);
    }

    #[test]
    fn cleanup_failure_keeps_owner_and_cause() {
        let r = CleanupOutcome::failure(CleanupOwner::Taskkill, "taskkill failed (exit 1)");
        assert_eq!(r.completed, false);
        assert_eq!(r.owner, CleanupOwner::Taskkill);
        assert_eq!(r.failures.len(), 1);
        assert_eq!(r.failures[0].cause, "taskkill failed (exit 1)");
    }

    #[test]
    fn successful_cleanup_has_no_secondary_failures() {
        let r = CleanupOutcome::ok(CleanupOwner::Group);
        assert_eq!(r.completed, true);
        assert!(r.failures.is_empty());
        assert_eq!(TASKKILL_TIMEOUT_MS, 3_000);
        assert_eq!(MAX_BUFFER_BYTES, 1024 * 1024);
    }
}
