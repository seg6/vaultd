//! A desktop session is scoped to one direct connection. Activity never
//! authorizes a credential operation.

use super::{Call, Credential, Id, LookupCall, PersonalTarget};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdleTimeout {
    One,
    #[default]
    Five,
    Fifteen,
    Thirty,
}

impl IdleTimeout {
    pub fn duration(self) -> Duration {
        Duration::from_secs(
            60 * match self {
                Self::One => 1,
                Self::Five => 5,
                Self::Fifteen => 15,
                Self::Thirty => 30,
            },
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Approval {
    #[default]
    Always,
    Recent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSettings {
    pub idle: IdleTimeout,
    pub screen_lock: bool,
    pub suspend: bool,
    pub reveal: Approval,
    pub share: Approval,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            idle: IdleTimeout::default(),
            screen_lock: true,
            suspend: true,
            reveal: Approval::default(),
            share: Approval::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesktopPurpose {
    Reveal(PersonalTarget),
    Share(Id, PersonalTarget, Option<super::Lifetime>),
    Replace(PersonalTarget),
    Delete(PersonalTarget),
    Revoke(Id),
    Disconnect(Id, Option<Id>),
    Settings(DesktopSettings),
}

impl DesktopPurpose {
    pub fn needs_proof(self, settings: DesktopSettings, recent: bool) -> bool {
        !recent
            || match self {
                Self::Reveal(_) => settings.reveal == Approval::Always,
                Self::Share(..) => settings.share == Approval::Always,
                _ => true,
            }
    }
}

impl Call {
    pub fn desktop_purpose(&self) -> Option<DesktopPurpose> {
        use DesktopPurpose as P;
        Some(match self {
            Self::RevealPersonal(target) => P::Reveal(*target),
            Self::DeletePersonal(target) => P::Delete(*target),
            Self::RevokeGrant(by) => P::Revoke(by.id),
            Self::EditPersonal(edit) if edit.value.is_some() || !edit.keep.is_empty() => {
                P::Replace(edit.target)
            }
            Self::Lookup(LookupCall::Connect {
                observation,
                target,
                read,
            }) => P::Share(*observation, *target, *read),
            Self::Lookup(LookupCall::Grant {
                connection,
                target,
                read,
            }) => P::Share(*connection, *target, Some(*read)),
            Self::Lookup(LookupCall::Disconnect { connection, revoke }) => {
                P::Disconnect(*connection, *revoke)
            }
            Self::Desktop(DesktopCall::Configure(settings)) => P::Settings(*settings),
            _ => return None,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum DesktopCall {
    Open,
    Status,
    Activity {
        age_ms: u64,
    },
    Verify {
        purpose: DesktopPurpose,
        credential: Credential,
    },
    Configure(DesktopSettings),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DesktopStatus {
    pub settings: DesktopSettings,
    pub remaining_ms: u64,
    pub recent_ms: u64,
}
