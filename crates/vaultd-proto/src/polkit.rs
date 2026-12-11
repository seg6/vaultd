//! What `vault-polkit-agent` tells `vault-prompt` when polkit asks for
//! authentication.
//!
//! The agent starts the prompt with one end of a socket pair and sends one
//! [`PolkitRequest`]. The prompt talks to polkit's helper itself, so the
//! password and the security key's touch never pass through the agent, and
//! says how it went by its exit status.

use serde::{Deserialize, Serialize};

use crate::Secret;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolkitRequest {
    /// The action, such as `org.freedesktop.systemd1.manage-units`.
    pub action: String,
    /// What polkit says is happening, in the user's language.
    pub message: String,
    /// The user to authenticate as.
    pub user: String,
    /// Whether that is someone other than the user the agent runs for: an
    /// administrator's password, or root's.
    pub other_user: bool,
    /// The program that asked, where it can be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<PolkitProgram>,
    /// What pkexec will run, in full. polkit's message has it cut short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Whom pkexec will run it as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    /// The cookie that ties an answer to this request. It goes to polkit's
    /// helper and nowhere else.
    pub cookie: Secret,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolkitProgram {
    pub pid: u32,
    /// Its executable, as the kernel has it.
    pub exe: String,
    /// Whether that file is root's and for nobody else to write: one the
    /// system installed, not one any program of the user could have put
    /// there under a name of its choosing.
    #[serde(default)]
    pub installed: bool,
}

/// The prompt's exit status once the user is authenticated. Anything else
/// means not: cancelled, or no way to ask.
pub const EXIT_AUTHENTICATED: u8 = 0;
/// The user closed the prompt.
pub const EXIT_DISMISSED: u8 = 1;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame;

    #[test]
    fn a_request_goes_through_a_frame_whole() {
        let request = PolkitRequest {
            action: "org.freedesktop.policykit.exec".into(),
            message: "Authentication is needed to run `/usr/bin/true' as the super user".into(),
            user: "ada".into(),
            other_user: false,
            program: Some(PolkitProgram {
                pid: 7,
                exe: "/usr/bin/pkexec".into(),
                installed: true,
            }),
            command: Some("/usr/bin/true".into()),
            run_as: Some("root".into()),
            cookie: Secret::from("3-abc-1-def"),
        };
        let payload = frame::encode(&request).unwrap();
        let back: PolkitRequest = frame::decode(&payload).unwrap();
        assert_eq!(back.action, request.action);
        assert_eq!(back.program.unwrap().exe, "/usr/bin/pkexec");
        assert_eq!(back.command.as_deref(), Some("/usr/bin/true"));
        assert_eq!(back.cookie.expose(), b"3-abc-1-def");
    }
}
