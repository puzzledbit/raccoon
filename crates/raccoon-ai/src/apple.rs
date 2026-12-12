//! The on-device Apple Foundation Models advisor. Nothing leaves the Mac.

use std::sync::atomic::AtomicBool;

use crate::{Advisor, AiError, Availability};

/// Apple Intelligence's on-device model (macOS 26+, Apple silicon).
#[derive(Debug, Clone, Copy, Default)]
pub struct AppleFm;

/// The on-device model has a small context window (about 4k tokens), so
/// requests carry fewer items than the cloud CLIs.
const MAX_ITEMS: usize = 12;

impl Advisor for AppleFm {
    fn name(&self) -> &'static str {
        "apple-fm"
    }

    fn provider(&self) -> &'static str {
        "Apple (on this Mac)"
    }

    fn remote(&self) -> bool {
        false
    }

    /// In testing the on-device model repeated one reason for every item and
    /// contradicted the facts it was given; its advice is labelled
    /// experimental and its confidence hidden.
    fn experimental(&self) -> bool {
        true
    }

    fn max_items(&self) -> usize {
        MAX_ITEMS
    }

    fn retry_truncated(&self) -> bool {
        true
    }

    fn availability(&self) -> Availability {
        imp::availability()
    }

    /// The on-device call cannot be interrupted; a cancelled request is
    /// abandoned by the caller and finishes in the background.
    fn ask(
        &self,
        instructions: &str,
        items: &str,
        _cancel: &AtomicBool,
    ) -> Result<String, AiError> {
        imp::ask(instructions, items)
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64", feature = "apple-fm"))]
mod imp {
    use std::time::Duration;

    use fm_rs::{GenerationOptions, ModelAvailability, Session, SystemLanguageModel};

    use crate::{AiError, Availability, response_schema};

    const TIMEOUT: Duration = Duration::from_secs(90);

    fn failed(e: &impl std::fmt::Display) -> AiError {
        AiError::Backend {
            backend: "apple-fm",
            message: e.to_string(),
        }
    }

    /// The frameworks are weak-linked, so nothing from them may be touched
    /// before the OS is known to ship them.
    fn os_supported() -> bool {
        let Ok(plist) = std::fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist")
        else {
            return false;
        };
        plist
            .split("<key>ProductVersion</key>")
            .nth(1)
            .and_then(|rest| rest.split("<string>").nth(1))
            .and_then(|v| v.split('.').next())
            .and_then(|major| major.trim().parse::<u32>().ok())
            .is_some_and(|major| major >= 26)
    }

    pub fn availability() -> Availability {
        if !os_supported() {
            return Availability::Unavailable("needs macOS 26 or later".to_owned());
        }
        let model = match SystemLanguageModel::new() {
            Ok(model) => model,
            Err(e) => return Availability::Unavailable(e.to_string()),
        };
        match model.availability() {
            ModelAvailability::Available => Availability::Available,
            ModelAvailability::DeviceNotEligible => {
                Availability::Unavailable("this Mac does not support Apple Intelligence".to_owned())
            }
            ModelAvailability::AppleIntelligenceNotEnabled => Availability::Unavailable(
                "Apple Intelligence is turned off in System Settings".to_owned(),
            ),
            ModelAvailability::ModelNotReady => {
                Availability::Unavailable("the on-device model is still downloading".to_owned())
            }
            other => Availability::Unavailable(format!("{other:?}")),
        }
    }

    pub fn ask(instructions: &str, items: &str) -> Result<String, AiError> {
        if let Availability::Unavailable(reason) = availability() {
            return Err(AiError::Unavailable {
                backend: "apple-fm",
                reason,
            });
        }
        let model = SystemLanguageModel::new().map_err(|e| failed(&e))?;
        let session = Session::with_instructions(&model, instructions).map_err(|e| failed(&e))?;
        let options = GenerationOptions::builder().temperature(0.0).build();
        let response = session
            .respond_json_with_timeout(
                &format!("Items (JSON):\n{items}"),
                &response_schema(),
                &options,
                TIMEOUT,
            )
            .map_err(|e| failed(&e))?;
        Ok(response.content().to_owned())
    }
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64", feature = "apple-fm")))]
mod imp {
    use crate::{AiError, Availability};

    const WHY: &str = "Apple Foundation Models needs an Apple silicon Mac with macOS 26+ and a build with the apple-fm feature";

    pub fn availability() -> Availability {
        Availability::Unavailable(WHY.to_owned())
    }

    pub fn ask(_instructions: &str, _items: &str) -> Result<String, AiError> {
        Err(AiError::Unavailable {
            backend: "apple-fm",
            reason: WHY.to_owned(),
        })
    }
}
