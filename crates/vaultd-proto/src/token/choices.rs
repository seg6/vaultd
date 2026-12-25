//! Decide where to ask, never whether to accept an assertion. Labels,
//! paths and USB strings are not proof that a device owns a credential.
use super::{DeviceInfo, KeyKind};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyHint {
    pub product: String,
    pub kind: KeyKind,
    #[serde(default)]
    pub added: Option<i64>,
    pub last_used: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChoices {
    pub devices: Vec<DeviceInfo>,
    pub selected: Option<String>,
}

impl KeyChoices {
    pub fn selected(&self) -> Option<&DeviceInfo> {
        let path = self.selected.as_ref()?;
        self.devices.iter().find(|d| d.path == *path)
    }

    /// Only a live list of alternatives warrants asking the user to choose.
    pub fn prompt_kind(&self) -> KeyKind {
        match self.selected() {
            Some(device) => device.kind,
            None if self.devices.len() > 1 => KeyKind::Multiple,
            None => KeyKind::Hardware,
        }
    }

    /// Keep a single candidate per endpoint even if it has several credentials.
    /// Enrollment counts as a choice, without reporting a login. Records
    /// are in enrollment order, so an addition wins over the approval that
    /// authorized it even if both occurred within the same second.
    /// Indistinguishable devices still require an explicit choice.
    pub fn rank(live: Vec<DeviceInfo>, hints: &[KeyHint]) -> Self {
        let unknown = hints.is_empty() || hints.iter().any(|h| h.product.is_empty());
        let mut candidates = Vec::new();
        for mut device in live {
            let matching = hints
                .iter()
                .enumerate()
                .filter(|(_, h)| {
                    h.product == device.product
                        || (device.kind.is_nod() && KeyKind::from_product(&h.product).is_nod())
                })
                .map(|(index, h)| {
                    let at = h.last_used.max(h.added);
                    let enrollment = (h.added.is_some() && h.added == at).then_some(index);
                    (h, at.map(|time| (time, enrollment)))
                })
                .max_by_key(|(_, priority)| *priority);
            if let Some((hint, _)) = matching {
                if device.kind == KeyKind::Hardware && hint.kind == KeyKind::Fingerprint {
                    device.kind = hint.kind;
                }
            } else if !unknown {
                continue;
            }
            candidates.push((device, matching.and_then(|(_, priority)| priority)));
        }
        candidates.sort_by_key(|(_, used)| std::cmp::Reverse(*used));
        let selected = match candidates.as_slice() {
            [(only, _)] => Some(only.path.clone()),
            [(first, Some(used)), (_, next), ..] if Some(*used) > *next => Some(first.path.clone()),
            _ => None,
        };
        Self {
            devices: candidates.into_iter().map(|(d, _)| d).collect(),
            selected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn device(path: &str, product: &str) -> DeviceInfo {
        DeviceInfo {
            path: path.into(),
            product: product.into(),
            kind: KeyKind::from_product(product),
        }
    }
    fn hint(product: &str, last_used: Option<i64>) -> KeyHint {
        KeyHint {
            product: product.into(),
            kind: KeyKind::from_product(product),
            added: None,
            last_used,
        }
    }
    #[test]
    fn only_a_real_choice_can_ask_for_a_selection() {
        assert_eq!(KeyChoices::default().prompt_kind(), KeyKind::Hardware);
        let devices = vec![device("a", "nod (Face ID)"), device("b", "YubiKey")];
        let mut choices = KeyChoices::rank(devices, &[]);
        assert_eq!(choices.prompt_kind(), KeyKind::Multiple);
        choices.selected = Some("a".into());
        assert_eq!(choices.prompt_kind(), KeyKind::FaceId);
    }

    #[test]
    fn two_enrollments_on_one_key_do_not_activate_nod() {
        let live = vec![device("a", "nod (Face ID)"), device("b", "YubiKey")];
        let choices = KeyChoices::rank(live, &[hint("YubiKey", None), hint("YubiKey", Some(7))]);
        assert_eq!(choices.devices.len(), 1);
        assert_eq!(choices.selected.as_deref(), Some("b"));
    }
    #[test]
    fn enrollment_sets_the_default_until_a_later_success() {
        let live = vec![device("a", "nod (Face ID)"), device("b", "YubiKey")];
        let mut hints = [hint("YubiKey", Some(8)), hint("nod", None)];
        hints[0].added = Some(2);
        hints[1].added = Some(8);
        assert_eq!(
            KeyChoices::rank(live.clone(), &hints).selected.as_deref(),
            Some("a")
        );
        hints[0].last_used = Some(9);
        assert_eq!(
            KeyChoices::rank(live, &hints).selected.as_deref(),
            Some("b")
        );
    }

    #[test]
    fn prefer_last_success_and_handle_absence_and_ambiguity() {
        let live = vec![device("a", "nod (Face ID)"), device("b", "YubiKey")];
        let hints = [hint("YubiKey", Some(4)), hint("nod", Some(5))];
        assert_eq!(
            KeyChoices::rank(live.clone(), &hints).selected.as_deref(),
            Some("a")
        );
        assert_eq!(
            KeyChoices::rank(live[1..].to_vec(), &hints)
                .selected
                .as_deref(),
            Some("b")
        );
        assert!(KeyChoices::rank(live.clone(), &[]).selected.is_none());
        assert!(
            KeyChoices::rank(live, &[hint("YubiKey", None), hint("nod", None)])
                .selected
                .is_none()
        );
        assert!(
            KeyChoices::rank(vec![device("a", "YubiKey"), device("b", "YubiKey")], &hints)
                .selected
                .is_none()
        );
        assert!(
            KeyChoices::rank(vec![device("a", "nod")], &hints[..1])
                .devices
                .is_empty()
        );
    }
}
